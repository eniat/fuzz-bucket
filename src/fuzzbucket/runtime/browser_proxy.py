from __future__ import annotations

import logging
import os
import select
import socket
import sys
import threading
import time
from base64 import b64encode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urljoin, urlsplit

import requests

from . import (
    audit,
    budget,
    engine,
    pacing,
    redirects,
    runstate,
    sessions,
    throttle,
)
from .body import note_too_large, size_cap

if TYPE_CHECKING:
    from ..core.scope import Scope

log = logging.getLogger(__name__)

_REDIRECTS = (301, 302, 303, 307, 308)

# Hop-by-hop headers are per-connection and must not be forwarded
_HOP = {"connection", "proxy-connection", "keep-alive", "proxy-authorization",
        "proxy-authenticate", "te", "trailer", "trailers", "transfer-encoding", "upgrade"}

BLOCK_BODY = (b"<html><body>Blocked by FuzzBucket: this URL is out of --scope or on the "
              b"safety denylist.</body></html>")


def _client_uid(port: int, server_port: int) -> int | None:
    """
        The user whose program holds the other end of a loopback connection, or
        None where the system does not tell (only Linux has this table).
    """
    ours, theirs = f"0100007F:{server_port:04X}", f"0100007F:{port:04X}"
    try:
        with open("/proc/net/tcp", encoding="ascii") as f:
            for line in f:
                cols = line.split()
                if cols[1:3] == [theirs, ours]:
                    return int(cols[7])
    except (OSError, ValueError, IndexError):
        log.debug("could not read who uses the browser proxy", exc_info=True)
    return None


class _LocalServer(ThreadingHTTPServer):
    """
        Only takes connections from the user who runs the scan: the proxy adds
        the run's credentials to what passes through it, and any user of the
        machine can reach a loopback port. Chrome cannot be given a password for
        a proxy, so the system is asked instead.
    """
    daemon_threads = True

    def verify_request(self, request: Any, client_address: Any) -> bool:
        uid = _client_uid(client_address[1], self.server_address[1])
        if uid is None or uid == os.getuid():
            return True
        log.warning("browser proxy: refused a connection from user id %s", uid)
        return False

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Chrome drops connections all the time, which is no error to print."""
        if isinstance(sys.exc_info()[1], OSError):
            log.debug("browser proxy: Chrome dropped a connection", exc_info=True)
        else:
            super().handle_error(request, client_address)


class BrowserProxy:
    """
        A local HTTP proxy that every Selenium browser is forced through, so the
        browser obeys the same rules as the rest of the tool:

        - scope and the safety denylist (out-of-scope requests get a 403 and
          never leave the machine, subresources such as <img src=/delete> too)
        - the shared per-host rate limiter, retries and 429/503 back off
        - the request audit log (requests.jsonl)
        - --proxy (Burp/ZAP) and --insecure, via the throttled session

        Plain HTTP is forwarded request by request. HTTPS arrives as CONNECT, so
        only the host can be checked here; the browser helper also asks Chrome
        to block denylisted URL patterns itself, which covers HTTPS paths.
    """

    def __init__(self, scope: Scope | None = None, timeout: float = 10) -> None:
        self.scope = scope
        self.timeout = timeout
        self.refused: set[str] = set()      # other hosts a page wanted something from
        self.redirects: dict[str, str] = {}     # address -> where it wanted to go, when that was held back
        self._local = threading.local()
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a: Any) -> None:
                pass

            def do_CONNECT(self) -> None:
                proxy._connect(self)

            def _any(self) -> None:
                proxy._forward(self)

            do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _any

        self.server = _LocalServer(("127.0.0.1", 0), Handler)
        self.no_headers = False
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def address(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        try:
            self.server.shutdown()
            self.server.server_close()
        except OSError:
            log.debug("browser proxy shutdown failed", exc_info=True)

    def _leaves_https(self, url: str) -> bool:
        """
            Whether Chrome goes from the https target to the same host over
            http. It follows a redirect inside HTTPS by itself, and the session
            would be in the clear.
        """
        parts = urlsplit(url)
        return (self.scope is not None and self.scope.home_https and parts.scheme == "http"
                and (parts.hostname or "").lower() == self.scope.browser_home)

    def _allowed(self, url: str) -> bool:
        if self._leaves_https(url):
            runstate.problem("a page on https sent the browser to http, which would send the session in the clear, "
                             "so it was not opened")
            return False
        if self.scope is None or self.scope.browser_allows(url):
            return True
        host = (urlsplit(url).hostname or "").lower()
        if self.is_elsewhere(host) and not self.scope.excluded(url):
            self.refused.add(host)
        return False

    def is_elsewhere(self, host: str) -> bool:
        """Whether this is neither the target nor a host the operator named for the browser."""
        return self.scope is not None and host != self.scope.browser_home and host not in self.scope.browser_hosts

    def lets_through(self, url: str) -> bool:
        """
            Whether Chrome gets this address, as far as the proxy decides. Of
            HTTPS it only sees the host.
        """
        parts = urlsplit(url)
        if self.scope is None or parts.scheme not in ("http", "https"):
            return True
        return self.scope.browser_allows(url if parts.scheme == "http" else f"https://{parts.netloc}/")

    def headers_lost(self) -> None:
        """Chrome cannot add the -H headers to HTTPS requests (any more)."""
        self.no_headers = True

    def is_target(self, url: str) -> bool:
        """
            Whether the run's -H headers may go to this host: the target itself,
            or a host a --scope names. A page also loads scripts and images from
            other hosts, and those must never see the target's credentials.
        """
        host, target = (urlsplit(url).hostname or "").lower(), getattr(self.scope, "browser_home", "")
        if host in getattr(self.scope, "browser_hosts", ()) and host != target:
            return False
        return not target or bool(getattr(self.scope, "scope", None)) or host == target

    def _session(self, for_target: bool = True) -> requests.Session:
        name = "session" if for_target else "outside_session"
        s = getattr(self._local, name, None)
        if s is None:
            s = sessions.build_session(pool_size=4, for_target=for_target)
            setattr(self._local, name, s)
        return s

    def _block(self, h: BaseHTTPRequestHandler, method: str, url: str) -> None:
        audit.write_entry(method, url, "blocked", 0.0)
        try:
            h.send_response(403)
            h.send_header("Content-Type", "text/html")
            h.send_header("Content-Length", str(len(BLOCK_BODY)))
            h.end_headers()
            if method != "HEAD":
                h.wfile.write(BLOCK_BODY)
        except OSError:
            pass

    def _error(self, h: BaseHTTPRequestHandler, code: int, text: str) -> None:
        try:
            h.send_error(code, text)
        except OSError:
            pass

    def _fetch(self, h: BaseHTTPRequestHandler, method: str, url: str) -> tuple[requests.Response, bytes] | None:
        """
            Send Chrome's request on. Returns (response, body), or None when
            Chrome was told why it gets none.
        """
        length = int(h.headers.get("Content-Length") or 0)
        body = h.rfile.read(length) if length else None
        headers = {k: v for k, v in h.headers.items()
                   if k.lower() not in _HOP and k.lower() != "content-length"}

        sess = self._session(self.is_target(url))
        sess.cookies.clear()      # the browser owns its cookies
        res = sess.request(method, url, headers=headers, data=body, allow_redirects=False,
                           stream=True, timeout=self.timeout)
        # Chrome follows a redirect itself, as a fresh request that only
        # the scope gate would see. Hold it to the run's redirect policy
        # (same host, in scope) by blocking the 3xx before Chrome gets it.
        location = res.headers.get("Location") if res.status_code in _REDIRECTS else None
        if location and not redirects.redirect_allowed(url, urljoin(url, location)):
            res.close()
            self.redirects[url] = urljoin(url, location)
            log.info("Browser: not following out-of-scope redirect %s -> %s", url, location)
            self._block(h, method, url)
            return None
        cap = size_cap()
        raw = res.raw.read(cap + 1 if cap > 0 else None, decode_content=False)
        if 0 < cap < len(raw):
            res.close()
            note_too_large(url, cap)
            self._error(h, 502, "response too large")
            return None
        return res, raw

    def _forward(self, h: BaseHTTPRequestHandler) -> None:
        method, url = h.command, h.path
        if not url.startswith(("http://", "https://")):
            h.send_error(400, "absolute URL required")
            return
        if not self._allowed(url):
            self._block(h, method, url)
            return

        try:
            fetched = self._fetch(h, method, url)
        except throttle.SEND_ERRORS as e:
            log.debug("browser proxy upstream failed for %s", url, exc_info=True)
            self._error(h, 502, f"upstream error: {e.__class__.__name__}")
            return
        if fetched is None:
            return

        res, raw = fetched
        try:
            h.send_response(res.status_code, res.reason)
            for k, v in res.raw.headers.items():
                if k.lower() not in _HOP and k.lower() != "content-length":
                    h.send_header(k, v)
            h.send_header("Content-Length", str(len(raw)))
            h.end_headers()
            if method != "HEAD":
                h.wfile.write(raw)
        except OSError:
            pass

    def _tunnel_allowed(self, url: str, host: str, hostport: str) -> bool:
        if self._allowed(url):
            return True
        # Paths inside a tunnel cannot be seen, so a path --scope can only
        # block the whole host. Say so, or the empty result reads as clean.
        if getattr(self.scope, "scope", None) and host.lower() == getattr(self.scope, "browser_home", ""):
            log.info("Browser: HTTPS to %s blocked, --scope does not match the host itself", hostport)
            runstate.problem(f"the browser could not open https://{hostport}: --scope only matches some "
                             "paths, which cannot be checked inside HTTPS. Use -m static, or a --scope "
                             "that matches the whole host")
        return False

    def _dial(self, host: str, port: int, dest: str) -> socket.socket:
        """
            A socket to the host, through --proxy when there is one. dest is
            the host that was checked, not the text that was sent.
        """
        upstream = (engine.settings().get("proxies") or {}).get("https")
        if not upstream:
            return socket.create_connection((host, port), timeout=self.timeout)

        up = urlsplit(upstream)
        remote = socket.create_connection((up.hostname, up.port or 80), timeout=self.timeout)
        login = ""
        if up.username:
            pair = f"{unquote(up.username)}:{unquote(up.password or '')}".encode()
            login = f"Proxy-Authorization: Basic {b64encode(pair).decode()}\r\n"
        remote.sendall(f"CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n{login}\r\n".encode())
        reply = remote.recv(4096)
        if b" 200" not in reply.split(b"\r\n", 1)[0]:
            remote.close()
            raise OSError("upstream proxy refused CONNECT")
        return remote

    def _connect(self, h: BaseHTTPRequestHandler) -> None:
        hostport = h.path
        try:
            parts = urlsplit(f"//{hostport}")       # also reads [::1]:443
            host, port = parts.hostname or "", parts.port or 443
        except ValueError:
            host, port = "", 0
        if not host:
            h.send_error(400, "host:port required")
            return
        shown = f"[{host}]" if ":" in host else host
        url = f"https://{shown}{'' if port == 443 else f':{port}'}/"
        if not self._tunnel_allowed(url, host, hostport):
            self._block(h, "CONNECT", hostport)
            return

        if self.no_headers and self.is_target(url) and runstate.once("browser-headers"):
            runstate.problem("the browser could not send the -H headers over HTTPS, so its pages may have been "
                             "logged out")

        # A tunnel counts as one request: what goes through it is encrypted
        if budget.take_budget():
            self._error(h, 503, "scan limit reached")
            return

        pacing.limiter().acquire(hostport)
        audit.write_entry("CONNECT", hostport, "tunnel", 0.0)

        try:
            remote = self._dial(host, port, f"{shown}:{port}")
        except OSError as e:
            self._error(h, 502, f"tunnel failed: {e}")
            return

        pacing.stats().add("requests")
        try:
            h.send_response(200, "Connection Established")
            h.end_headers()
            _relay(h.connection, remote)
        except OSError:
            pass
        finally:
            try:
                remote.close()
            except OSError:
                pass
            h.close_connection = True


def _relay(client: socket.socket, remote: socket.socket) -> None:
    """
        Pass bytes both ways until one side closes, a minute of silence or the
        end of --max-time
    """
    socks = [client, remote]
    last = time.monotonic()
    cap = budget.budget()
    while time.monotonic() - last < 60 and not (cap and cap.out_of_time()):
        r, _, x = select.select(socks, [], socks, 1.0)
        if x:
            return
        for s in r:
            data = s.recv(65536)
            if not data:
                return
            (remote if s is client else client).sendall(data)
            last = time.monotonic()
