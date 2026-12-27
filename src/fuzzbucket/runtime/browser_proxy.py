import logging
import select
import socket
import threading
import time
from base64 import b64encode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urljoin, urlsplit

from . import runstate, throttle

log = logging.getLogger(__name__)

_REDIRECTS = (301, 302, 303, 307, 308)

# Hop-by-hop headers are per-connection and must not be forwarded
_HOP = {"connection", "proxy-connection", "keep-alive", "proxy-authorization",
        "proxy-authenticate", "te", "trailer", "trailers", "transfer-encoding", "upgrade"}

BLOCK_BODY = (b"<html><body>Blocked by FuzzBucket: this URL is out of --scope or on the "
              b"safety denylist.</body></html>")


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

    def __init__(self, scope=None, timeout=10):
        self.scope = scope
        self.timeout = timeout
        self._local = threading.local()
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_CONNECT(self):
                proxy._connect(self)

            def _any(self):
                proxy._forward(self)

            do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _any

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.no_headers = False
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def address(self):
        return f"http://127.0.0.1:{self.port}"

    def close(self):
        try:
            self.server.shutdown()
            self.server.server_close()
        except OSError:
            log.debug("browser proxy shutdown failed", exc_info=True)

    def _allowed(self, url):
        return self.scope is None or self.scope.allows_url(url)

    def headers_lost(self):
        """Chrome cannot add the -H headers to HTTPS requests (any more)."""
        self.no_headers = True

    def is_target(self, url):
        """
            Whether the run's -H headers may go to this host: the target itself,
            or a host a --scope names. A page also loads scripts and images from
            other hosts, and those must never see the target's credentials.
        """
        target = getattr(self.scope, "target_host", "")
        if not target or getattr(self.scope, "scope", None):
            return True
        return (urlsplit(url).hostname or "").lower() == target

    def _session(self, for_target=True):
        name = "session" if for_target else "outside_session"
        s = getattr(self._local, name, None)
        if s is None:
            s = throttle.build_session(pool_size=4, for_target=for_target)
            setattr(self._local, name, s)
        return s

    def _block(self, h, method, url):
        throttle._audit_write(method, url, "blocked", 0.0)
        try:
            h.send_response(403)
            h.send_header("Content-Type", "text/html")
            h.send_header("Content-Length", str(len(BLOCK_BODY)))
            h.end_headers()
            if method != "HEAD":
                h.wfile.write(BLOCK_BODY)
        except OSError:
            pass

    def _forward(self, h):
        method, url = h.command, h.path
        if not url.startswith(("http://", "https://")):
            h.send_error(400, "absolute URL required")
            return
        if not self._allowed(url):
            self._block(h, method, url)
            return

        length = int(h.headers.get("Content-Length") or 0)
        body = h.rfile.read(length) if length else None
        headers = {k: v for k, v in h.headers.items()
                   if k.lower() not in _HOP and k.lower() != "content-length"}

        sess = self._session(self.is_target(url))
        sess.cookies.clear()      # the browser owns its cookies
        try:
            res = sess.request(method, url, headers=headers, data=body, allow_redirects=False,
                               stream=True, timeout=self.timeout)
            # Chrome follows a redirect itself, as a fresh request that only
            # the scope gate would see. Hold it to the run's redirect policy
            # (same host, in scope) by blocking the 3xx before Chrome gets it.
            location = res.headers.get("Location") if res.status_code in _REDIRECTS else None
            if location and not throttle.redirect_allowed(url, urljoin(url, location)):
                res.close()
                log.info("Browser: not following out-of-scope redirect %s -> %s", url, location)
                self._block(h, method, url)
                return
            cap = int(float(throttle._conf().get("max_response_mb") or 0) * 1024 * 1024)
            raw = res.raw.read(cap + 1 if cap > 0 else None, decode_content=False)
            if 0 < cap < len(raw):
                res.close()
                throttle.note_too_large(url, cap)
                h.send_error(502, "response too large")
                return
        except throttle.SEND_ERRORS as e:
            log.debug("browser proxy upstream failed for %s", url, exc_info=True)
            try:
                h.send_error(502, f"upstream error: {e.__class__.__name__}")
            except OSError:
                pass
            return

        try:
            h.send_response(res.status_code, res.reason)
            for k, v in res.raw.headers.items():
                if k.lower() in _HOP or k.lower() == "content-length":
                    continue
                h.send_header(k, v)
            h.send_header("Content-Length", str(len(raw)))
            h.end_headers()
            if method != "HEAD":
                h.wfile.write(raw)
        except OSError:
            pass

    def _connect(self, h):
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
        if not self._allowed(url):
            # Paths inside a tunnel cannot be seen, so a path --scope can only
            # block the whole host. Say so, or the empty result reads as clean.
            if getattr(self.scope, "scope", None) and host.lower() == getattr(self.scope, "target_host", ""):
                log.info("Browser: HTTPS to %s blocked, --scope does not match the host itself", hostport)
                runstate.problem(f"the browser could not open https://{hostport}: --scope only matches some "
                                 "paths, which cannot be checked inside HTTPS. Use -m static, or a --scope "
                                 "that matches the whole host")
            self._block(h, "CONNECT", hostport)
            return

        if self.no_headers and self.is_target(url) and runstate.once("browser-headers"):
            runstate.problem("the browser could not send the -H headers over HTTPS, so its pages may have been "
                             "logged out")

        # A tunnel counts as one request: what goes through it is encrypted
        reason = throttle.take_budget()
        if reason:
            try:
                h.send_error(503, "scan limit reached")
            except OSError:
                pass
            return

        throttle.limiter().acquire(hostport)
        throttle._audit_write("CONNECT", hostport, "tunnel", 0.0)

        upstream = (throttle._conf().get("proxies") or {}).get("https")
        try:
            if upstream:
                up = urlsplit(upstream)
                remote = socket.create_connection((up.hostname, up.port or 80), timeout=self.timeout)
                # The host that was checked, not the text that was sent
                dest = f"{shown}:{port}"
                login = ""
                if up.username:
                    pair = f"{unquote(up.username)}:{unquote(up.password or '')}".encode()
                    login = f"Proxy-Authorization: Basic {b64encode(pair).decode()}\r\n"
                remote.sendall(f"CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n{login}\r\n".encode())
                reply = remote.recv(4096)
                if b" 200" not in reply.split(b"\r\n", 1)[0]:
                    raise OSError("upstream proxy refused CONNECT")
            else:
                remote = socket.create_connection((host, port), timeout=self.timeout)
        except OSError as e:
            try:
                h.send_error(502, f"tunnel failed: {e}")
            except OSError:
                pass
            return

        throttle.stats().add_request()
        try:
            h.send_response(200, "Connection Established")
            h.end_headers()
            client = h.connection
            socks = [client, remote]
            last = time.monotonic()
            cap = throttle.budget()
            while time.monotonic() - last < 60 and not (cap and cap.out_of_time()):
                r, _, x = select.select(socks, [], socks, 1.0)
                if x:
                    break
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return
                    (remote if s is client else client).sendall(data)
                    last = time.monotonic()
        except OSError:
            pass
        finally:
            try:
                remote.close()
            except OSError:
                pass
            h.close_connection = True
