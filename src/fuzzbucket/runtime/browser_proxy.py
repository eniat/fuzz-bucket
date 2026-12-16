import logging
import select
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urljoin, urlsplit

from . import throttle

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
        except Exception:
            log.debug("browser proxy shutdown failed", exc_info=True)

    def _allowed(self, url):
        return self.scope is None or self.scope.allows_url(url)

    def _session(self):
        s = getattr(self._local, "session", None)
        if s is None:
            s = throttle.build_session(pool_size=4)
            self._local.session = s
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

        sess = self._session()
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
            raw = res.raw.read(decode_content=False)
        except Exception as e:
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
        host, _, port = hostport.partition(":")
        url = f"https://{host}{'' if port in ('', '443') else ':' + port}/"
        if not self._allowed(url):
            self._block(h, "CONNECT", hostport)
            return

        throttle.LIMITER.acquire(hostport)
        throttle._audit_write("CONNECT", hostport, "tunnel", 0.0)

        upstream = (throttle._CONFIG.get("proxies") or {}).get("https")
        try:
            if upstream:
                up = urlsplit(upstream)
                remote = socket.create_connection((up.hostname, up.port or 8080), timeout=self.timeout)
                remote.sendall(f"CONNECT {hostport} HTTP/1.1\r\nHost: {hostport}\r\n\r\n".encode())
                reply = remote.recv(4096)
                if b" 200" not in reply.split(b"\r\n", 1)[0]:
                    raise OSError("upstream proxy refused CONNECT")
            else:
                remote = socket.create_connection((host, int(port or 443)), timeout=self.timeout)
        except OSError as e:
            try:
                h.send_error(502, f"tunnel failed: {e}")
            except OSError:
                pass
            return

        try:
            h.send_response(200, "Connection Established")
            h.end_headers()
            client = h.connection
            socks = [client, remote]
            last = time.monotonic()
            while time.monotonic() - last < 60:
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
