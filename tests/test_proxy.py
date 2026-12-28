"""
    Tests that --proxy routes requests through the configured proxy and that
    --insecure disables TLS verification. A minimal local forwarding proxy
    records that traffic transited it, so nothing leaves the host.
"""
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from fuzzbucket.runtime import sessions, throttle


class _ProxyState:
    def __init__(self):
        self.lock = threading.Lock()
        self.seen = 0
        self.urls = []

    def record(self, url):
        with self.lock:
            self.seen += 1
            self.urls.append(url)


PROXY = _ProxyState()


class _TargetHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<html>ok</html>")


class _ProxyHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        # In proxy form the request line carries the absolute URL
        PROXY.record(self.path)
        try:
            with urllib.request.urlopen(self.path, timeout=5) as r:
                body = r.read()
                code = r.status
        except Exception:
            body, code = b"proxy-error", 502
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def servers():
    target = ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
    proxy = ThreadingHTTPServer(("127.0.0.1", 0), _ProxyHandler)
    for s in (target, proxy):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    th, tp = target.server_address
    ph, pp = proxy.server_address
    yield {"target": f"http://{th}:{tp}/", "proxy": f"http://{ph}:{pp}"}
    target.shutdown()
    proxy.shutdown()


def test_requests_transit_the_proxy(servers):
    with PROXY.lock:
        PROXY.seen = 0
        PROXY.urls = []
    throttle.configure({"concurrency": {"max_workers": 4},
                        "http": {"proxy": servers["proxy"], "verify_tls": True},
                        "rate": {}})
    sess = sessions.build_session()
    res = sess.get(servers["target"] + "page")
    assert res.status_code == 200
    assert b"ok" in res.content
    assert PROXY.seen >= 1
    assert any("page" in u for u in PROXY.urls)


def test_no_proxy_configured_means_direct(servers):
    with PROXY.lock:
        PROXY.seen = 0
    throttle.configure({"concurrency": {"max_workers": 4},
                        "http": {"verify_tls": True}, "rate": {}})
    sess = sessions.build_session()
    res = sess.get(servers["target"])
    assert res.status_code == 200
    assert PROXY.seen == 0  # went straight to the target, not via the proxy


def test_insecure_sets_session_verify_false():
    throttle.configure({"concurrency": {"max_workers": 4},
                        "http": {"verify_tls": False}, "rate": {}})
    sess = sessions.build_session()
    assert sess.verify is False


def test_verify_defaults_true():
    throttle.configure({"concurrency": {"max_workers": 4},
                        "http": {}, "rate": {}})
    sess = sessions.build_session()
    assert sess.verify is True
