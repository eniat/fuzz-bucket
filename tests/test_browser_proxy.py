"""
    The local filtering proxy every browser is forced through: in-scope
    traffic is forwarded through the shared throttled session, out-of-scope
    and denylisted URLs get a 403 and never leave the machine, and both are
    written to the audit log. Driven with plain requests, no browser needed.
"""
import json
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from fuzzbucket.core.scope import Scope
from fuzzbucket.runtime import (
    audit,
    browser_proxy,
    engine,
    redirects,
    runstate,
    throttle,
)
from fuzzbucket.runtime.browser_proxy import BLOCK_BODY, BrowserProxy

HITS = []


class _Upstream(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _reply(self, body=b"upstream ok"):
        HITS.append((self.command, self.path, dict(self.headers)))
        n = int(self.headers.get("Content-Length") or 0)
        sent = self.rfile.read(n) if n else b""
        out = body + (b" got:" + sent if sent else b"")
        self.send_response(201 if self.command == "POST" else 200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("X-Upstream", "yes")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(out)

    do_GET = do_POST = do_HEAD = _reply


@pytest.fixture(scope="module")
def upstream():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture
def audit_log(tmp_path):
    path = tmp_path / "requests.jsonl"
    throttle.configure({"rate": {}})
    audit.set_audit_log(str(path))
    yield path
    audit.set_audit_log(None)


def _proxy(scope=None):
    return BrowserProxy(scope=scope, timeout=5)


def _via(proxy, method, url, **kw):
    # requests with a proxy sends the absolute URL, as a browser does
    return requests.request(method, url, proxies={"http": proxy.address}, timeout=5, **kw)


def _audit_lines(path):
    return [json.loads(x) for x in path.read_text().splitlines() if x.strip()]


def test_in_scope_get_is_forwarded_and_audited(upstream, audit_log):
    HITS.clear()
    proxy = _proxy(Scope(scope=[r"127\.0\.0\.1"]))
    try:
        res = _via(proxy, "GET", f"{upstream}/page?q=1", headers={"Proxy-Connection": "keep-alive"})
    finally:
        proxy.close()
    assert res.status_code == 200
    assert res.text == "upstream ok"
    assert res.headers["X-Upstream"] == "yes"
    assert HITS and HITS[0][1] == "/page?q=1"
    # hop-by-hop headers are not passed upstream
    assert "Proxy-Connection" not in HITS[0][2]
    assert any(e["url"].endswith("/page?q=1") and e["status"] == 200 for e in _audit_lines(audit_log))


def test_post_body_is_forwarded(upstream, audit_log):
    proxy = _proxy()
    try:
        res = _via(proxy, "POST", f"{upstream}/form", data={"a": "b"})
    finally:
        proxy.close()
    assert res.status_code == 201
    assert res.text == "upstream ok got:a=b"


def test_head_has_no_body(upstream, audit_log):
    proxy = _proxy()
    try:
        res = _via(proxy, "HEAD", f"{upstream}/x")
    finally:
        proxy.close()
    assert res.status_code == 200 and res.content == b""


def test_denylisted_url_is_blocked_before_leaving_the_machine(upstream, audit_log):
    HITS.clear()
    proxy = _proxy(Scope())          # default safety denylist only
    try:
        res = _via(proxy, "GET", f"{upstream}/account/logout")
    finally:
        proxy.close()
    assert res.status_code == 403
    assert res.content == BLOCK_BODY
    assert HITS == [], "a denylisted URL reached the upstream"
    assert any(e["status"] == "blocked" and e["url"].endswith("/account/logout")
               for e in _audit_lines(audit_log))


def test_out_of_scope_url_is_blocked(upstream, audit_log):
    HITS.clear()
    proxy = _proxy(Scope(scope=[r"/allowed/"]))
    try:
        assert _via(proxy, "GET", f"{upstream}/allowed/page").status_code == 200
        assert _via(proxy, "GET", f"{upstream}/elsewhere").status_code == 403
    finally:
        proxy.close()
    assert [h[1] for h in HITS] == ["/allowed/page"]


def test_relative_request_line_is_rejected(audit_log):
    proxy = _proxy()
    try:
        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as s:
            s.sendall(b"GET /not-absolute HTTP/1.1\r\nHost: x\r\n\r\n")
            head = s.recv(4096)
    finally:
        proxy.close()
    assert head.startswith(b"HTTP/1.1 400")


def test_unreachable_upstream_gives_502(audit_log):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]    # closed once the with ends
    proxy = _proxy()
    try:
        res = _via(proxy, "GET", f"http://127.0.0.1:{dead}/")
    finally:
        proxy.close()
    assert res.status_code == 502


# --- CONNECT (HTTPS) ----------------------------------------------------------

@pytest.fixture
def echo_server():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve():
        conn, _ = srv.accept()
        with conn:
            data = conn.recv(1024)
            conn.sendall(b"echo:" + data)

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield srv.getsockname()[1]
    srv.close()


def _connect(proxy, hostport):
    s = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
    s.sendall(f"CONNECT {hostport} HTTP/1.1\r\nHost: {hostport}\r\n\r\n".encode())
    return s, s.recv(4096)


def test_connect_tunnels_in_scope_host(echo_server, audit_log):
    proxy = _proxy(Scope(scope=[r"127\.0\.0\.1"]))
    try:
        s, head = _connect(proxy, f"127.0.0.1:{echo_server}")
        with s:
            assert head.startswith(b"HTTP/1.1 200")
            s.sendall(b"ping")
            assert s.recv(1024) == b"echo:ping"
    finally:
        proxy.close()
    assert any(e["method"] == "CONNECT" and e["status"] == "tunnel" for e in _audit_lines(audit_log))


def test_connect_to_out_of_scope_host_is_blocked(audit_log):
    proxy = _proxy(Scope(scope=[r"in-scope\.example"]))
    try:
        s, head = _connect(proxy, "other.example:443")
        s.close()
    finally:
        proxy.close()
    assert head.startswith(b"HTTP/1.1 403")
    assert any(e["method"] == "CONNECT" and e["status"] == "blocked" for e in _audit_lines(audit_log))


def test_https_blocked_by_a_path_scope_is_a_problem(audit_log):
    # Paths inside the tunnel cannot be checked, so the host stays blocked,
    # but an empty crawl because of it must not look clean
    scope = Scope(scope=[r"target\.example/app"])
    scope.target_host = "target.example"
    runstate.reset()
    proxy = _proxy(scope)
    try:
        assert b"403" in _connect(proxy, "cdn.example:443")[1]
        assert runstate.problems() == []
        assert b"403" in _connect(proxy, "target.example:443")[1]
        assert any("-m static" in p for p in runstate.problems())
    finally:
        proxy.close()


def test_connect_failure_gives_502(audit_log):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
    proxy = _proxy()
    try:
        s, head = _connect(proxy, f"127.0.0.1:{dead}")
        s.close()
    finally:
        proxy.close()
    assert head.startswith(b"HTTP/1.1 502")


def test_connect_goes_through_upstream_proxy_when_set(echo_server, audit_log, monkeypatch):
    # --proxy (Burp/ZAP): the tunnel is opened by CONNECTing through it
    seen = []
    up = socket.socket()
    up.bind(("127.0.0.1", 0))
    up.listen(1)

    def fake_burp():
        conn, _ = up.accept()
        with conn:
            seen.append(conn.recv(4096))
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            data = conn.recv(1024)
            conn.sendall(b"burp:" + data)

    threading.Thread(target=fake_burp, daemon=True).start()
    monkeypatch.setitem(engine.settings(), "proxies",
                        {"https": f"http://127.0.0.1:{up.getsockname()[1]}"})
    proxy = _proxy()
    try:
        s, head = _connect(proxy, "target.example:443")
        with s:
            assert head.startswith(b"HTTP/1.1 200")
            s.sendall(b"hello")
            assert s.recv(1024) == b"burp:hello"
    finally:
        proxy.close()
        up.close()
    assert seen and seen[0].startswith(b"CONNECT target.example:443 HTTP/1.1")


class _Redirector(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        port = self.server.server_address[1]
        dest = {"/away": f"http://localhost:{port}/offhost", "/in": "/landing"}.get(self.path)
        self.send_response(302 if dest else 200)
        if dest:
            self.send_header("Location", dest)
        self.send_header("Content-Length", "0")
        self.end_headers()


def test_browser_never_gets_a_redirect_the_run_policy_blocks(audit_log):
    # Chrome follows a 3xx itself as a new request, which the scope gate
    # alone would let through with no --scope set. The proxy holds the 3xx
    # to the same redirect policy as every other session.
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Redirector)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    scope = Scope()
    redirects.set_redirect_guard(redirects.scope_redirect_guard(scope))
    proxy = _proxy(scope)
    try:
        away = _via(proxy, "GET", f"{base}/away", allow_redirects=False)
        inside = _via(proxy, "GET", f"{base}/in", allow_redirects=False)
    finally:
        proxy.close()
        srv.shutdown()
        redirects.set_redirect_guard(None)
    assert away.status_code == 403
    assert away.content == BLOCK_BODY
    assert "Location" not in away.headers
    # A same-host, in-scope redirect still reaches the browser
    assert inside.status_code == 302
    assert inside.headers["Location"] == "/landing"
    assert any(e["url"].endswith("/away") and e["status"] == "blocked" for e in _audit_lines(audit_log))


# --- other users of the machine ---------------------------------------------------

@pytest.mark.skipif(not os.path.exists("/proc/net/tcp"), reason="only Linux tells who holds a connection")
def test_the_owner_of_a_connection_is_found():
    with socket.create_server(("127.0.0.1", 0)) as server:
        with socket.create_connection(server.getsockname()) as client:
            assert browser_proxy._client_uid(client.getsockname()[1], server.getsockname()[1]) == os.getuid()
        assert browser_proxy._client_uid(1, server.getsockname()[1]) is None


@pytest.mark.parametrize("uid,served", [(None, True), (os.getuid(), True), (os.getuid() + 1, False)])
def test_another_user_cannot_use_the_proxy(upstream, audit_log, monkeypatch, uid, served):
    monkeypatch.setattr(browser_proxy, "_client_uid", lambda *ports: uid)
    HITS.clear()
    proxy = _proxy()
    try:
        if served:
            assert _via(proxy, "GET", f"{upstream}/x").status_code == 200
        else:
            with pytest.raises(requests.RequestException):
                _via(proxy, "GET", f"{upstream}/x")
    finally:
        proxy.close()
    assert bool(HITS) == served
