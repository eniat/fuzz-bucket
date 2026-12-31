"""
    The browser sends what the rest of the run sends: -H headers on HTTPS pages
    too, --cookie cookies in the dynamic crawl, and neither to another host.
"""
import shutil
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

pytest.importorskip("selenium")

from fuzzbucket.core import controller  # noqa: E402
from fuzzbucket.core.cli import build_parser  # noqa: E402
from fuzzbucket.core.controller.options import parse_cookies  # noqa: E402
from fuzzbucket.core.scope import Scope  # noqa: E402
from fuzzbucket.runtime import browser, engine, runstate, throttle  # noqa: E402
from fuzzbucket.runtime.browser_proxy import BrowserProxy  # noqa: E402


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.server.log.append((self.path.split("?")[0], dict(self.headers)))
        other = self.server.other
        if self.path == "/away":
            self.send_response(302)
            self.send_header("Location", f"{other}/landed")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        data = (f"<html><a href='/next?q=1'>n</a><script src='/own.js'></script><script src='{other}/cdn.js'></script>"
                "<img src='/away'></html>").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def sites(tmp_path):
    """The target on 127.0.0.1 and another site on localhost, both over HTTPS."""
    if not shutil.which("openssl"):
        pytest.skip("openssl is not available")
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    started = []
    for host in ("127.0.0.1", "localhost"):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        srv.daemon_threads = True
        srv.socket = tls.wrap_socket(srv.socket, server_side=True)
        srv.url, srv.log, srv.other = f"https://{host}:{srv.server_address[1]}", [], ""
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        started.append(srv)
    started[0].other = started[1].url
    yield started
    for srv in started:
        srv.shutdown()
        srv.server_close()


def _crawl(capsys, url, *argv):
    code = controller.run(build_parser().parse_args(
        [url, "--use-crawler", "-m", "dynamic", "--insecure", "--max-pages", "2", "--max-rps", "0", "--no-banner",
         "--no-progress", "--no-color", *argv]))
    if "Chrome could not be started" in capsys.readouterr().out:
        pytest.skip("Chrome is not available")
    return code


def _from_chrome(srv):
    return {path: {k.lower(): v for k, v in headers.items()} for path, headers in srv.log
            if "sec-fetch-mode" in {k.lower() for k in headers}}


def test_the_run_headers_reach_https_pages_of_the_target_only(sites, capsys):
    target, other = sites
    _crawl(capsys, target.url + "/", "-H", "Authorization: Bearer s3cret", "-H", "X-Team: red",
           "--browser-host", "localhost")
    seen = _from_chrome(target)
    assert {"/", "/own.js", "/next"} <= set(seen)
    assert {h.get("authorization") for h in seen.values()} == {"Bearer s3cret"}
    assert {h.get("x-team") for h in seen.values()} == {"red"}
    # the script it loads from another site, and a redirect that leads there
    assert "/cdn.js" in _from_chrome(other)
    assert not any("s3cret" in str(h) or "x-team" in {k.lower() for k in h} for _path, h in other.log)


def test_the_run_cookies_reach_the_dynamic_crawl(sites, capsys):
    target, other = sites
    _crawl(capsys, target.url + "/", "--cookie", "sid=live; b=2")
    seen = _from_chrome(target)
    assert {"/", "/next"} <= set(seen)
    for headers in seen.values():
        assert sorted(headers.get("cookie", "").split("; ")) == ["b=2", "sid=live"]
    assert not any("sid=" in str(h) for _path, h in other.log)


def test_a_cookie_header_is_sent_too(sites, capsys):
    # -H "Cookie: ..." is another way to say it
    target, _other = sites
    _crawl(capsys, target.url + "/", "-H", "Cookie: sid=live")
    assert _from_chrome(target)["/next"].get("cookie") == "sid=live"


def test_one_cookie_option_can_hold_several():
    assert parse_cookies(["a=1; b=2;", "c=x=y"]) == {"a": "1", "b": "2", "c": "x=y"}
    for bad in ("", ";", "a", "a=1; b"):
        with pytest.raises(ValueError):
            parse_cookies([bad])


def test_a_browser_that_cannot_send_the_headers_is_a_problem(monkeypatch):
    with engine.activate():
        throttle.configure({}, headers={"Authorization": "x"})
        scope = Scope()
        scope.target_host = "t.test"
        scope.browser_hosts = {"cdn.test"}
        proxy = BrowserProxy(scope=scope)
        try:
            monkeypatch.setattr("socket.create_connection", lambda *a, **k: (_ for _ in ()).throw(OSError("offline")))
            h = SimpleNamespace(path="cdn.test:443", command="CONNECT", headers={}, send_error=lambda *a: None)
            proxy.headers_lost()
            proxy._connect(h)
            assert runstate.problems() == []        # another host never gets them anyway
            h.path = "t.test:443"
            proxy._connect(h)
            assert any("-H headers" in p for p in runstate.problems())
        finally:
            proxy.close()


def test_a_run_without_headers_does_not_watch_chrome(monkeypatch):
    monkeypatch.setattr(browser, "TargetHeaders", lambda *a: pytest.fail("not needed"))
    with engine.activate():
        throttle.configure({})
        ctx = SimpleNamespace(scope=None, cfg={"http": {"timeout_get_seconds": 3}},
                              util=SimpleNamespace(status=lambda m: None))
        b = browser.start_browser(ctx)
        if b is None:
            pytest.skip("Chrome is not available")
        b.close()
