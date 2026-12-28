"""
    Which hosts Chrome may load from. A page can name any host in a script, an
    image or a frame, and the run has only leave to touch the target.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from fuzzbucket.core.scope import Scope
from fuzzbucket.runtime import runstate
from fuzzbucket.runtime.browser import Browser
from fuzzbucket.runtime.browser_proxy import BrowserProxy
from offline import run_cli


def _scope(target="target.example", hosts=(), **kw):
    scope = Scope(**kw)
    scope.target_host = target
    scope.browser_hosts = set(hosts)
    return scope


@pytest.mark.parametrize("scope,url,allowed", [
    (_scope(), "https://target.example/", True),
    (_scope(), "http://target.example:8080/app.js", True),
    (_scope(), "https://cdn.example/", False),
    (_scope(), "https://target.example.evil.test/", False),
    (_scope(hosts=["cdn.example"]), "https://cdn.example/lib.js", True),
    (_scope(hosts=["cdn.example"]), "https://www.cdn.example/lib.js", False),
    # the denylist holds there too
    (_scope(hosts=["cdn.example"]), "http://cdn.example/logout", False),
    # --scope names what is allowed, --browser-host adds to it
    (_scope(scope=[r"target\.example", r"api\.example"]), "https://api.example/", True),
    (_scope(scope=[r"target\.example"]), "https://cdn.example/", False),
    (_scope(scope=[r"target\.example"], hosts=["cdn.example"]), "https://cdn.example/", True),
    # but it does not open more of the target than --scope does
    (_scope(scope=[r"target\.example/api"], hosts=["target.example"]), "http://target.example/api/x", True),
    (_scope(scope=[r"target\.example/api"], hosts=["target.example"]), "http://target.example/admin", False),
])
def test_the_browser_stays_on_the_target(scope, url, allowed):
    proxy = BrowserProxy(scope=scope)
    try:
        assert proxy._allowed(url) is allowed
    finally:
        proxy.close()


@pytest.mark.parametrize("host", ["https://cdn.example", "cdn.example/lib", "cdn.example:443", "*.example", ""])
def test_a_browser_host_is_a_plain_name(capsys, host):
    assert run_cli(["http://127.0.0.1:1/?q=1", "--checks", "xss-dom", "--browser-host", host]) == 2
    assert "give a host name only" in capsys.readouterr().out


@pytest.mark.parametrize("scope", [
    _scope(hosts=["cdn.example"]),
    _scope(hosts=["cdn.example"], scope=[r"target\.example"]),
    _scope(target="", hosts=["cdn.example"]),
], ids=["target", "scope", "spec-file"])
def test_a_browser_host_never_gets_the_headers(scope):
    proxy = BrowserProxy(scope=scope)
    try:
        assert proxy.is_target("https://target.example/") and not proxy.is_target("https://cdn.example/lib.js")
    finally:
        proxy.close()


class _Driver:
    """A Chrome that opened one page with an image of cdn.example"""

    def get_log(self, kind):
        event = {"method": "Network.requestWillBeSent", "params": {
            "requestId": "1", "type": "Image", "request": {"url": "http://cdn.example/a.png"}}}
        return [{"message": json.dumps({"message": event})}]

    def quit(self):
        pass


def test_the_hosts_chrome_calls_itself_are_not_blamed_on_the_page():
    runstate.reset()
    said = []
    browser = Browser(_Driver(), BrowserProxy(scope=_scope()), status=said.append)
    for url in ("http://cdn.example/a.png", "https://accounts.google.com/", "https://update.googleapis.com/"):
        assert not browser.proxy._allowed(url)
    browser.close()
    assert len(said) == 1 and "loaded nothing from cdn.example. " in said[0]


def test_a_connection_chrome_drops_prints_no_traceback(capfd):
    proxy = BrowserProxy(scope=_scope())
    try:
        for error in (ConnectionResetError, BrokenPipeError):
            try:
                raise error
            except OSError:
                proxy.server.handle_error(None, ("127.0.0.1", 1))
        assert capfd.readouterr().err == ""
        try:
            raise KeyError("a bug")
        except KeyError:
            proxy.server.handle_error(None, ("127.0.0.1", 1))
        assert "a bug" in capfd.readouterr().err
    finally:
        proxy.close()


# --- in a real Chrome ------------------------------------------------------------

class _Site(BaseHTTPRequestHandler):
    """The page is on 127.0.0.1, the script it needs on localhost"""

    def log_message(self, *a):
        pass

    def do_GET(self):
        host = self.headers["Host"].split(":")[0]
        self.server.seen.append((host, self.path, self.headers.get("X-Key")))
        if self.path == "/app.js":
            kind, body = "text/javascript", "o.innerHTML = new URLSearchParams(location.search).get('q');"
        else:
            port = self.server.server_address[1]
            tag = "<img src='http://localhost:{}/a.png'>" if self.path.startswith("/image") else \
                "<script src='http://localhost:{}/app.js'></script>"
            kind, body = "text/html", "<div id=o></div>" + tag.format(port)
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())


@pytest.fixture
def site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    srv.daemon_threads = True
    srv.seen = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


@pytest.mark.parametrize("extra,code", [([], 2), (["--browser-host", "localhost"], 1), (["--exclude", "localhost"], 0)])
def test_a_script_of_another_host_is_only_loaded_when_named(site, capsys, extra, code):
    pytest.importorskip("selenium")
    result = run_cli([f"http://127.0.0.1:{site.server_address[1]}/?q=1", "--checks", "xss-dom",
                      "-H", "X-Key: secret", *extra])
    out = capsys.readouterr().out
    if "Chrome could not be started" in out:
        pytest.skip("Chrome is not available")
    assert result == code
    elsewhere = [key for host, _path, key in site.seen if host == "localhost"]
    assert bool(elsewhere) == (code == 1) and not any(elsewhere)
    assert {key for host, _path, key in site.seen if host == "127.0.0.1"} == {"secret"}
    assert ("without their scripts from localhost" in out) == (code == 2)


def test_an_image_of_another_host_is_only_named(site, capsys):
    pytest.importorskip("selenium")
    result = run_cli([f"http://127.0.0.1:{site.server_address[1]}/image?q=1", "--checks", "xss-dom"])
    out = capsys.readouterr().out
    if "Chrome could not be started" in out:
        pytest.skip("Chrome is not available")
    assert result == 0 and "loaded nothing from localhost" in out
    assert not [host for host, _path, _key in site.seen if host == "localhost"]


def test_a_crawl_of_pages_without_their_scripts_is_incomplete(site, capsys):
    pytest.importorskip("selenium")
    result = run_cli([f"http://127.0.0.1:{site.server_address[1]}/", "--use-crawler", "-m", "dynamic"])
    out = capsys.readouterr().out
    if "Chrome could not be started" in out:
        pytest.skip("Chrome is not available")
    assert result == 2 and "the dynamic crawl opened pages without their scripts from localhost" in out


# --- an OpenAPI spec, whose operations can be on another host than the spec --------

class _Api(BaseHTTPRequestHandler):
    """/spec.json, a vulnerable page /api/p, and an /admin that is not in scope"""

    def log_message(self, *a):
        pass

    def do_GET(self):
        host, port = self.headers["Host"].split(":")[0], self.server.server_address[1]
        self.server.seen.append((host, self.path.split("?")[0]))
        kind, body = "text/html", "ok"
        if self.path == "/spec.json":
            kind, body = "application/json", _spec(f"http://localhost:{port}")
        elif self.path == "/lib.json":
            kind, body = "application/json", _spec(f"http://localhost:{port}", "/api/lib")
        elif self.path == "/app.js":
            kind, body = "text/javascript", "o.innerHTML = new URLSearchParams(location.search).get('q')"
        elif self.path.startswith("/api/lib"):
            body = f"<div id=o></div><script src='http://127.0.0.1:{port}/app.js'></script>"
        elif self.path.startswith("/api/p"):
            body = (f"<div id=o></div><iframe src=/admin/panel></iframe><img src='http://127.0.0.2:{port}/a.png'>"
                    "<script>o.innerHTML = new URLSearchParams(location.search).get('q')</script>")
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())


def _spec(server, path="/api/p"):
    return json.dumps({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "servers": [{"url": server}],
                       "paths": {path: {"get": {"responses": {}, "parameters": [
                           {"name": "q", "in": "query", "schema": {"type": "string"}}]}}}})


@pytest.fixture
def api():
    srv = ThreadingHTTPServer(("0.0.0.0", 0), _Api)
    srv.daemon_threads = True
    srv.seen = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _dom_scan(capsys, argv):
    pytest.importorskip("selenium")
    code = run_cli([*argv, "--checks", "xss-dom"])
    out = capsys.readouterr().out
    if "Chrome could not be started" in out:
        pytest.skip("Chrome is not available")
    return code, out


def test_an_openapi_scan_keeps_the_browser_in_scope(api, tmp_path, capsys):
    base = f"http://127.0.0.1:{api.server_address[1]}"
    spec = tmp_path / "spec.json"
    spec.write_text(_spec(base))
    code, _out = _dom_scan(capsys, ["--openapi", str(spec), "--base-url", base, "--scope", r"127\.0\.0\.1:\d+/api"])
    assert code == 1 and all(path.startswith("/api/") for _host, path in api.seen)


def test_an_operation_on_another_host_than_the_spec_is_tested(api, capsys):
    code, _out = _dom_scan(capsys, ["--openapi", f"http://127.0.0.1:{api.server_address[1]}/spec.json"])
    assert code == 1
    assert {host for host, path in api.seen if path != "/spec.json"} == {"localhost"}


@pytest.mark.parametrize("extra,code", [([], 2), (["--browser-host", "127.0.0.1"], 1)])
def test_the_host_of_the_spec_can_be_a_browser_host(api, capsys, extra, code):
    # The operation is on localhost, its script comes from where the spec does
    result, out = _dom_scan(capsys, ["--openapi", f"http://127.0.0.1:{api.server_address[1]}/lib.json", *extra])
    assert result == code and ("without their scripts from 127.0.0.1" in out) == (code == 2)


def test_the_browser_stays_on_the_host_of_a_spec_file_too(api, tmp_path, capsys):
    spec = tmp_path / "spec.json"
    spec.write_text(_spec(f"http://127.0.0.1:{api.server_address[1]}"))
    code, out = _dom_scan(capsys, ["--openapi", str(spec)])
    assert code == 1 and "loaded nothing from 127.0.0.2" in out
    assert {host for host, _path in api.seen} == {"127.0.0.1"}


# --- scripts of the target the safety rules keep out ------------------------------

class _OwnScript(BaseHTTPRequestHandler):
    """A page whose only sink is in /js/setup.js, one that imports a module of another host, and one without"""

    def log_message(self, *a):
        pass

    def do_GET(self):
        port, path = self.server.server_address[1], self.path.split("?")[0]
        kind, body = "text/html", {
            "/p": "<div id=o></div><script src=/js/setup.js></script>",
            "/module": f"<script type=module>import 'http://localhost:{port}/lib.js'</script>",
            "/moved": "<script src=/app.js></script>",
        }.get(path, "ok")
        if path == "/js/setup.js":
            kind, body = "text/javascript", "o.innerHTML = new URLSearchParams(location.search).get('q')"
        self.send_response(302 if path == "/app.js" else 200)
        if path == "/app.js":
            self.send_header("Location", f"http://localhost:{port}/app.js")
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())


@pytest.fixture
def own():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _OwnScript)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


@pytest.mark.parametrize("path,extra,code,why", [
    ("/p", [], 2, "without their scripts {own}/js/setup.js"),
    ("/p", ["--allow", r"setup\.js"], 1, None),
    ("/p", ["--exclude", r"setup\.js"], 0, None),
    ("/p", ["--scope", r"127\.0\.0\.1:\d+/p"], 2, "without their scripts {own}/js/setup.js"),
    ("/module", [], 2, "without their scripts from localhost"),
    ("/moved", [], 2, "without their scripts from localhost"),
    ("/plain", [], 0, None),
])
def test_a_page_without_one_of_its_scripts_is_not_clean(own, capsys, path, extra, code, why):
    result, out = _dom_scan(capsys, [f"{own}{path}?q=1", *extra])
    assert result == code and (why is None or why.format(own=own) in out)
