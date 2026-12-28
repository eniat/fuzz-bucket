"""
    Where a login may go, and what a failed one does: credentials only reach
    the target, every targeted check runs logged in, and a page that stays
    logged out is never a clean result.
"""
import json
import re
import threading
from base64 import b64encode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from fuzzbucket.auth.auth import login
from fuzzbucket.core import controller
from fuzzbucket.core.cli import build_parser
from fuzzbucket.core.utility import get_cfg, reset_cfg
from fuzzbucket.runtime import runstate, sessions, throttle

FORM = "<form method='post' action='{}'><input name='user'><input type='password' name='pass'></form>"
SEARCH = "<form action='/search'><input name='q'></form>"
MEMBER = "<html>" + "<p>member page</p>" * 40 + "</html>"
AUTH = ["--auth", "--username", "admin", "--login-path", "/login"]
GOOD, WRONG = ["--password", "s3cret"], ["--password", "nope"]


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, code=200, headers=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _handle(self):
        srv, u = self.server, urlparse(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        srv.log.append((self.command, self.path, dict(self.headers), raw))
        if u.path == "/spec.json":
            return self._send(json.dumps(srv.spec))
        if u.path == "/login":
            if self.command == "GET":
                return self._send(srv.login_page)
            f = {k: v[0] for k, v in parse_qs(raw).items()}
            if (f.get("user"), f.get("pass")) != ("admin", "s3cret"):
                return self._send("", 302, {"Location": "/login?error=1"})
            return self._send("", 302, {"Location": "/", "Set-Cookie": "sid=live; Path=/"})
        if u.path != "/open" and re.findall(r"sid=(\w+)", self.headers.get("Cookie") or "") != ["live"]:
            return self._send("", 302, {"Location": "/login"})
        if u.path == "/denied":
            return self._send("no", 401)
        return self._send(MEMBER)

    do_GET = do_POST = _handle


@pytest.fixture
def make_app():
    started = []

    def start(login_page=None):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        srv.url = f"http://127.0.0.1:{srv.server_address[1]}"
        srv.log, srv.spec, srv.login_page = [], {}, login_page or FORM.format("/login")
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        started.append(srv)
        return srv

    reset_cfg()
    runstate.reset()
    throttle.configure({"rate": {}})
    yield start
    for srv in started:
        srv.shutdown()
        srv.server_close()
    reset_cfg()


@pytest.fixture
def app(make_app):
    return make_app()


def _run(tmp_path, argv):
    outdir = tmp_path / "out"
    code = controller.run(build_parser().parse_args(
        [*argv, "--out", str(outdir), "--no-banner", "--no-progress", "--no-color", "--max-rps", "0"]))
    folders = list(outdir.glob("*")) if outdir.exists() else []
    data = json.loads((folders[0] / "findings.json").read_text()) if folders else {}
    return data.get("findings", []), code


def test_dropped_login_request_is_sent_once_more(app, monkeypatch):
    import requests
    real, sent = throttle.HTTPAdapter.send, []

    def flaky(self, request, **kw):
        sent.append(request.method)
        if request.method == "POST" and sent.count("POST") == 1:
            raise requests.exceptions.ConnectionError("connection reset")
        return real(self, request, **kw)
    monkeypatch.setattr(throttle.HTTPAdapter, "send", flaky)
    assert login(sessions.build_session(), app.url, "admin", "s3cret", "/login")


# --- which form, which host -------------------------------------------------

def test_login_uses_the_form_with_the_password_field(make_app):
    # A search box in the page header used to be picked as the login form
    app = make_app(SEARCH + FORM.format("/login"))
    assert login(sessions.build_session(), app.url, "admin", "s3cret", "/login")


def test_login_prefers_the_login_form_over_a_register_form(make_app):
    register = ("<form method='post' action='/register'><input name='email'><input type='password' name='p1'>"
                "<input type='password' name='p2'></form>")
    app = make_app(register + FORM.format("/login"))
    assert login(sessions.build_session(), app.url, "admin", "s3cret", "/login")
    assert not [r for r in app.log if r[1].startswith("/register")]


def test_credentials_are_not_sent_to_another_host(make_app):
    other = make_app()
    app = make_app(FORM.format(other.url.replace("127.0.0.1", "localhost") + "/login"))
    assert not login(sessions.build_session(), app.url, "admin", "s3cret", "/login")
    assert other.log == []
    assert any("credentials were not sent" in p for p in runstate.problems())


def test_credentials_are_not_sent_to_another_port(make_app):
    other = make_app()
    app = make_app(FORM.format(other.url + "/login"))
    assert not login(sessions.build_session(), app.url, "admin", "s3cret", "/login")
    assert other.log == []
    # Naming it as the login page is another matter
    assert login(sessions.build_session(), app.url, "admin", "s3cret", app.url + "/login") is False
    assert login(sessions.build_session(), app.url, "admin", "s3cret", other.url + "/login")


def test_login_never_moves_from_https_to_http():
    from fuzzbucket.auth.auth import _may_receive_credentials as ok
    assert ok("https://app.test/do", "https://app.test/login")
    assert ok("https://app.test/do", "https://sso.test/login", "https://app.test/")
    assert not ok("http://app.test/do", "https://app.test/login")
    assert not ok("https://evil.test/do", "https://app.test/login")


# --- JSON bodies, headers and cookies run logged in ---------------------------

TARGETS = {
    "json": lambda app: [f"{app.url}/api", "--data", '{"a": "1"}', "--checks", "sqli"],
    "header": lambda app: [f"{app.url}/item?id=1", "--inject-header", "X-A", "--checks", "sqli"],
    "cookie": lambda app: [f"{app.url}/item?id=1", "--inject-cookie", "theme", "--checks", "sqli"],
}


@pytest.mark.parametrize("kind", TARGETS)
def test_baseline_is_taken_logged_in(app, tmp_path, kind):
    # It was the login redirect, so every member page read as "confirmed" SQLi
    findings, code = _run(tmp_path, TARGETS[kind](app) + AUTH + GOOD)
    assert findings == []
    assert code == 0


@pytest.mark.parametrize("argv", [
    *TARGETS.values(),
    lambda app: [f"{app.url}/item?id=FUZZ", "--checks", "xss"],
    lambda app: [f"{app.url}/item?id=FUZZ", "--checks", "traversal-params"],
], ids=[*TARGETS, "fuzz-xss", "fuzz-traversal"])
def test_wrong_password_stops_the_run(app, tmp_path, argv):
    findings, code = _run(tmp_path, argv(app) + AUTH + WRONG)
    assert (findings, code) == ([], 2)
    assert not [r for r in app.log if r[1].startswith(("/api", "/item"))]


def test_page_that_stays_logged_out_is_a_problem(app, tmp_path):
    # Still 401 after a good re-login: nothing was tested, so not exit 0
    _findings, code = _run(tmp_path, [f"{app.url}/denied?q=1", "--checks", "xss,sqli"] + AUTH + GOOD)
    assert code == 2


# --- the browser login ---------------------------------------------------------

@pytest.mark.parametrize("password,button,ok", [
    ("s3cret", "<button name='go'>Log in</button>", True),
    ("s3cret", "<button type='submit'>Log in</button>", True),
    ("s3cret", "<button type='button' onclick='this.form.submit()'>Log in</button>", True),
    ("nope", "<button name='go'>Log in</button>", False),
], ids=["named-button", "plain-button", "script-button", "wrong-password"])
def test_browser_login_finds_the_form_and_judges_the_page(make_app, password, button, ok):
    # It needed a button called Login. A changed URL counted as success, and a
    # wrong password lands on ?error=1
    pytest.importorskip("selenium")
    from types import SimpleNamespace

    from fuzzbucket.auth.auth import selenium_login
    from fuzzbucket.core.scope import Scope
    from fuzzbucket.runtime.browser import start_browser
    app = make_app(SEARCH + FORM.format("/login").replace("</form>", button + "</form>"))
    browser = start_browser(SimpleNamespace(scope=Scope(), cfg=get_cfg(), util=SimpleNamespace(status=print)))
    if browser is None:
        pytest.skip("Chrome is not available")
    try:
        assert selenium_login(browser.driver, app.url, "admin", password, "/login") is ok
    finally:
        browser.close()


@pytest.mark.parametrize("page", [
    "<form method='post' action='{}/login'><input name='user'><input type='password' name='pass'><button>go</button></form>",
    "<form method='post' action='/login'><input name='user'><input type='password' name='pass'>"
    "<button formaction='{}/login'>go</button></form>",
    "<base href='{}/'><form method='post' action='login'><input name='user'><input type='password' name='pass'>"
    "<button>go</button></form>",
], ids=["action", "formaction", "base"])
def test_browser_login_does_not_type_the_password_for_another_host(make_app, page):
    pytest.importorskip("selenium")
    from types import SimpleNamespace

    from fuzzbucket.auth.auth import selenium_login
    from fuzzbucket.core.scope import Scope
    from fuzzbucket.runtime.browser import start_browser
    other = make_app()
    app = make_app(page.format(other.url))
    browser = start_browser(SimpleNamespace(scope=Scope(), cfg=get_cfg(), util=SimpleNamespace(status=print)))
    if browser is None:
        pytest.skip("Chrome is not available")
    try:
        assert not selenium_login(browser.driver, app.url, "admin", "s3cret", "/login")
        assert other.log == []
        assert browser.driver.execute_script("return document.querySelector('[name=pass]').value") == ""
    finally:
        browser.close()
    assert any("credentials were not sent" in p for p in runstate.problems())


# --- the target's credentials stay with the target ----------------------------

def test_oob_poll_does_not_get_the_target_credentials(make_app, tmp_path):
    app, collaborator = make_app(), make_app()
    _run(tmp_path, [f"{app.url}/open?q=1", "--oob-host", "oob.test", "--oob-poll", f"{collaborator.url}/open",
                    "-H", "Authorization: Bearer secret", "--cookie", "sid=live"])
    assert any(r[2].get("Authorization") == "Bearer secret" for r in app.log)
    assert collaborator.log
    for _m, _p, headers, _b in collaborator.log:
        assert "Authorization" not in headers and "Cookie" not in headers


def test_password_in_the_url_is_sent_as_a_header_and_never_written(app, tmp_path, capsys):
    # http://user:pass@host put the password in the console, the audit log,
    # the folder name and every report
    findings, code = _run(tmp_path, [app.url.replace("//", "//admin:hunt%21er2@") + "/open?q=1", "--checks", "xss"])
    assert (findings, code) == ([], 0)
    assert {r[2].get("Authorization") for r in app.log} == {"Basic " + b64encode(b"admin:hunt!er2").decode()}
    folder = next((tmp_path / "out").iterdir())
    written = capsys.readouterr().out + folder.name + "".join(f.read_text() for f in folder.iterdir())
    assert "er2" not in written and "admin" not in written


def test_spec_host_does_not_get_the_target_credentials(make_app, tmp_path):
    app, docs = make_app(), make_app()
    docs.spec = {"openapi": "3.0.0", "paths": {"/open": {"get": {"parameters": [
        {"name": "q", "in": "query", "schema": {"type": "string"}},
        {"name": "X-Tenant", "in": "header", "schema": {"type": "string", "example": "acme"}}]}}}}
    spec_url = docs.url.replace("127.0.0.1", "localhost") + "/spec.json"
    _run(tmp_path, ["--openapi", spec_url, "--base-url", app.url, "--checks", "xss",
                    "-H", "Authorization: Bearer secret"])
    assert "Authorization" not in docs.log[0][2]
    assert app.log and all(r[2].get("Authorization") == "Bearer secret" for r in app.log)
    # and the header the operation declares goes with every check
    assert all(r[2].get("X-Tenant") == "acme" for r in app.log)
