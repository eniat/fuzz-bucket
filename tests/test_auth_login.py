"""
    HTTP form login (auth.login / build_sessions) against a small app with a
    CSRF token and non-default field names, plus an end-to-end --auth run where
    the vulnerable page is only reachable once logged in.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest
import requests

from fuzzbucket.auth import auth
from fuzzbucket.core import controller
from fuzzbucket.core.cli import build_parser
from fuzzbucket.core.utility import reset_cfg
from fuzzbucket.runtime import redirects

CSRF = "tok-7f3a"
SID = "sid=abc123"

LOGIN_FORM = (
    "<html><body>{msg}<form method='post' action='{action}'>"
    f"<input type='hidden' name='csrf' value='{CSRF}'>"
    "<input type='text' name='email'><input type='password' name='pass'>"
    "<input type='submit' name='signin' value='Sign in'></form></body></html>"
)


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

    def _authed(self):
        return SID in (self.headers.get("Cookie") or "")

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/login":
            return self._send(LOGIN_FORM.format(msg="", action="/session"))
        if u.path == "/login-200":
            # success is a 200, and the login page then shows no form
            if self._authed():
                return self._send("<html>Already signed in</html>")
            return self._send(LOGIN_FORM.format(msg="", action="/session-200"))
        if u.path in ("/login-prg", "/signin"):
            # always shows the form, even when logged in (DVWA does this)
            return self._send(LOGIN_FORM.format(msg="", action="/session-prg?from=" + u.path))
        if u.path == "/old-login":
            return self._send("", 302, {"Location": "/signin"})
        if u.path == "/landing":
            # an app whose front page carries the login box until you are in
            if not self._authed():
                return self._send(LOGIN_FORM.format(msg="Invalid login", action="/session-landing"))
            return self._send("<form><input type='hidden' name='email' value='a@b.c'>"
                              "<input type='password' name='new'></form>")
        if u.path == "/login-landing":
            return self._send(LOGIN_FORM.format(msg="", action="/session-landing"))
        if u.path == "/secure-prg":
            if not self._authed():
                return self._send("", 302, {"Location": "/login-prg"})
            return self._send(f"<html><body>Results for {q.get('q', '')}</body></html>")
        if u.path == "/secure":
            if not self._authed():
                return self._send("", 302, {"Location": "/login"})
            return self._send(f"<html><body>Results for {q.get('q', '')}</body></html>")
        return self._send("not found", 404)

    def do_POST(self):
        u = urlparse(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        f = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}
        good = f.get("csrf") == CSRF and f.get("email") == "admin" and f.get("pass") == "s3cret"
        if u.path == "/session":
            if good:
                return self._send("", 302, {"Location": "/secure", "Set-Cookie": f"{SID}; Path=/"})
            return self._send(LOGIN_FORM.format(msg="Invalid login", action="/session"))
        if u.path == "/session-200":
            if good:
                return self._send("<html>Welcome</html>", 200, {"Set-Cookie": f"{SID}; Path=/"})
            return self._send(LOGIN_FORM.format(msg="Invalid login", action="/session-200"))
        if u.path == "/session-prg":
            # post-redirect-get: a wrong password is a 302 too
            if good:
                return self._send("", 302, {"Location": "/secure?q=1", "Set-Cookie": f"{SID}; Path=/"})
            return self._send("", 302, {"Location": parse_qs(u.query)["from"][0] + "?error=1"})
        if u.path == "/session-landing":
            extra = {"Set-Cookie": f"{SID}; Path=/"} if good else {}
            return self._send("", 302, {"Location": "/landing", **extra})
        return self._send("ok")


@pytest.fixture(scope="module")
def app():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture(autouse=True)
def _clean_cfg():
    reset_cfg()
    yield
    reset_cfg()


def test_login_detects_fields_and_sends_csrf(app):
    s = requests.Session()
    assert auth.login(s, app, "admin", "s3cret", "/login") is True
    assert s.cookies.get("sid") == "abc123"
    assert "Results for" in s.get(f"{app}/secure?q=x").text


def test_wrong_password_is_a_failed_login(app):
    s = requests.Session()
    assert auth.login(s, app, "admin", "nope", "/login") is False
    assert "sid" not in s.cookies


@pytest.mark.parametrize("login_path", ["/login-prg", "/old-login", "/login-landing"])
def test_redirect_after_wrong_password_is_a_failed_login(app, login_path):
    # back to the login page, back to a login page that moved, and on to a
    # page that shows the login box itself
    s = requests.Session()
    assert auth.login(s, app, "admin", "nope", login_path) is False
    assert "sid" not in s.cookies


@pytest.mark.parametrize("login_path", ["/login-prg", "/old-login", "/login-landing"])
def test_redirect_after_right_password_is_a_login(app, login_path):
    # /landing holds a change-password form, which is not a login form
    s = requests.Session()
    assert auth.login(s, app, "admin", "s3cret", login_path) is True
    assert s.cookies.get("sid") == "abc123"


def test_login_redirect_out_of_scope_is_not_followed(app):
    # Judged by its address: the login page means failed, anything else passes
    redirects.set_redirect_guard(lambda _src, _dst: False)
    try:
        assert auth.login(requests.Session(), app, "admin", "nope", "/login-prg") is False
        assert auth.login(requests.Session(), app, "admin", "s3cret", "/login-prg") is True
    finally:
        redirects.set_redirect_guard(None)


def test_login_page_error_is_a_failed_login(app):
    assert auth.login(requests.Session(), app, "admin", "s3cret", "/missing") is False


def test_login_success_without_redirect(app):
    s = requests.Session()
    assert auth.login(s, app, "admin", "s3cret", "/login-200") is True
    assert s.cookies.get("sid") == "abc123"


def test_explicit_field_names_win_over_detection(app):
    # A wrong override must be used as given, so this login fails
    s = requests.Session()
    ok = auth.login(s, app, "admin", "s3cret", "/login", selectors={"username_field": "user"})
    assert ok is False


def test_build_sessions_logs_each_session_in(app):
    pool = auth.build_sessions(True, "admin", "s3cret", app, "/login",
                               desired_tasks=4, threads_per_sess=2)
    assert len(pool) == 2
    assert all(s.cookies.get("sid") == "abc123" for s in pool)


def test_build_sessions_drops_sessions_that_cannot_log_in(app):
    assert auth.build_sessions(True, "admin", "nope", app, "/login",
                               desired_tasks=2, threads_per_sess=1) == []


def _run(tmp_path, argv):
    outdir = tmp_path / "out"
    argv = list(argv) + ["--out", str(outdir), "--no-banner", "--no-progress",
                         "--no-color", "--max-rps", "0"]
    code = controller.run(build_parser().parse_args(argv))
    folders = sorted(outdir.glob("*")) if outdir.exists() else []
    data = json.loads((folders[-1] / "findings.json").read_text()) if folders else {}
    return data.get("findings", []), code


def test_auth_run_reaches_the_page_behind_login(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/secure?q=1", "--checks", "xss", "--auth",
                                     "--username", "admin", "--password", "s3cret",
                                     "--login-path", "/login"])
    assert any(f["type"].startswith("xss") and f["param"] == "q" for f in findings), findings
    assert code == 1


@pytest.mark.parametrize("extra", [[], ["--use-crawler", "-m", "static"]])
def test_wrong_password_run_is_never_clean(app, tmp_path, extra):
    # A redirecting login used to pass as logged in and exit 0
    findings, code = _run(tmp_path, [f"{app}/secure-prg?q=1", "--checks", "sqli,xss", "--auth",
                                     "--username", "admin", "--password", "nope",
                                     "--login-path", "/login-prg"] + extra)
    assert findings == []
    assert code == 2


def test_crawl_with_a_wrong_password_is_never_clean(app):
    # No checks picked, so only the crawler logs in
    argv = [f"{app}/secure-prg", "-m", "static", "--auth", "--username", "admin", "--password", "nope",
            "--login-path", "/login-prg", "--no-banner", "--no-progress", "--no-color", "--max-rps", "0"]
    assert controller.run(build_parser().parse_args(argv)) == 2


def test_right_password_on_a_redirecting_login_finds_the_bug(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/secure-prg?q=1", "--checks", "xss", "--auth",
                                     "--username", "admin", "--password", "s3cret",
                                     "--login-path", "/login-prg"])
    assert any(f["type"].startswith("xss") and f["param"] == "q" for f in findings), findings
    assert code == 1


def test_run_without_auth_does_not_see_the_page(app, tmp_path):
    findings, _code = _run(tmp_path, [f"{app}/secure?q=1", "--checks", "xss"])
    assert not [f for f in findings if f["type"].startswith("xss")]


def test_the_login_goes_where_the_base_of_the_page_says(monkeypatch):
    from offline import install, path
    page = ("<base href='/app/'><form method='post' action='login'><input name='user'>"
            "<input type='password' name='pass'></form>")

    def app(req):
        if req.method == "POST":
            return (302, {"Location": "/home"}, "") if path(req) == "/app/login" else (404, {}, "")
        return 200, {}, page if path(req) == "/login" else "<p>hello</p>"
    install(monkeypatch, app)
    assert auth.login(requests.Session(), "http://t.test/", "bob", "x", "/login")
