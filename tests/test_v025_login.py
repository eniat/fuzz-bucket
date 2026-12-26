"""
    Regression tests for the 0.2.5 fix to repeated logins: a password the target
    turned down is sent once, not once per session, phase and check.
"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from fuzzbucket.adapters.auth_default import DefaultAuth
from fuzzbucket.core import controller
from fuzzbucket.core.cli import build_parser
from fuzzbucket.runtime import engine, session_guard, throttle

LOGIN = "<form method='post' action='/login'><input name='user'><input type='password' name='pass'></form>"
LINKS = "".join(f"<a href='/p{n}?id={n}'>x</a>" for n in range(12))
FORMS = "".join(f"<form action='/f{n}'><input name='q'></form>" for n in range(12))


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _handle(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        self.server.log.append((self.command, self.path))
        code, extra = 200, {}
        body = LOGIN if self.path.startswith("/login") else f"<html>{LINKS}{FORMS}</html>"
        if self.command == "POST" and self.path == "/login":
            code = 302
            good = "pass=good" in raw
            extra = {"Location": "/", "Set-Cookie": "sid=1"} if good else {"Location": "/login"}
        data = body.encode()
        self.send_response(code)
        for k, v in {"Content-Type": "text/html", "Content-Length": str(len(data)), **extra}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _handle


@pytest.fixture
def app():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.url, srv.log = f"http://127.0.0.1:{srv.server_address[1]}", []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _logins(app):
    return app.log.count(("POST", "/login"))


def _args(password):
    return SimpleNamespace(auth=True, username="u", password=password, login_path="/login", start_url="http://t/")


def _run(app, argv, password):
    return controller.run(build_parser().parse_args(
        [*argv, "--auth", "--username", "u", "--password", password, "--login-path", "/login",
         "--no-banner", "--no-progress", "--no-color", "--max-rps", "0"]))


@pytest.mark.parametrize("argv", [
    ["{url}/", "--use-crawler", "-m", "static", "--checks", "sqli,xss,traversal,cmdi", "--mine"],
    ["{url}/p1?id=1", "--checks", "all"],
    ["{url}/save", "--data", "a=1&b=2", "--checks", "sqli,xss", "--inject-header", "X-Id"],
], ids=["crawl", "targeted", "form"])
def test_a_wrong_password_is_sent_once(app, argv):
    assert _run(app, [a.replace("{url}", app.url) for a in argv], "bad") == 2
    assert _logins(app) == 1


def test_the_session_pool_stops_at_the_first_refusal(app):
    with engine.activate():
        throttle.configure({})
        session_guard.configure(_args("bad"))
        auth = DefaultAuth(util=SimpleNamespace(status=lambda *a: None))
        for _phase in range(3):
            assert not auth.build_sessions(True, "u", "bad", app.url, "/login", desired_tasks=20, threads_per_sess=2,
                                           max_sess=8)
        assert session_guard.is_dead()
    assert _logins(app) == 1


def test_a_good_password_still_logs_every_session_in(app):
    with engine.activate():
        throttle.configure({})
        session_guard.configure(_args("good"))
        auth = DefaultAuth(util=SimpleNamespace(status=lambda *a: None))
        for _phase in range(2):
            assert len(auth.build_sessions(True, "u", "good", app.url, "/login", desired_tasks=6, threads_per_sess=2,
                                           max_sess=3)) == 3
    assert _logins(app) == 6


def test_a_login_that_worked_may_be_repeated_after_a_failure():
    session_guard.configure(_args("good"))
    session_guard.note_login("http", True)
    session_guard.note_login("http", False)
    assert session_guard.may_login("http")
    session_guard.note_login("browser", False)
    assert not session_guard.may_login("browser")
    session_guard.configure(SimpleNamespace(auth=False))
    assert session_guard.may_login("browser")
