"""
    --auth with only the active checks, OOB or OpenAPI path parameters: these
    build their own session, so it has to be logged in like the fuzzers' are.
    Every page of the fixture app needs a login, and its q/id values are
    evaluated as a template so there is one real bug to find behind it.
"""
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

import pytest

from fuzzbucket.core import controller
from fuzzbucket.core.cli import build_parser
from fuzzbucket.core.utility import reset_cfg

LOGIN_FORM = ("<form method='post' action='/login'><input name='user'>"
              "<input type='password' name='pass'></form>")
AUTH = ["--auth", "--username", "admin", "--login-path", "/login"]
GOOD, WRONG = ["--password", "s3cret"], ["--password", "nope"]


def _render(value):
    return re.sub(r"\{\{(\d+)\*(\d+)\}\}", lambda m: str(int(m[1]) * int(m[2])), str(value))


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
        srv = self.server
        u = urlparse(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()

        if u.path == "/login":
            if self.command == "GET":
                return self._send(LOGIN_FORM)
            f = {k: v[0] for k, v in parse_qs(raw).items()}
            srv.logins += 1
            if (f.get("user"), f.get("pass")) != ("admin", "s3cret"):
                return self._send("", 302, {"Location": "/login?error=1"})
            srv.sid = f"live{srv.logins}"
            return self._send("", 302, {"Location": "/", "Set-Cookie": f"sid={srv.sid}; Path=/"})

        # A stale sid next to the live one counts as logged out
        sids = re.findall(r"sid=(\w+)", self.headers.get("Cookie") or "")
        authed = srv.sid is not None and sids == [srv.sid]
        if u.path != "/":
            srv.hits.append((self.command, u.path, authed))
            if srv.drop_after and len(srv.hits) == srv.drop_after:
                srv.sid = None      # the session expires after this answer
        if not authed:
            return self._send("", 302, {"Location": "/login"})

        if u.path == "/":
            return self._send("<a href='/item?q=1'>item</a><form method='post' action='/form'>"
                              "<input name='q' value='1'></form>")
        if u.path == "/denied":
            return self._send("no", 401)
        if u.path.startswith("/users/"):
            return self._send(f"<p>User {_render(unquote(u.path[7:]))}</p>")
        if u.path == "/api":
            return self._send(f"<p>{_render(json.loads(raw)['q'])}</p>")
        q = parse_qs(raw if self.command == "POST" else u.query).get("q", [""])[0]
        return self._send(f"<p>{_render(q)}</p>")

    do_GET = do_POST = _handle


@pytest.fixture
def app():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.sid, srv.logins, srv.hits, srv.drop_after = None, 0, [], 0
    srv.url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    reset_cfg()
    yield srv
    srv.shutdown()
    srv.server_close()
    reset_cfg()


@pytest.fixture
def spec(app, tmp_path):
    path = tmp_path / "spec.json"
    path.write_text(json.dumps({
        "openapi": "3.0.0", "servers": [{"url": app.url}],
        "paths": {"/users/{id}": {"get": {"parameters": [
            {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}]}}},
    }))
    return str(path)


def _run(tmp_path, argv):
    outdir = tmp_path / "out"
    argv = list(argv) + ["--out", str(outdir), "--no-banner", "--no-progress", "--no-color", "--max-rps", "0"]
    code = controller.run(build_parser().parse_args(argv))
    data = json.loads((next(outdir.glob("*")) / "findings.json").read_text())
    return {(f["type"], f["method"], f["param"]) for f in data["findings"]}, code


def _argv(kind, app, spec):
    return {
        "query": [f"{app.url}/item?q=1", "--checks", "ssti"],
        "form": [f"{app.url}/form", "--data", "q=1", "--checks", "ssti"],
        "json": [f"{app.url}/api", "--data", '{"q": "1"}', "--checks", "ssti"],
        "openapi": ["--openapi", spec, "--checks", "ssti"],
        "oob": [f"{app.url}/item?q=1", "--oob-host", "oob.test"],
    }[kind]


@pytest.mark.parametrize("kind,found", [
    ("query", ("ssti", "GET", "q")),
    ("form", ("ssti", "POST", "q")),
    ("json", ("ssti", "POST", "q")),
    ("openapi", ("ssti", "GET", "path:id")),
])
def test_active_checks_log_in_and_find_the_bug(app, spec, tmp_path, kind, found):
    findings, code = _run(tmp_path, _argv(kind, app, spec) + AUTH + GOOD)
    assert findings == {found}
    assert code == 1
    assert all(authed for _m, _p, authed in app.hits)


@pytest.mark.parametrize("kind", ["query", "form", "json", "openapi", "oob"])
def test_wrong_password_is_never_clean(app, spec, tmp_path, kind):
    # Used to exit 0 without a single login attempt
    findings, code = _run(tmp_path, _argv(kind, app, spec) + AUTH + WRONG)
    assert findings == set()
    assert code == 2
    assert app.hits == []       # no payload goes to a logged-out page
    assert app.logins == 1      # and the bad password is not tried again


def test_oob_payloads_are_sent_logged_in(app, spec, tmp_path):
    _findings, code = _run(tmp_path, _argv("oob", app, spec) + AUTH + GOOD)
    assert code == 0
    assert app.hits and all(authed for _m, _p, authed in app.hits)


def test_crawled_points_are_checked_logged_in(app, tmp_path):
    argv = [f"{app.url}/", "--use-crawler", "-m", "static", "--checks", "ssti"] + AUTH
    findings, code = _run(tmp_path, argv + GOOD)
    assert findings == {("ssti", "GET", "q"), ("ssti", "POST", "q")}
    assert code == 1


def test_dropped_session_is_logged_back_in(app, tmp_path):
    # The session expires after the baseline, so the payload is answered with a
    # redirect to the login page: it has to be resent, not read as "no bug"
    app.drop_after = 1
    findings, code = _run(tmp_path, [f"{app.url}/item?q=1", "--checks", "ssti"] + AUTH + GOOD)
    assert findings == {("ssti", "GET", "q")}
    assert code == 1
    assert app.logins == 2


def test_page_refused_even_when_logged_in_is_not_clean(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app.url}/denied?q=1", "--checks", "ssti"] + AUTH + GOOD)
    assert findings == set()
    assert code == 2


def test_stale_request_file_cookie_does_not_undo_the_login(app, tmp_path):
    req = tmp_path / "req.txt"
    req.write_text(f"GET /item?q=1 HTTP/1.1\nHost: {urlparse(app.url).netloc}\nCookie: sid=stale; lang=en\n\n")
    findings, code = _run(tmp_path, ["-r", str(req), "--checks", "ssti"] + AUTH + GOOD)
    assert findings == {("ssti", "GET", "q")}
    assert code == 1


def test_no_auth_means_no_login(app, tmp_path):
    _run(tmp_path, [f"{app.url}/item?q=1", "--checks", "ssti"])
    assert app.logins == 0
    assert app.hits
