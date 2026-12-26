"""
    --cookie and -r cookies must reach every request a phase sends. The session
    pool used to clear them, so an authenticated run fuzzed logged-out pages.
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
from fuzzbucket.core.utility import get_cfg, reset_cfg
from fuzzbucket.runtime import throttle

LOG = []
LOCK = threading.Lock()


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

    def _record(self):
        cookie = self.headers.get("Cookie") or ""
        with LOCK:
            LOG.append((self.command, self.path, cookie))
        return cookie

    def do_GET(self):
        cookie = self._record()
        u = urlparse(self.path)
        if u.path == "/login":
            # hands every visitor a new session id, like PHP does
            return self._send("<form method='post' action='/login'><input name='user'>"
                              "<input type='password' name='pass'></form>",
                              headers={"Set-Cookie": "sid=fresh; Path=/"})
        if "sid=good" not in cookie:
            return self._send("<p>please log in</p>")
        q = parse_qs(u.query).get("q", [""])[0]
        return self._send(f"<html><body>Results for {q}</body></html>")

    def do_POST(self):
        self._record()
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if urlparse(self.path).path == "/login":
            return self._send("", 302, {"Location": "/home", "Set-Cookie": "sid=good; Path=/"})
        return self._send("<p>ok</p>")


@pytest.fixture(scope="module")
def app():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture(autouse=True)
def _clean():
    reset_cfg()
    with LOCK:
        LOG.clear()
    yield
    throttle.configure(get_cfg())
    reset_cfg()


def _run(tmp_path, argv):
    outdir = tmp_path / "out"
    argv = list(argv) + ["--out", str(outdir), "--no-banner", "--no-progress",
                         "--no-color", "--max-rps", "0"]
    code = controller.run(build_parser().parse_args(argv))
    folders = sorted(outdir.glob("*"))
    return json.loads((folders[-1] / "findings.json").read_text())["findings"], code


@pytest.mark.parametrize("argv", [
    ["--checks", "sqli,xss,traversal,traversal-params"],
    ["--checks", "sqli,xss", "--data", "q=1"],
])
def test_cookie_flag_is_on_every_request(app, tmp_path, argv):
    _run(tmp_path, [f"{app}/search?q=1", "--cookie", "sid=good"] + argv)
    assert len(LOG) > 10
    assert [r for r in LOG if "sid=good" not in r[2]] == []


def test_cookie_flag_reaches_the_page_behind_login(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/search?q=1", "--checks", "xss", "--cookie", "sid=good"])
    assert any(f["type"].startswith("xss") and f["param"] == "q" for f in findings), findings
    assert code == 1


def test_request_file_cookies_are_on_every_request(app, tmp_path):
    req = tmp_path / "req.txt"
    host = app.split("//", 1)[1]
    req.write_text(f"GET /search?q=1 HTTP/1.1\nHost: {host}\nCookie: sid=good; theme=dark\n\n")
    _run(tmp_path, ["-r", str(req), "--checks", "sqli"])
    assert len(LOG) > 5
    assert [r for r in LOG if "sid=good" not in r[2] or "theme=dark" not in r[2]] == []


def test_login_replaces_a_stale_cookie_of_the_same_name(app):
    # --auth with an old session id in --cookie: only the target's own id may
    # be sent after login, and unrelated cookies stay
    throttle.configure(get_cfg(), cookies={"sid": "stale", "security": "low"})
    pool = auth.build_sessions(True, "u", "p", app, "/login", desired_tasks=1, threads_per_sess=1)
    assert len(pool) == 1
    LOG.clear()
    pool[0].get(f"{app}/search?q=1")
    sent = LOG[-1][2]
    assert "sid=good" in sent and "security=low" in sent
    assert sent.count("sid=") == 1


def test_sessions_without_cookies_stay_empty(app):
    throttle.configure(get_cfg())
    pool = auth.build_sessions(False, None, None, app, None, desired_tasks=2, threads_per_sess=1)
    assert len(pool) == 2
    assert all(isinstance(s, requests.Session) and not list(s.cookies) for s in pool)
