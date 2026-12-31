"""
    Regression tests for the engagement-readiness fixes: the safety guardrails
    (crawler form/asset gating, scope, denylist), error handling and exit
    codes, session-drop handling, and report hygiene. Everything binds
    127.0.0.1 (stdlib http.server) and needs no browser.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest
import requests

from fuzzbucket.core import controller, report
from fuzzbucket.core.base_fuzzer import AbstractFuzzer
from fuzzbucket.core.cli import build_parser
from fuzzbucket.core.reporting import Finding
from fuzzbucket.core.run_options import Options
from fuzzbucket.runtime import session_guard

LOG = []
LOCK = threading.Lock()

HOME = ("<html><body>"
        "<a href='/account'>account</a> <a href='/item?id=1'>item</a> <a href='/about/team'>team</a>"
        "<a href='http://localhost:1/elsewhere?y=1'>other host</a>"
        "<img src='/api/delete?id=7'>"
        "</body></html>")
ACCOUNT = ("<html><body><form method='post' action='/account/update'>"
           "<input name='display_name' value='a'><input type='password' name='current_password'>"
           "<input type='password' name='new_password'><input type='submit' name='save' value='Save'>"
           "</form></body></html>")


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, code=200):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        with LOCK:
            LOG.append(("GET", u.path, u.query, self.headers.get("User-Agent", "")))
        if u.path == "/public/redirect-out":
            self.send_response(302)
            self.send_header("Location", "/admin/redirected")
            self.end_headers()
            return
        if u.path in ("/public/jump", "/public/away", "/public/hop"):
            port = self.server.server_address[1]
            dest = {"/public/jump": "/admin/redirected",
                    "/public/away": f"http://localhost:{port}/public/offhost",
                    "/public/hop": "/public/landing"}[u.path]
            self.send_response(302)
            self.send_header("Location", dest)
            self.end_headers()
            return
        if u.path == "/public/redirect-in":
            self.send_response(302)
            self.send_header("Location", "/public/landing")
            self.end_headers()
            return
        if u.path == "/":
            return self._send(HOME)
        if u.path == "/account":
            return self._send(ACCOUNT)
        if u.path == "/item":
            v = parse_qs(u.query).get("id", ["1"])[0]
            if "'" in v:
                return self._send("You have an error in your SQL syntax near ''' at line 1", 500)
            return self._send("<p>item</p>")
        return self._send("<p>ok</p>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        with LOCK:
            LOG.append(("POST", urlparse(self.path).path, "", ""))
        return self._send("<p>done</p>")


@pytest.fixture(scope="module")
def app():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    host, port = srv.server_address
    yield f"http://{host}:{port}"
    srv.shutdown()


def _run(tmp_path, argv):
    outdir = tmp_path / "out"
    argv = list(argv) + ["--out", str(outdir), "--no-banner", "--no-progress", "--no-color", "--max-rps", "0"]
    with LOCK:
        LOG.clear()
    code = controller.run(build_parser().parse_args(argv))
    folders = sorted(outdir.glob("*")) if outdir.exists() else []
    data = json.loads((folders[-1] / "findings.json").read_text()) if folders and (folders[-1] / "findings.json").exists() else {}
    with LOCK:
        log = list(LOG)
    return data, code, log


def test_crawler_never_submits_password_forms_or_fetches_denylisted_assets(app, tmp_path):
    _data, _code, log = _run(tmp_path, [f"{app}/", "-c", "-m", "static", "--checks", "xss"])
    assert not [r for r in log if r[0] == "POST"], "crawler submitted a form with password fields"
    assert not [r for r in log if r[1] == "/api/delete"], "crawler fetched a denylisted <img> URL"
    assert not [r for r in log if r[1] == "/elsewhere"], "an off-site link was fuzzed on the target"


def test_safe_means_no_post_at_all(app, tmp_path):
    _data, _code, log = _run(tmp_path, [f"{app}/", "-c", "-m", "static", "--checks", "xss,sqli", "--safe"])
    assert not [r for r in log if r[0] == "POST"]


def test_scope_confines_crawl_and_traversal(app, tmp_path):
    _data, _code, log = _run(tmp_path, [f"{app}/about/team", "-c", "-m", "static",
                                        "--checks", "traversal", "--scope", "/about"])
    # A payload may climb out of the directory with ../, which is what it is for
    climbed = {"/etc/passwd", "/boot.ini"}
    assert log and {r[1] for r in log if not r[1].startswith("/about")} <= climbed, sorted({r[1] for r in log})
    assert "/about/team" in {r[1] for r in log}


@pytest.mark.parametrize("flag", ["--scope", "--exclude", "--allow"])
def test_bad_regex_refuses_to_start(app, tmp_path, flag):
    _data, code, log = _run(tmp_path, [f"{app}/", "-c", "-m", "static", flag, "about("])
    assert code == 2 and not log


def test_targeted_out_of_scope_sends_nothing(app, tmp_path):
    _data, code, log = _run(tmp_path, [f"{app}/item?id=1", "--checks", "ssti,sqli", "--scope", "/about"])
    assert code == 2 and not log


def test_error_based_sqli_on_http_500_is_found(app, tmp_path):
    data, code, _log = _run(tmp_path, [f"{app}/item?id=1", "--checks", "sqli"])
    hits = [f for f in data.get("findings", []) if "sqli" in f["type"] and f.get("param") == "id"]
    assert hits and code == 1


def test_unreachable_target_exits_2(tmp_path):
    _data, code, _log = _run(tmp_path, ["http://127.0.0.1:1/?id=1", "--checks", "sqli", "--retries", "0"])
    assert code == 2


def test_malformed_request_file_exits_2(app, tmp_path):
    req = tmp_path / "bad.req"
    req.write_text(f"POST /item HTTP/1.1\r\nHost: {urlparse(app).netloc}\r\nid=1")
    _data, code, log = _run(tmp_path, ["-r", str(req), "--checks", "sqli"])
    assert code == 2 and not log


def test_every_request_identifies_as_fuzzbucket(app, tmp_path):
    from fuzzbucket import __version__
    _data, _code, log = _run(tmp_path, [f"{app}/item?id=1", "--checks", "sqli,ssti"])
    assert log and all(r[3].startswith(f"FuzzBucket/{__version__}") for r in log)


def test_evidence_redacts_credentials():
    req = requests.Request("GET", "http://127.0.0.1/x", headers={
        "Authorization": "Bearer SECRET", "Cookie": "sid=abc", "X-Other": "keep"}).prepare()
    res = requests.Response()
    res.status_code = 200
    res.request = req
    res._content = b"ok"
    report.set_redaction(True)
    ev = report.build_evidence(res)
    assert "SECRET" not in json.dumps(ev) and "sid=abc" not in json.dumps(ev)
    assert ev["request"]["headers"]["X-Other"] == "keep"


class _Fuzzer(AbstractFuzzer):
    """Minimal fuzzer that answers from a scripted list of responses."""
    ctx = None

    def __init__(self, responses):
        super().__init__(base_url="http://127.0.0.1/", session=requests.Session())
        self.responses = list(responses)
        self.seen = []

    def prepare(self, ctx):
        pass

    def run(self, ctx=None):
        return []

    def send_request(self, method, url, **kwargs):
        return self.responses.pop(0) if self.responses else None

    def analyze_response(self, response, meta):
        self.seen.append(response.status_code)
        return None


def _resp(code, location=None):
    r = requests.Response()
    r.status_code = code
    r._content = b""
    r.url = "http://127.0.0.1/x"
    if location:
        r.headers["Location"] = location
    return r


def test_runbatch_analyses_error_responses():
    f = _Fuzzer([_resp(500), _resp(404)])
    f.run_batch([("GET", "http://127.0.0.1/x", {}, {}), ("GET", "http://127.0.0.1/y", {}, {})], concurrency=1)
    assert sorted(f.seen) == [404, 500]


def test_logged_out_response_is_never_analysed(monkeypatch):
    session_guard.configure(Options(auth=True, username="u", password="p", login_path="/login",
                                    start_url="http://127.0.0.1/"))
    monkeypatch.setattr(session_guard, "recover", lambda session, ctx: False)
    try:
        f = _Fuzzer([_resp(302, "/login")])
        f.run_batch([("GET", "http://127.0.0.1/x", {}, {})], concurrency=1)
        assert f.seen == [], "a logged-out redirect was analysed as the app's answer"
    finally:
        session_guard.configure(Options())


def test_collapse_merges_contexts_and_keeps_confidence():
    from fuzzbucket.core.utility import collapse_duplicates
    a = Finding(type="xss_param", url="http://t/s", method="GET", param="q", indicator="attr_ctx")
    b = Finding(type="xss_param", url="http://t/s", method="GET", param="q", indicator="script_ctx")
    c = Finding(type="open_redirect", url="http://t/go", method="GET", param="next", indicator="meta", confidence="firm")
    out = collapse_duplicates([a, b, c])
    assert len(out) == 2
    xss = [f for f in out if f.type == "xss_param"][0]
    assert "attr_ctx" in xss.indicator and "script_ctx" in xss.indicator
    assert [f for f in out if f.type == "open_redirect"][0].confidence == "firm"


def test_endpoint_with_password_params_is_not_fuzzed():
    from fuzzbucket.core.scope import Scope
    s = Scope()
    assert not s.fuzz_allows_endpoint("http://t/profile/update", ["display_name", "new_password"])
    assert s.fuzz_allows_endpoint("http://t/search", ["q"])
    assert Scope(allow=["profile/update"]).fuzz_allows_endpoint("http://t/profile/update", ["new_password"])


def test_mining_does_not_turn_form_actions_into_get_endpoints():
    from fuzzbucket.core import mining
    html = "<form method='post' action='/profile/update'><input name='new_password'></form><a href='/item?id=1'>x</a>"
    eps = mining.mine_endpoints(html, base="http://t")
    assert not any("/profile/update" in e for e in eps)
    assert any("/item" in e for e in eps)


def test_scope_judges_the_path_actually_requested():
    from fuzzbucket.core.scope import Scope
    s = Scope(scope=["/about"])
    assert not s.allows_url("http://t/about/../../etc/passwd")
    assert s.allows_url("http://t/about/x/../team")


def test_static_crawler_does_not_follow_out_of_scope_redirect(app, tmp_path):
    _data, _code, log = _run(tmp_path, [f"{app}/public/redirect-out", "-c", "-m", "static",
                                        "--checks", "xss", "--scope", "/public"])
    assert ("GET", "/public/redirect-out") in [(r[0], r[1]) for r in log]
    assert not any(r[1] == "/admin/redirected" for r in log)


def test_static_crawler_follows_in_scope_redirect(app, tmp_path):
    _data, _code, log = _run(tmp_path, [f"{app}/public/redirect-in", "-c", "-m", "static",
                                        "--checks", "xss", "--scope", "/public"])
    assert any(r[1] == "/public/landing" for r in log)


def test_targeted_requests_never_follow_redirect_out_of_scope(app, tmp_path):
    # Targeted mode: baselines, probes and active checks all follow redirects,
    # none of them may reach a path outside --scope
    _data, _code, log = _run(tmp_path, [f"{app}/public/jump?id=1", "--checks", "all", "--scope", "/public"])
    assert any(r[1] == "/public/jump" for r in log)
    assert not any(r[1] == "/admin/redirected" for r in log)


def test_targeted_requests_never_follow_redirect_to_another_host(app, tmp_path):
    # localhost is the same server under another host name, so a followed
    # off-host redirect would show up in the log
    _data, _code, log = _run(tmp_path, [f"{app}/public/away?id=1", "--checks", "all"])
    assert any(r[1] == "/public/away" for r in log)
    assert not any(r[1] == "/public/offhost" for r in log)


def test_targeted_requests_still_follow_in_scope_redirect(app, tmp_path):
    _data, _code, log = _run(tmp_path, [f"{app}/public/hop?id=1", "--checks", "all", "--scope", "/public"])
    assert any(r[1] == "/public/landing" for r in log)


def test_session_redirect_guard_stops_at_the_blocked_hop(app):
    from fuzzbucket.core.scope import Scope
    from fuzzbucket.runtime import engine, redirects, sessions, throttle

    throttle.configure({})
    try:
        redirects.set_redirect_guard(redirects.scope_redirect_guard(Scope(scope=["/public"])))
        res = sessions.build_session().get(f"{app}/public/redirect-out", timeout=5)
        # The 3xx comes back to the caller instead of the out-of-scope page
        assert res.status_code == 302
        assert res.headers["Location"] == "/admin/redirected"
        assert sessions.build_session().get(f"{app}/public/redirect-in", timeout=5).status_code == 200
        # The denylist applies to redirect targets too
        guard = redirects.scope_redirect_guard(Scope())
        assert not guard("http://t/a", "http://t/logout")
        assert guard("http://t/a", "https://t/b")
        assert not guard("http://t/a", "http://evil.test/b")
    finally:
        throttle.configure({})
    # configure() starts every run without a policy
    assert engine.settings()["redirect_guard"] is None
