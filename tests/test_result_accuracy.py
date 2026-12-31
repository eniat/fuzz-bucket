"""
    Tests for results: findings that were wrong,
    merged or credited to the wrong place, and tests that were skipped quietly.
"""
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from fuzzbucket.auth import auth
from fuzzbucket.core import controller
from fuzzbucket.core.controller import targeted
from fuzzbucket.core.reporting import Finding
from fuzzbucket.core.run_options import Options
from fuzzbucket.core.targeting import RequestSpec
from fuzzbucket.core.utility import collapse_duplicates
from fuzzbucket.fuzzers import oob
from fuzzbucket.fuzzers._inject_common import analyze_injection
from fuzzbucket.fuzzers.active_checks import InjectionPoint
from fuzzbucket.runtime import engine, runstate, sessions, throttle

SQL_ERROR = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"
CANARY = "XSSCanary-1"


def _analyse(kind, body, base="ok", ctype="text/html"):
    ctx = controller.build_ctx(SimpleNamespace())
    res = SimpleNamespace(text=body, content=body.encode(), status_code=200, url="http://t.test/a",
                          headers={"Content-Type": ctype})
    return analyze_injection(ctx, res, kind=kind, param="id", payload="x", method="GET", token=CANARY,
                             token_b=CANARY.encode(), base_text=base, base_status=200)


def test_a_sql_error_that_was_already_there_is_not_a_finding():
    assert _analyse("sqli", SQL_ERROR, base=SQL_ERROR) is None
    assert _analyse("sqli", SQL_ERROR).type == "sqli_potential"


def test_reflected_markup_only_counts_where_a_browser_runs_it():
    body = f"<script>{CANARY}</script>"
    assert _analyse("xss", body) is not None
    assert _analyse("xss", body, ctype="application/json") is None
    assert _analyse("xss", body, ctype="text/plain") is None


def _path(url, fuzzed, **kw):
    f = Finding(type="path", url=url, method="GET", payload="p", status_code=200, **kw)
    f.fuzzed_path = fuzzed
    return f


def test_the_same_file_from_two_directories_is_two_findings():
    a, b = "http://t.test/app/..%2fetc%2fpasswd", "http://t.test/files/..%2fetc%2fpasswd"
    assert len(collapse_duplicates([_path(a, "/app/"), _path(b, "/files/")])) == 2
    assert len(collapse_duplicates([_path(a, "/app/"), _path(a.replace("..", "..%2f.."), "/app/")])) == 1


def test_the_same_file_from_two_pages_is_two_findings():
    urls = ["http://t.test/view?f=../web.config", "http://t.test/get?f=../web.config"]
    assert len(collapse_duplicates([Finding(type="path", url=u, method="GET", param="f") for u in urls])) == 2


def test_the_merged_finding_shows_the_proof_of_its_confidence():
    weak = Finding(type="xss_param", url="http://t.test/a", method="GET", param="q", payload="weak",
                   confidence="tentative", evidence={"n": "weak"}, response_snippet="weak")
    good = Finding(type="xss_param", url="http://t.test/a", method="GET", param="q", payload="good",
                   confidence="confirmed", evidence={"n": "good"}, response_snippet="good")
    for items in ([weak, good], [good, weak]):
        [f] = collapse_duplicates(items)
        assert (f.confidence, f.payload, f.evidence["n"], f.response_snippet) == ("confirmed", "good", "good", "good")


def test_only_the_requests_that_differ_are_counted_as_tested(monkeypatch, tmp_path):
    words = tmp_path / "w.txt"
    words.write_text("a.txt\nx/../a.txt\ny/../a.txt\nb.txt\n")
    ctx = controller.build_ctx(SimpleNamespace())
    said, batches = [], []
    ctx.util = SimpleNamespace(load_wordlist=ctx.util.load_wordlist, status=said.append)
    ctx.base = SimpleNamespace(get_baseline=lambda *a: None)
    fuzzer = ctx.fuzz.create("path", base_url="http://t.test/d/", wordlist_path=str(words), ctx=ctx)
    monkeypatch.setattr(fuzzer, "run_batch", lambda batch, **k: batches.append(batch) or [])
    fuzzer.run(path="/d/")
    assert len(batches[0]) == 2
    assert "2 wordlist entries" in said[0]


def test_naming_one_path_parameter_keeps_the_others(monkeypatch):
    sent = []
    session = SimpleNamespace(request=lambda m, url, **k: sent.append(url), close=lambda: None, cookies={})
    monkeypatch.setattr(targeted, "open_session", lambda *a: session)
    monkeypatch.setattr(targeted, "guard_points", lambda *a: None)
    monkeypatch.setattr(targeted, "_request_cookies", lambda *a: None)
    seen = []
    monkeypatch.setattr(targeted, "run_active_on_points", lambda c, s, points: seen.extend(points) or [])
    ctx = controller.build_ctx(SimpleNamespace())
    spec = RequestSpec(method="GET", url="http://t.test/o/7/u/9")
    meta = {"base": "http://t.test", "template": "/o/{org}/u/{id}", "values": {"org": 7, "id": 9}}
    with engine.activate():
        targeted.run_path_param_checks(ctx, Options(param=["id"], fuzz_ssti=True), spec, meta, None, None)
    assert [p.param for p in seen] == ["path:id"]
    seen[0].send("Z")
    assert sent[-1] == "http://t.test/o/7/u/Z"
    assert all(url.startswith("http://t.test/o/7/u/") for url in sent)


@pytest.mark.parametrize("kind", ["xss_form", "xss_stored"])
def test_captured_values_are_encoded_in_a_get_form(kind, monkeypatch, tmp_path):
    words = tmp_path / "w.txt"
    words.write_text("hello\n")
    ctx = controller.build_ctx(SimpleNamespace())
    fuzzer = ctx.fuzz.create(kind, base_url="http://t.test/", wordlist_path=str(words), token=CANARY, ctx=ctx)
    urls = []
    monkeypatch.setattr(fuzzer, "run_batch", lambda batch, **k: urls.extend(b[1] for b in batch) or [])
    ctx.prob = SimpleNamespace(probe_reflexivity=lambda *a, **k: "page")
    fuzzer.run({"forms": [{"url": "http://t.test/s", "method": "GET", "form_fields": ["q", "keep"],
                           "values": {"keep": "a&b=c#d"}, "fuzz_only": ["q"]}]})
    assert urls and all(parse_qs(urlsplit(u).query)["keep"] == ["a&b=c#d"] for u in urls)


def test_a_csrf_token_is_read_from_the_page_the_form_was_on(monkeypatch):
    got = []

    def request(self, method, url, **kw):
        got.append((method, url, dict(kw.get("data") or {})))
        html = "<input name=csrf value=fresh>" if url.endswith("/form") else "not found"
        return SimpleNamespace(text=html, status_code=200)

    monkeypatch.setattr(throttle.requests.Session, "request", request)
    with engine.activate():
        throttle.configure({})
        sessions.note_form_page("http://t.test/save", "http://t.test/form")
        sessions.build_session().post("http://t.test/save", data={"csrf": "stale", "q": "1"})
    assert [g[:2] for g in got] == [("GET", "http://t.test/form"), ("POST", "http://t.test/save")]
    assert got[-1][2]["csrf"] == "fresh"


LOGIN = "<form method=post><input name=username><input type=password name=password></form>"


@pytest.mark.parametrize("post,page,ok", [
    ((401, "no"), (404, ""), False), ((200, LOGIN), (404, ""), False), ((200, "hi"), (500, ""), False),
    ((200, "hi"), (429, ""), False), ((200, "hi"), (404, ""), True), ((200, "hi"), (200, "welcome"), True),
])
def test_a_failed_login_does_not_pass(post, page, ok, monkeypatch):
    def answer(code, text):
        return SimpleNamespace(status_code=code, text=text, url="http://t.test/login", headers={}, history=[],
                               content=text.encode())

    pages = [answer(200, LOGIN), answer(*page)]
    session = SimpleNamespace(get=lambda *a, **k: pages.pop(0) if len(pages) > 1 else pages[0],
                              post=lambda *a, **k: answer(*post), cookies=[], headers={})
    monkeypatch.setattr(auth, "_drop_replaced_cookies", lambda s: None)
    assert auth.login(session, "http://t.test/", "u", "p", "/login") is ok


def _points():
    return [InjectionPoint(send=lambda v: None, param="id", method=m, url=u)
            for m, u in (("GET", "http://t.test/a"), ("POST", "http://t.test/b"))]


def test_a_callback_is_credited_to_the_page_that_caused_it():
    class Client:
        def poll(self):
            return {rows[-1]}

    rows = []
    points = _points()
    points[1].send = lambda value: rows.append(value.split("//", 1)[1].split(".")[0])
    findings, _corr = oob.run_oob(points, "c.test", client=Client(), classes=["ssrf"])
    assert [(f.url, f.method) for f in findings] == [("http://t.test/b", "POST")]


def test_a_collaborator_is_asked_again_and_a_dead_one_is_a_problem(monkeypatch):
    monkeypatch.setattr(oob.time, "sleep", lambda s: None)
    answers = [SimpleNamespace(status_code=502, text=""), SimpleNamespace(status_code=200, text="[]")]
    asked = []

    def get(url, **k):
        asked.append(url)
        return answers[min(len(asked), len(answers)) - 1]

    with engine.activate():
        oob.run_oob(_points(), "c.test", client=oob.HTTPOOBClient("http://c.test/", SimpleNamespace(get=get)))
        assert len(asked) == 3 and runstate.problems() == []
        answers[:] = [SimpleNamespace(status_code=502, text="")]
        oob.run_oob(_points(), "c.test", client=oob.HTTPOOBClient("http://c.test/", SimpleNamespace(get=get)))
        assert any("collaborator" in p for p in runstate.problems())


def test_a_check_that_cannot_test_json_is_not_a_clean_scan():
    ctx = SimpleNamespace(util=SimpleNamespace(status=lambda *a: None))
    spec = SimpleNamespace(json_body={"a": 1}, url="http://t.test/", method="POST")
    args = Options(fuzz_sqli=False, xss_params=False, xss_forms=False, fuzz_sqli_b=True)
    with engine.activate():
        assert targeted.run_json_target(ctx, args, spec, None, None, None) == []
        assert any("sqli-blind" in p for p in runstate.problems())
