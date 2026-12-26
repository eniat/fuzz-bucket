"""
    Regression tests for the 0.2.5 fixes to the request limits, the retries, the
    credentials kept out of reports and logs, and the resume file.
"""
import json
from types import SimpleNamespace

import pytest
import requests

from fuzzbucket.core import report
from fuzzbucket.core.base_fuzzer import AbstractFuzzer
from fuzzbucket.core.scope import Scope
from fuzzbucket.core.utility import get_cfg
from fuzzbucket.runtime import engine, runstate, session_guard, throttle
from fuzzbucket.runtime.browser_proxy import BrowserProxy

URL = "http://target.test/item"


@pytest.fixture
def wire(monkeypatch):
    """Answers every send with the queued status codes (then 200), offline."""
    state = SimpleNamespace(sent=[], codes=[])

    def send(self, request, **kw):
        state.sent.append(request)
        res = requests.Response()
        res.status_code = state.codes.pop(0) if state.codes else 200
        res.request, res.url, res._content = request, request.url, b"ok"
        return res

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    monkeypatch.setattr(throttle.time, "sleep", lambda s: None)
    with engine.activate():
        throttle.configure({"rate": {"retries": 3, "backoff_seconds": 0.0}})
        yield state


def test_retries_count_against_max_requests(wire):
    throttle.set_budget(max_requests=2)
    wire.codes = [503] * 10
    with pytest.raises(throttle.BudgetExceeded):
        throttle.build_session().get(URL)
    assert len(wire.sent) == 2


@pytest.mark.parametrize("status", [429, 503])
def test_a_post_is_never_sent_twice(wire, status):
    wire.codes = [status] * 10
    assert throttle.build_session().post(URL, data={"a": "1"}).status_code == status
    assert len(wire.sent) == 1
    assert throttle.stats().snapshot()["refused"] == 1


@pytest.mark.parametrize("status", [429, 503])
def test_a_get_still_refused_after_the_retries_is_counted(wire, status):
    wire.codes = [status] * 50
    throttle.build_session().get(URL)
    assert len(wire.sent) > 1
    assert throttle.stats().snapshot()["refused"] == 1


def test_a_browser_tunnel_counts_against_the_budget(monkeypatch):
    dialled, errors = [], []
    monkeypatch.setattr("socket.create_connection", lambda *a, **k: dialled.append(a) or 1 / 0)
    with engine.activate():
        throttle.configure({})
        throttle.set_budget(max_requests=1)
        assert throttle.take_budget() is None
        handler = SimpleNamespace(path="target.test:443", command="CONNECT", headers={},
                                  send_error=lambda code, *a: errors.append(code))
        BrowserProxy(scope=None)._connect(handler)
        assert runstate.problems()
    assert dialled == [] and errors == [503]


def test_run_headers_only_go_to_the_target_through_the_browser():
    with engine.activate():
        throttle.configure({}, headers={"Authorization": "Bearer s3cret"})
        scope = Scope()
        scope.target_host = "target.test"
        proxy = BrowserProxy(scope=scope)

        def sent(url):
            return proxy._session(proxy.is_target(url)).headers.get("Authorization")

        assert sent("http://target.test/a") == "Bearer s3cret"
        assert sent("http://cdn.thirdparty.test/lib.js") is None
        assert sent("http://target.test.evil.test/") is None


def _evidence(**kw):
    res = requests.Response()
    res.request = requests.Request(**kw).prepare()
    res.status_code, res.url = 200, res.request.url
    res._content = b'{"access_token": "resp-s3cret", "name": "bob", "id": 7}'
    return report.build_evidence(res)


def test_reports_leave_out_secrets_in_urls_bodies_and_custom_headers():
    with engine.activate():
        throttle.configure({}, headers={"X-Company-Id": "hdr-s3cret", "Accept": "text/html"})
        form = _evidence(method="POST", url=URL + "?api_key=url-s3cret&id=1",
                         headers={"X-Company-Id": "hdr-s3cret", "Accept": "text/html"},
                         data={"user": "bob", "password": "body-s3cret"})
        body = _evidence(method="POST", url=URL, json={"password": "json-s3cret", "note": "hello"})
    text = json.dumps([form, body])
    assert "s3cret" not in text
    # what a reader needs to replay the finding is still there
    for kept in ("id=1", "user=bob", "text/html", "hello", "bob"):
        assert kept in text


def test_no_redact_keeps_everything():
    report.set_redaction(False)
    try:
        with engine.activate():
            assert "url-s3cret" in json.dumps(_evidence(method="GET", url=URL + "?api_key=url-s3cret"))
    finally:
        report.set_redaction(True)


def test_ordinary_names_are_not_redacted():
    url = URL + "?monkey=1&author=2&passenger=3&q=%27+OR+1"
    assert report.redact_url(url) == url


def test_the_request_log_leaves_out_secrets(wire, tmp_path):
    log = tmp_path / "requests.jsonl"
    throttle.set_audit_log(str(log))
    throttle.build_session().get(URL + "?token=s3cret&id=1")
    throttle.set_audit_log(None)
    assert "s3cret" not in log.read_text() and "id=1" in log.read_text()


class _Fuzzer(AbstractFuzzer):
    def __init__(self, answers):
        self.cfg, self.bail_event, self.headers = get_cfg(), None, {}
        self.answers = answers

    def run(self, ctx=None):
        return []

    def analyze_response(self, response, meta):
        return None

    def send_request(self, method, url, **kwargs):
        return SimpleNamespace(status_code=self.answers[url], text="", url=url)


def test_only_a_real_answer_is_marked_done_for_resume(monkeypatch, tmp_path):
    answers = {"http://t.test/ok": 200, "http://t.test/out": 401, "http://t.test/busy": 429}
    monkeypatch.setattr(session_guard, "enabled", lambda: True)
    monkeypatch.setattr(session_guard, "looks_logged_out", lambda res: res.status_code == 401)
    monkeypatch.setattr(session_guard, "recover", lambda *a: True)
    with engine.activate():
        marked = []
        engine.current().resume = SimpleNamespace(key=lambda m, url, k, meta: url, is_done=lambda key: False,
                                                  mark=marked.append)
        fuzzer = _Fuzzer(answers)
        fuzzer.session = None
        fuzzer.run_batch([("GET", url, {}, {}) for url in answers])
    assert marked == ["http://t.test/ok"]
