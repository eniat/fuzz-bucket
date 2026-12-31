"""
    Tests for the SQLi reactivity gate (core/probes.reactivity_verdict) and the
    reduced probe set it feeds. These cover the gradedbench misses where a clean
    tautology left no size/structure change: the gate must still call the param
    reactive from an error probe or a stable content diff, must not be fooled by
    a dynamic page, and must never gate on timing.
"""
import itertools
from urllib.parse import parse_qs, unquote_plus, urlparse

import pytest
import requests

from fuzzbucket.core import probes, utility
from fuzzbucket.fuzzers import detection
from offline import query, scan

HEADERS = {"User-Agent": "test"}


class _Resp:
    def __init__(self, text, status=200):
        self.text = text
        self.status_code = status


class _FakeSession:
    """
        A stand-in session: body_fn(injected_value) -> (text, status). The gate
        builds its own URLs, so we pull the fuzzed field's value back out.
    """
    def __init__(self, body_fn, field="f"):
        self.body_fn = body_fn
        self.field = field
        self.calls = []

    def get(self, url, **kw):
        val = unquote_plus(parse_qs(urlparse(url).query).get(self.field, [""])[0])
        self.calls.append(val)
        text, status = self.body_fn(val)
        return _Resp(text, status)


def _verdict(body_fn):
    sess = _FakeSession(body_fn)
    v = probes.reactivity_verdict(sess, "http://t/x", "GET", ["f"], ["f"],
                                  dete=detection, headers=HEADERS, values={})
    return v, sess


def test_error_probe_flags_clean_tautology():
    # ' OR 1=1-- closes cleanly (no error, only a counter moves); a lone quote
    # raises a SQL error. The old size/structure gate dropped this; the error
    # probe must now catch it.
    def body(v):
        if v == "'":
            return "unrecognized token: \"'\"", 200
        n = 2 if "OR 1=1" in v else 0
        return f"<div>matches: {n}</div>", 200

    v, _ = _verdict(body)
    assert v["reactive"] is True
    assert v["signal"] in ("error_probe", "content_diff")


def test_content_diff_flags_counter_change_without_error():
    # No error on any input, but the tautology and the control differ by a
    # stable digit. That textual difference alone must count as reactive.
    def body(v):
        n = 2 if "OR 1=1" in v else 0
        return f"<div>matches: {n}</div>", 200

    v, _ = _verdict(body)
    assert v["reactive"] is True
    assert v["signal"] == "content_diff"


def test_dynamic_page_is_not_trusted():
    # A page that changes on every request (random short token normalisation
    # cannot strip) must be called dynamic, not reactive.
    counter = itertools.count()

    def body(v):
        return f"<div>hello rnd-{next(counter)}x</div>", 200

    v, _ = _verdict(body)
    assert v["reactive"] is False
    assert v["dynamic"] is True


def test_inert_param_is_not_reactive():
    # Same body regardless of input, no error: nothing to go on, not reactive.
    def body(v):
        return "<div>fixed content</div>", 200

    v, _ = _verdict(body)
    assert v["reactive"] is False
    assert v["dynamic"] is False


def test_status_change_is_reactive():
    def body(v):
        return ("<div>ok</div>", 500) if "OR 1=1" in v else ("<div>ok</div>", 200)

    v, _ = _verdict(body)
    assert v["reactive"] is True
    assert v["signal"] == "status"


def test_timing_payload_never_sent_by_gate():
    # The gate must only ever send the tautology, the control (twice) and the
    # two error probes: no SLEEP/benchmark timing payload.
    def body(v):
        return "<div>x</div>", 200

    _, sess = _verdict(body)
    joined = " ".join(sess.calls).lower()
    for marker in ("sleep", "benchmark", "waitfor", "pg_sleep"):
        assert marker not in joined


def test_reduced_payload_set_is_small_and_representative():
    # The priority-not-filter fallback: a param the gate could not confirm gets
    # the two error probes, one tautology and one timing payload, drawn from the
    # live wordlist.
    from fuzzbucket.core.base_fuzzer import AbstractFuzzer
    from fuzzbucket.core.utility import get_cfg

    class _F(AbstractFuzzer):
        def analyze_response(self, response, meta):
            return None

    class _Ctx:
        util = utility

    f = _F(base_url="http://t/", cfg=get_cfg())
    f.ctx = _Ctx()

    wl = ["'", '"', "' OR '1'='1", "' OR 1=1-- ", "' UNION SELECT NULL-- ",
          "' OR SLEEP(__TIME__)-- ", "admin'-- "]
    red = f.reduced_payloads(wl)

    assert "'" in red and '"' in red
    assert any("or 1=1" in p.lower() or "or '1'='1" in p.lower() for p in red)
    assert any(f.ctx.util.is_blind_payload(p) for p in red)
    assert len(red) <= 4
    assert len(red) < len(wl)


def test_normalise_strips_noise_but_keeps_short_values():
    a = probes._normalise_body("<!-- nonce 1234567890 --><p>matches: 2</p> 2026-01-01T10:00:00")
    b = probes._normalise_body("<!-- nonce 9999999999 --><p>matches: 2</p> 2026-02-02T11:00:00")
    assert a == b                       # long nonce + timestamp normalised away
    assert "matches: 2" in a            # the short counter survives


def test_a_post_form_is_not_submitted_to_decide_on_the_full_list():
    class NoSend:
        def post(self, *args, **kwargs):
            raise AssertionError("the form was submitted")

    verdict = probes.reactivity_verdict(NoSend(), "http://t/x", "POST", ["f"], ["f"],
                                        dete=detection, headers=HEADERS)
    assert verdict["reactive"] is True


@pytest.mark.parametrize("kind,full", [("still", False), ("dynamic", True), ("lost probe", True)])
def test_the_list_is_only_cut_when_the_gate_could_tell(monkeypatch, tmp_path, kind, full):
    # On a page that changes by itself, or when a probe got no answer, nothing
    # is known about the field, so the short list would hide a miss
    counter = itertools.count()

    def app(req):
        if kind == "lost probe" and query(req).get("id") == "2":
            raise requests.exceptions.ReadTimeout("lost")
        return 200, {}, f"<p>item {'n' * (next(counter) % 7) if kind == 'dynamic' else ''}</p>"

    res = scan(monkeypatch, tmp_path, app, ["http://127.0.0.1/item?id=1", "--checks", "sqli"])
    sent = {query(req).get("id") for req in res.sent}
    # Only the full list has a UNION
    assert any("UNION" in str(value) for value in sent) is full, sorted(sent, key=str)
    assert not [f for f in res.findings if f["confidence"] != "tentative"]
