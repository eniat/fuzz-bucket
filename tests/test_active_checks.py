"""
    Tests for the active checks (command injection, SSTI, open redirect, CRLF)
    and the shared timing-confirmation maths.
"""
import re

import pytest

from fuzzbucket.core import confirm
from fuzzbucket.fuzzers import active_checks as ac
from fuzzbucket.fuzzers.active_checks import InjectionPoint
from fuzzbucket.runtime import engine, runstate


class FakeResp:
    def __init__(self, text="", status=200, headers=None, net_ms=None, url="http://t/app"):
        self.text = text
        self.status_code = status
        self.headers = headers or {}
        self.url = url
        if net_ms is not None:
            self.net_elapsed_ms = net_ms
        self.request = None
        self.content = text.encode("utf-8", "ignore")


def point_from(handler, param="q", method="GET"):
    return InjectionPoint(send=handler, param=param, method=method, url="http://t/app")


# --- timing maths ----------------------------------------------------------

def test_time_scales_linearly_true():
    # base 100ms, +5s then +10s, both scale
    assert confirm.time_scales_linearly(100, 5100, 5, 10100, 10)


def test_time_scales_linearly_rejects_flat_slow_page():
    # a uniformly slow page: both delayed the same, no scaling
    assert not confirm.time_scales_linearly(5000, 5200, 5, 5300, 10)


def test_time_scales_linearly_rejects_insufficient_delay():
    assert not confirm.time_scales_linearly(100, 400, 5, 900, 10)





# --- command injection -----------------------------------------------------

def test_cmdi_echo_confirmed():
    # Emulate a shell that evaluates $((a*b)) between the markers.
    def handler(value, allow_redirects=True):
        m = re.search(r"echo (Fz[0-9a-f]+)\$\(\((\d+)\*(\d+)\)\)(Fz[0-9a-f]+)", value)
        if m:
            marker, a, b, marker2 = m.group(1), int(m.group(2)), int(m.group(3)), m.group(4)
            return FakeResp(text="out: %s%d%s done" % (marker, a * b, marker2))
        return FakeResp(text="nothing")
    f = ac.detect_cmdi(point_from(handler))
    assert f is not None
    assert f.type == "cmdi"
    assert f.confidence == "confirmed"


def test_cmdi_no_execution_is_none():
    # Pure reflection of the literal payload must NOT be flagged.
    def handler(value, allow_redirects=True):
        return FakeResp(text="you said: " + value)
    assert ac.detect_cmdi(point_from(handler)) is None


def test_cmdi_marker_in_baseline_not_flagged():
    # If the proof string were already on the page, don't flag (unique markers
    # make this nearly impossible, but guard anyway).
    def handler(value, allow_redirects=True):
        m = re.search(r"echo (Fz[0-9a-f]+)\$\(\((\d+)\*(\d+)\)\)(Fz[0-9a-f]+)", value)
        marker, a, b, marker2 = m.group(1), int(m.group(2)), int(m.group(3)), m.group(4)
        proof = "%s%d%s" % (marker, a * b, marker2)
        return FakeResp(text=proof)
    # Feed the same proof as baseline -> suppressed. We can't know the proof in
    # advance, so simulate by making the handler echo but passing a baseline
    # that contains any FzNNN pattern is not possible; instead assert the normal
    # path still fires when baseline is empty (covered above) and that a static
    # echo page with a *fixed* number isn't a false positive:
    def static(value, allow_redirects=True):
        return FakeResp(text="constant 49 here")
    assert ac.detect_cmdi(point_from(static), baseline_text="constant 49 here") is None


def test_cmdi_time_confirmed():
    delay = 5
    def handler(value, **options):
        if "sleep" not in value:
            return FakeResp(net_ms=100)
        m = re.search(r"sleep (\d+)", value)
        secs = int(m.group(1))
        return FakeResp(net_ms=100 + secs * 1000)
    f = ac.detect_cmdi_time(point_from(handler), delay_s=delay)
    assert f is not None
    assert f.type == "cmdi_time"


def test_cmdi_time_rejects_slow_page():
    def handler(value, **options):
        return FakeResp(net_ms=6000)  # always slow, never scales
    assert ac.detect_cmdi_time(point_from(handler), delay_s=5) is None


def test_cmdi_time_rejects_a_server_that_was_busy_for_a_moment():
    # 5s and 10s by chance, but the sleep has nothing to do with it
    times = iter([100, 5100, 5000, 10100])
    assert ac.detect_cmdi_time(point_from(lambda value, **options: FakeResp(net_ms=next(times, 100))), delay_s=5) is None


# --- SSTI -------------------------------------------------------------------

def test_ssti_confirmed_jinja():
    def handler(value, allow_redirects=True):
        # evaluate the first {{a*b}} we see
        m = re.search(r"(Fz[0-9a-f]+)\{\{(\d+)\*(\d+)\}\}(Fz[0-9a-f]+)", value)
        if m:
            pre, a, b, pre2 = m.group(1), int(m.group(2)), int(m.group(3)), m.group(4)
            return FakeResp(text="%s%d%s" % (pre, a * b, pre2))
        return FakeResp(text="reflected: " + value)
    f = ac.detect_ssti(point_from(handler))
    assert f is not None and f.type == "ssti"
    assert "Jinja2/Twig" in f.indicator


def test_ssti_reflection_not_flagged():
    def handler(value, allow_redirects=True):
        return FakeResp(text="echo: " + value)  # literal expr, not evaluated
    assert ac.detect_ssti(point_from(handler)) is None


# --- open redirect ----------------------------------------------------------

@pytest.mark.parametrize("page,off_site", [("http://t/app", True), ("https://t/app", False)])
def test_one_slash_is_only_another_site_on_the_other_scheme(page, off_site):
    # A filter that lets only https:/host through. A browser on an https page
    # reads that as a path on the same host.
    def handler(value, allow_redirects=True):
        if re.match(r"https:/[^/]", value):
            return FakeResp(status=302, headers={"Location": value}, url=page)
        return FakeResp(text="no", url=page)
    assert bool(ac.detect_open_redirect(point_from(handler))) is off_site


def test_two_slashes_are_another_site_on_every_page():
    for page in ("http://t/app", "https://t/app"):
        for start in ("https://", "//", "HTTP://"):
            def handler(value, allow_redirects=True, page=page, start=start):
                return FakeResp(status=302, url=page, headers={
                    "Location": re.sub(r"^(https:)?/+", start, value)})
            assert ac.detect_open_redirect(point_from(handler)), (page, start)


def test_open_redirect_location_confirmed():
    def handler(value, allow_redirects=True):
        if ac._REDIRECT_SENTINEL in value:
            return FakeResp(status=302, headers={"Location": value})
        return FakeResp(status=200)
    f = ac.detect_open_redirect(point_from(handler))
    assert f is not None and f.type == "open_redirect"
    assert f.confidence == "confirmed"


def test_open_redirect_same_site_not_flagged():
    def handler(value, allow_redirects=True):
        return FakeResp(status=302, headers={"Location": "/dashboard"})
    assert ac.detect_open_redirect(point_from(handler)) is None


def test_open_redirect_protocol_relative():
    def handler(value, allow_redirects=True):
        if value.startswith("//") and ac._REDIRECT_SENTINEL in value:
            return FakeResp(status=301, headers={"Location": value})
        return FakeResp(status=200)
    f = ac.detect_open_redirect(point_from(handler))
    assert f is not None and f.confidence == "confirmed"


def test_open_redirect_body_firm():
    def handler(value, allow_redirects=True):
        if ac._REDIRECT_SENTINEL in value:
            return FakeResp(status=200,
                            text='<meta http-equiv="refresh" content="0;url=%s">' % value)
        return FakeResp(status=200)
    f = ac.detect_open_redirect(point_from(handler))
    assert f is not None and f.confidence == "firm"


# --- CRLF -------------------------------------------------------------------

def test_crlf_confirmed_header_split():
    def handler(value, allow_redirects=True):
        # emulate a stack that folds %0d%0a into real header split
        decoded = value.replace("%0d", "\r").replace("%0a", "\n")
        headers = {}
        for line in decoded.split("\n"):
            if ":" in line and line.strip().lower().startswith("x-fuzzbucket-crlf"):
                k, _, v = line.partition(":")
                headers[k.strip()] = v.strip()
        return FakeResp(headers=headers)
    f = ac.detect_crlf(point_from(handler))
    assert f is not None and f.type == "crlf"
    assert f.confidence == "confirmed"


def test_crlf_no_split_not_flagged():
    def handler(value, allow_redirects=True):
        return FakeResp(headers={"Content-Type": "text/html"})
    assert ac.detect_crlf(point_from(handler)) is None


def test_crlf_unicode_fold_variant_confirmed():
    # A stack that strips raw CR/LF but folds U+560A/U+560D back to CR/LF must
    # still be caught: the detector needs the raw-unicode injection, because a
    # pre-%-encoded payload would arrive double-encoded through a query value.
    def handler(value, allow_redirects=True):
        if "\r" in value or "\n" in value:      # raw CR/LF is stripped by this stack
            return FakeResp(headers={"Content-Type": "text/html"})
        decoded = value.replace("嘊", "\r").replace("嘍", "\n")
        headers = {}
        for line in decoded.split("\n"):
            if ":" in line and line.strip().lower().startswith("x-fuzzbucket-crlf"):
                k, _, v = line.partition(":")
                headers[k.strip()] = v.strip()
        return FakeResp(headers=headers)
    f = ac.detect_crlf(point_from(handler))
    assert f is not None and f.type == "crlf" and f.confidence == "confirmed"


# --- registry / run_point ---------------------------------------------------

def test_run_point_runs_only_selected():
    calls = []
    def handler(value, allow_redirects=True):
        calls.append(value)
        return FakeResp(text="x")
    ac.run_point(point_from(handler), {"redirect"})
    # redirect sends 4 target variants, no cmdi/ssti echo payloads
    assert all(ac._REDIRECT_SENTINEL in c for c in calls)


def test_a_crash_in_the_timing_check_is_a_problem(monkeypatch):
    def broken(point, delay_s):
        raise KeyError("boom")

    monkeypatch.setattr(ac, "detect_cmdi_time", broken)
    with engine.activate():
        assert ac.run_point(point_from(lambda v, **k: FakeResp("ok")), {"cmdi"}, cmdi_time=True) == []
        assert any("cmdi check crashed" in why for why in runstate.problems())
