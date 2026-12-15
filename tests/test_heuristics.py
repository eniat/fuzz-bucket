"""
    Tests for the tightened, baseline-aware detection heuristics (phase 4b).
"""
from fuzzbucket.fuzzers import detection


class _Resp:
    def __init__(self, text, status=200):
        self.text = text
        self.status_code = status


# --- SQL error signature ----------------------------------------------------

def test_bare_error_prefix_no_longer_triggers_sql_error():
    ok, _ = detection.detect_sql_error("Error: your upload is too large")
    assert ok is False


def test_real_sql_signature_still_triggers():
    ok, ind = detection.detect_sql_error("You have an error in your SQL syntax near '''")
    assert ok is True
    assert ind


# --- content size rule is baseline-relative ---------------------------------

def test_small_relative_size_change_is_not_sqli():
    base = "x" * 10000
    html = base + ("y" * 300)   # 300 byte delta, but only 3% of a big page
    assert detection.detect_sqli_diff(base, html) is False


def test_large_relative_size_change_is_sqli():
    base = "x" * 100
    html = base + ("y" * 400)   # 400 byte delta, 400% of the baseline
    assert detection.detect_sqli_diff(base, html) is True


# --- path traversal indicators are compared to the baseline -----------------

def test_traversal_indicator_absent_from_baseline_is_vulnerable():
    baseline = {"content": "<html>normal page</html>", "status_code": 200}
    resp = _Resp("root:x:0:0:root:/root:/bin/bash")
    kind, ind = detection.detect_path_traversal(resp, baseline)
    assert kind == "vulnerable"


def test_traversal_indicator_present_in_baseline_is_ignored():
    # A page that always shows a stack trace must not be flagged on every payload
    baseline = {"content": "Fatal error with a stack trace here", "status_code": 200}
    resp = _Resp("Fatal error with a stack trace here")
    kind, _ = detection.detect_path_traversal(resp, baseline)
    assert kind != "vulnerable"


def test_traversal_win_ini_content_is_vulnerable():
    # A win.ini read must be recognised: its markers start with "[" or ";", which
    # a \b...\b word-boundary regex could never match against a newline.
    baseline = {"content": "<html>not found</html>", "status_code": 404}
    resp = _Resp("; for 16-bit app support\r\n[extensions]\r\nmp3=mplayer.exe")
    kind, ind = detection.detect_path_traversal(resp, baseline)
    assert kind == "vulnerable"
    assert ind in ("[extensions]", "; for 16-bit app support")


def test_traversal_boot_ini_bracket_marker_is_vulnerable():
    baseline = {"content": "<html>ok</html>", "status_code": 200}
    resp = _Resp("[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)")
    kind, ind = detection.detect_path_traversal(resp, baseline)
    assert kind == "vulnerable"


def test_traversal_word_indicator_not_matched_mid_token():
    # "bin:x" must still not fire inside an unrelated word like "robin:xi"
    baseline = {"content": "<html>ok</html>", "status_code": 200}
    resp = _Resp("a robin:xi perched here")
    kind, _ = detection.detect_path_traversal(resp, baseline)
    assert kind != "vulnerable"
