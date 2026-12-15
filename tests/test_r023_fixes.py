"""
    Tests for the 0.2.3 correctness fixes:
    - auto_submits reads the real submit control and never mutates its input
    - SQLi config is read live, not snapshotted at import
    - looks_logged_out matches the login path on a boundary, not a substring
    - the JSON/header/cookie XSS paths get context-aware break-out payloads
"""
import types

from fuzzbucket.core.utility import auto_submits, get_cfg, reset_cfg
from fuzzbucket.fuzzers import detection, xss_context
from fuzzbucket.runtime import session_guard

# --- auto_submits -----------------------------------------------------------

FORM_HTML = (
    "<html><body>search results and a login link"
    "<form><input name='q'><input type='submit' name='go' value='Go'></form>"
    "</body></html>"
)


def test_auto_submits_adds_the_real_submit_control():
    out = auto_submits(FORM_HTML, {"q": "1"})
    assert out["go"] == "Go"


def test_auto_submits_does_not_inject_page_word_junk():
    # The page contains "search" and "login" as prose, not as controls.
    out = auto_submits(FORM_HTML, {"q": "1"})
    assert "Search" not in out and "Login" not in out


def test_auto_submits_does_not_mutate_caller_dict():
    params = {"q": "1"}
    auto_submits(FORM_HTML, params)
    assert params == {"q": "1"}


def test_auto_submits_keeps_a_value_the_caller_already_set():
    out = auto_submits(FORM_HTML, {"q": "1", "go": "mine"})
    assert out["go"] == "mine"


def test_auto_submits_handles_button_element():
    html = "<form><button type='submit' name='save'>Save now</button></form>"
    out = auto_submits(html, {})
    assert out["save"] == "Save now"


def test_auto_submits_empty_html_returns_copy():
    params = {"a": "1"}
    out = auto_submits("", params)
    assert out == params and out is not params


# --- live config reads ------------------------------------------------------

def test_detect_sql_error_reads_signatures_live():
    reset_cfg()
    try:
        get_cfg()["sqli"]["error_signatures"] = ["totally-unique-marker"]
        hit, indicator = detection.detect_sql_error("boom: totally-unique-marker here")
        assert hit and indicator == "totally-unique-marker"
        # A former default signature no longer matches.
        assert not detection.detect_sql_error("you have an error in your sql syntax")[0]
    finally:
        reset_cfg()


def test_detect_sqli_blind_reads_threshold_live():
    reset_cfg()
    try:
        get_cfg()["sqli"]["timing_threshold_ms"] = 10_000
        get_cfg()["sqli"]["blind_timing_factor"] = 2.0
        # A 1s delay is under a 10s threshold, so not blind despite 5x factor.
        assert not detection.detect_sqli_blind(200.0, 1200.0)
    finally:
        reset_cfg()


# --- looks_logged_out boundary ---------------------------------------------

def _resp(status=200, url="", loc="", body=""):
    return types.SimpleNamespace(status_code=status, url=url,
                                 headers={"Location": loc}, text=body)


def test_logged_out_redirect_to_login_path():
    session_guard._STATE["login_path"] = "/login"
    assert session_guard.looks_logged_out(_resp(302, loc="/login?next=/home"))


def test_logged_out_ignores_login_prefixed_siblings():
    session_guard._STATE["login_path"] = "/login"
    assert not session_guard.looks_logged_out(_resp(302, loc="/loginhistory"))
    assert not session_guard.looks_logged_out(_resp(302, loc="/user/login-audit"))


def test_logged_out_allows_login_with_extension():
    session_guard._STATE["login_path"] = "/login"
    assert session_guard.looks_logged_out(_resp(302, loc="/login.php"))


def test_logged_out_password_form_uses_boundary():
    session_guard._STATE["login_path"] = "/login"
    pw = '<input type="password">'
    assert session_guard.looks_logged_out(_resp(200, url="http://t/login", body=pw))
    assert not session_guard.looks_logged_out(_resp(200, url="http://t/loginhistory", body=pw))


# --- context-aware payloads for the generic injection transports -----------

def test_context_probe_builds_breakouts_for_attribute_reflection():
    token = "CANARY123"

    def send(value):
        # The probe lands inside a double-quoted attribute value.
        return types.SimpleNamespace(text=f'<input value="{value}">')

    payloads = xss_context.context_payloads_via_probe(send, token)
    assert payloads, "expected tailored break-out payloads"
    assert any(token in p for p in payloads)


def test_context_probe_empty_when_not_reflected():
    def send(value):
        return types.SimpleNamespace(text="<html>nothing here</html>")

    assert xss_context.context_payloads_via_probe(send, "CANARY123") == []


def test_context_probe_empty_on_failed_request():
    def send(value):
        return None

    assert xss_context.context_payloads_via_probe(send, "CANARY123") == []
