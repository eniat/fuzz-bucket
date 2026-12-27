"""
    auto_submits adds the form's real submit control and leaves its input alone.
"""
from fuzzbucket.core.utility import auto_submits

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
