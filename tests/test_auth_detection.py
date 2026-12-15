"""
    Tests for login-form field auto-detection, which replaces the old
    DVWA/bWAPP hardcoded selectors.
"""
from bs4 import BeautifulSoup

from fuzzbucket.auth.auth import _detect_login_fields


def _form(html):
    return BeautifulSoup(html, "html.parser").find("form")


def test_detects_standard_named_fields():
    form = _form(
        '<form>'
        '<input type="text" name="user">'
        '<input type="password" name="pass">'
        '<input type="submit" name="go" value="Sign in">'
        '</form>'
    )
    out = _detect_login_fields(form)
    assert out["username_field"] == "user"
    assert out["password_field"] == "pass"
    assert out["submit_name"] == "go"


def test_detects_bwapp_style_login_field():
    # bWAPP uses 'login' as the username field, which the old config skipped
    form = _form(
        '<form>'
        '<input name="login" type="text">'
        '<input name="password" type="password">'
        '<button type="submit" name="form">Login</button>'
        '</form>'
    )
    out = _detect_login_fields(form)
    assert out["username_field"] == "login"
    assert out["password_field"] == "password"
    assert out["submit_name"] == "form"


def test_username_detection_skips_hidden_and_token_inputs():
    form = _form(
        '<form>'
        '<input type="hidden" name="csrf" value="abc">'
        '<input type="email" name="email">'
        '<input type="password" name="pw">'
        '</form>'
    )
    out = _detect_login_fields(form)
    assert out["username_field"] == "email"
    assert out["password_field"] == "pw"


def test_password_fallback_by_name_when_type_missing():
    form = _form(
        '<form>'
        '<input name="username">'
        '<input name="passwd">'
        '</form>'
    )
    out = _detect_login_fields(form)
    assert out.get("password_field") == "passwd"
