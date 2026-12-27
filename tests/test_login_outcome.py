"""
    What a login and a session look like when the pages do not say so: a login
    page built by JavaScript, and a login form shown in place of a page.
"""
from types import SimpleNamespace

import pytest

from fuzzbucket.runtime import engine, session_guard
from offline import form, path, scan

AUTH = ["--auth", "-u", "u", "--password", "p"]
SHELL = "<html><div id=root></div><script src=/app.js></script></html>"
LOGIN = "<form method=post action=/login><input name=user><input type=password name=pass><button name=go>In</button></form>"
MEMBER = "<html>" + "<p>member page</p>" * 40 + "</html>"


# --- a login page without a form in its HTML ---------------------------------

def test_a_login_nobody_confirmed_is_not_a_login(monkeypatch, tmp_path):
    # A single-page app answers everything with the same shell, 200
    run = scan(monkeypatch, tmp_path, lambda req: (200, {}, SHELL),
               ["http://127.0.0.1/s?q=a", "--checks", "ssti", *AUTH])
    assert run.code == 2 and run.findings == []
    assert any("no login form" in why for why in run.incomplete)
    assert not [r for r in run.sent if path(r) == "/s"]


@pytest.mark.parametrize("answer", [
    (200, {"Set-Cookie": "sid=in"}, SHELL),
    (302, {"Location": "/home"}, ""),
    (302, {"Location": "/login", "Set-Cookie": "sid=in"}, ""),
])
def test_a_cookie_or_a_new_page_confirms_it(monkeypatch, tmp_path, answer):
    run = scan(monkeypatch, tmp_path, lambda req: answer if req.method == "POST" else (200, {}, SHELL),
               ["http://127.0.0.1/s?q=a", "--checks", "ssti", *AUTH])
    assert run.code == 0
    assert [r for r in run.sent if path(r) == "/s"]


# --- the session ends, and the login form takes the place of the page ---------

def _app_that_forgets(after, where="/login", login=LOGIN):
    """Each login lasts for a number of requests. After that every page is the login form."""
    state = {"left": 0, "logins": 0, "hidden": 0}

    def app(req):
        if path(req) == where and req.method == "POST" and form(req).get("pass") == "p":
            state["left"], state["logins"] = after, state["logins"] + 1
            return 302, {"Location": "/home", "Set-Cookie": "sid=in"}, ""
        if state["left"] <= 0:
            state["hidden"] += path(req) != "/login"
            return 200, {}, login
        state["left"] -= 1
        return 200, {}, MEMBER
    return app, state


@pytest.mark.parametrize("login", [LOGIN, LOGIN.replace("type=password", "type='password'").replace("/login", "/login?next=/acct")])
def test_a_login_form_in_place_of_the_page_is_a_lost_session(monkeypatch, tmp_path, login):
    app, state = _app_that_forgets(3, login=login)
    monkeypatch.setattr(session_guard, "configure", _no_cooldown(session_guard.configure))
    run = scan(monkeypatch, tmp_path, app, ["http://127.0.0.1/acct?q=a", "--checks", "ssti", *AUTH])
    assert run.findings == []
    assert state["hidden"] and state["logins"] > 1      # noticed, and logged back in
    assert run.code == 0


def _no_cooldown(configure):
    def wrapped(args):
        configure(args)
        engine.current().session["cooldown"] = 0
    return wrapped


@pytest.mark.parametrize("page,lost", [
    (LOGIN, True),
    ("<form><input name=user><input type=password name=pass><input name=go></form>", False),
    ("<form action=/users/new><input name=user><input type=password name=pass></form>", False),
    ("<form action=/account><input type=password name=old><input type=password name=new></form>", False),
    ("<p>" + LOGIN.replace("password", "text") + "</p>", False),
])
def test_other_password_forms_are_part_of_the_page(page, lost):
    session_guard.note_login_form("http://t/login", {"user", "pass", "token"})
    res = SimpleNamespace(status_code=200, url="http://t/acct", headers={}, text=page)
    try:
        assert session_guard.looks_logged_out(res) is lost
    finally:
        engine.current().session["login_form"] = None


def test_a_login_page_at_the_root_is_recognised():
    engine.current().session["login_path"] = "/"
    res = lambda loc: SimpleNamespace(status_code=302, url="http://t/a", headers={"Location": loc}, text="")  # noqa: E731
    try:
        assert session_guard.looks_logged_out(res("/")) and session_guard.looks_logged_out(res("http://t/"))
        assert not session_guard.looks_logged_out(res("/home")) and not session_guard.looks_logged_out(res("/.well-known"))
    finally:
        engine.current().session["login_path"] = None
