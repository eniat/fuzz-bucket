"""
    Tests for session-drop detection and re-login.
"""
from argparse import Namespace
from types import SimpleNamespace

from fuzzbucket.runtime import engine, session_guard


class _Resp:
    def __init__(self, status=200, headers=None, url="http://t/app", text=""):
        self.status_code = status
        self.headers = headers or {}
        self.url = url
        self.text = text


class _Auth:
    def __init__(self, result):
        self.result = result
        self.calls = 0

    def http_login(self, *a, **k):
        self.calls += 1
        return self.result() if callable(self.result) else self.result


class _Ctx:
    def __init__(self, login_result=True):
        self.auth = _Auth(login_result)
        self.util = type("U", (), {"status": staticmethod(lambda *a, **k: None)})()


def _args(auth=True):
    return Namespace(auth=auth, username="u", password="p",
                     login_path="/login", start_url="http://t/")


def test_disabled_without_auth():
    session_guard.configure(_args(auth=False))
    assert session_guard.enabled() is False


def test_detects_401_and_login_redirect_and_form():
    session_guard.configure(_args())
    assert session_guard.looks_logged_out(_Resp(status=401))
    assert session_guard.looks_logged_out(_Resp(status=302, headers={"Location": "/login?next=/app"}))
    assert session_guard.looks_logged_out(_Resp(url="http://t/login", text="<input type='password'>"))
    assert not session_guard.looks_logged_out(_Resp(status=200, text="<p>welcome</p>"))


def test_recover_relogins_and_resets():
    session_guard.configure(_args())
    ctx = _Ctx(login_result=True)
    assert session_guard.recover(object(), ctx) is True
    assert session_guard.relogin_count() == 1
    assert not session_guard.is_dead()


def test_recover_gives_up_and_marks_dead():
    session_guard.configure(_args())
    # shorten cooldown so repeated attempts run
    engine.current().session["cooldown"] = 0.0
    ctx = _Ctx(login_result=False)
    for _ in range(3):
        session_guard.recover(object(), ctx)
    assert session_guard.is_dead()
    assert session_guard.enabled() is False   # dead disables further work


def test_cooldown_skips_duplicate_relogin():
    session_guard.configure(_args())
    engine.current().session["cooldown"] = 1000.0
    ctx = _Ctx(login_result=True)
    session = object()
    assert session_guard.recover(session, ctx) is True   # first does the login
    assert session_guard.recover(session, ctx) is True   # within cooldown, skipped
    assert ctx.auth.calls == 1


def test_a_new_session_is_not_taken_for_one_that_is_gone():
    # Python gives the id of a freed object to the next one
    session_guard.configure(_args())
    ctx = _Ctx(login_result=True)
    for _ in range(3):
        assert session_guard.recover(object(), ctx) is True
    assert ctx.auth.calls == 3


# --- looks_logged_out boundary ---------------------------------------------

def _page(status=200, url="", loc="", body=""):
    return SimpleNamespace(status_code=status, url=url,
                                 headers={"Location": loc}, text=body)


def test_logged_out_redirect_to_login_path():
    engine.current().session["login_path"] = "/login"
    assert session_guard.looks_logged_out(_page(302, loc="/login?next=/home"))


def test_logged_out_ignores_login_prefixed_siblings():
    engine.current().session["login_path"] = "/login"
    assert not session_guard.looks_logged_out(_page(302, loc="/loginhistory"))
    assert not session_guard.looks_logged_out(_page(302, loc="/user/login-audit"))


def test_logged_out_allows_login_with_extension():
    engine.current().session["login_path"] = "/login"
    assert session_guard.looks_logged_out(_page(302, loc="/login.php"))


def test_logged_out_password_form_uses_boundary():
    engine.current().session["login_path"] = "/login"
    pw = '<input type="password">'
    assert session_guard.looks_logged_out(_page(200, url="http://t/login", body=pw))
    assert not session_guard.looks_logged_out(_page(200, url="http://t/loginhistory", body=pw))
