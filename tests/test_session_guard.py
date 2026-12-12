"""
    Tests for session-drop detection and re-login.
"""
from argparse import Namespace

from fuzzbucket.runtime import session_guard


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
    session_guard._STATE["cooldown"] = 0.0
    ctx = _Ctx(login_result=False)
    for _ in range(3):
        session_guard.recover(object(), ctx)
    assert session_guard.is_dead()
    assert session_guard.enabled() is False   # dead disables further work


def test_cooldown_skips_duplicate_relogin():
    session_guard.configure(_args())
    session_guard._STATE["cooldown"] = 1000.0
    ctx = _Ctx(login_result=True)
    assert session_guard.recover(object(), ctx) is True   # first does the login
    assert session_guard.recover(object(), ctx) is True   # within cooldown, skipped
    assert ctx.auth.calls == 1
