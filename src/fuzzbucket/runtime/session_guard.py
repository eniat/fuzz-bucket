import time
import logging
import threading

log = logging.getLogger(__name__)

# Detects when an authenticated session has dropped mid-run (expired, logged
# out) and re-logs in, or stops the run loudly if it cannot. Without this a
# dead session just looks like a clean result.

_STATE = {
    "enabled": False,
    "login_path": None,
    "start_url": None,
    "username": None,
    "password": None,
    "cooldown": 5.0,
    "max_fails": 3,
    "lock": threading.Lock(),
    "last_relogin": float("-inf"),
    "fails": 0,
    "relogins": 0,
    "dead": False,
    "warned_dead": False,
}


def configure(args):
    """
        Arm the guard from the run's auth settings. No-op unless --auth.
    """
    enabled = bool(getattr(args, "auth", False) and getattr(args, "username", None))
    _STATE.update({
        "enabled": enabled,
        "login_path": getattr(args, "login_path", None),
        "start_url": getattr(args, "start_url", None),
        "username": getattr(args, "username", None),
        "password": getattr(args, "password", None),
        "last_relogin": float("-inf"),
        "fails": 0,
        "relogins": 0,
        "dead": False,
        "warned_dead": False,
    })


def enabled():
    return _STATE["enabled"] and not _STATE["dead"]


def is_dead():
    return _STATE["dead"]


def relogin_count():
    return _STATE["relogins"]


def looks_logged_out(response):
    """
        Heuristics for a logged-out response: 401, a redirect to the login
        path, or a login (password) form reappearing on the page.
    """
    if response is None:
        return False
    try:
        status = getattr(response, "status_code", 0)
        if status == 401:
            return True

        loginPath = (_STATE.get("login_path") or "").strip("/")
        loc = response.headers.get("Location", "") or ""
        if 300 <= status < 400 and loginPath and loginPath in loc:
            return True

        # A password field reappearing where we expected authed content
        if loginPath:
            url = getattr(response, "url", "") or ""
            body = (response.text or "").lower()
            if loginPath in url and ('type="password"' in body or "type='password'" in body):
                return True
    except Exception:
        return False
    return False


def recover(session, ctx):
    """
        Re-login the session (cooldown-guarded so threads do not stampede).
        After max_fails failures the run is marked dead and stops loudly.
    """
    if not _STATE["enabled"] or _STATE["dead"] or ctx is None:
        return False
    if not (_STATE["username"] and _STATE["start_url"]):
        _mark_dead(ctx, "no stored credentials to re-login with")
        return False

    with _STATE["lock"]:
        now = time.monotonic()
        # A peer thread just re-logged in; assume recovered
        if now - _STATE["last_relogin"] < _STATE["cooldown"]:
            return True
        _STATE["last_relogin"] = now

        try:
            ok = ctx.auth.http_login(session, _STATE["start_url"], _STATE["username"],
                                     _STATE["password"], _STATE["login_path"])
        except Exception:
            log.debug("re-login raised", exc_info=True)
            ok = False

        if ok:
            _STATE["fails"] = 0
            _STATE["relogins"] += 1
            ctx.util.status("[*] Session had dropped; re-logged in and continuing")
            return True

        _STATE["fails"] += 1
        if _STATE["fails"] >= _STATE["max_fails"]:
            _mark_dead(ctx, f"re-login failed {_STATE['fails']} times")
        return False


def _mark_dead(ctx, why):
    _STATE["dead"] = True
    if not _STATE["warned_dead"]:
        _STATE["warned_dead"] = True
        try:
            ctx.util.status(f"[!] Authenticated session lost and could not be restored ({why}). "
                            "Stopping so results are not mistaken for a clean scan.")
        except Exception:
            pass
