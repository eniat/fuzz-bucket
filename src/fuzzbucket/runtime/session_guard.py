import logging
import threading
import time

log = logging.getLogger(__name__)

# Detects when an authenticated session has dropped mid-run (expired, logged
# out) and re-logs in, or stops the run loudly if it cannot. Without this a
# dead session just looks like a clean result.

_STATE: dict = {
    "enabled": False,
    "login_path": None,
    "start_url": None,
    "username": None,
    "password": None,
    "cooldown": 5.0,
    "max_fails": 3,
    "lock": threading.Lock(),
    "last_relogin": {},
    "fails": 0,
    "relogins": 0,
    "dead": False,
    "warned_dead": False,
    "logins": {},
}


def configure(args):
    """
        Arm the guard from the run's auth settings. No-op unless --auth.
    """
    enabled = bool(getattr(args, "auth", False) and getattr(args, "username", None))
    login_path = getattr(args, "login_path", None)
    if not login_path:
        # Same default the HTTP login uses, so a redirect to it is recognised
        try:
            from ..core.utility import get_cfg
            login_path = get_cfg()["auth"]["login_path"]
        except Exception:
            login_path = "/login"
    _STATE.update({
        "enabled": enabled,
        "login_path": login_path,
        "start_url": getattr(args, "start_url", None),
        "username": getattr(args, "username", None),
        "password": getattr(args, "password", None),
        "last_relogin": {},
        "fails": 0,
        "relogins": 0,
        "dead": False,
        "warned_dead": False,
        "logins": {},
    })


def login_at(url):
    """
        Re-login against this URL's host from now on (--openapi targets, where
        the start URL may be the spec itself).
    """
    _STATE["start_url"] = url


def enabled():
    return _STATE["enabled"] and not _STATE["dead"]


def is_dead():
    return _STATE["dead"]


def may_login(kind):
    """
        Whether another login may be sent. Once the target turned the password
        down it is not tried again: every phase and session used to post it
        anew, which can lock the account. A login that worked before may be
        repeated, that is how a dropped session is restored. kind is "http" or
        "browser", since a login page built by JavaScript only works in one.
    """
    return not _STATE["dead"] and _STATE["logins"].get(kind) is not False


def note_login(kind, ok):
    """Remember how a login went. One that worked is never undone by a later one."""
    if _STATE["enabled"] and not _STATE["logins"].get(kind):
        _STATE["logins"][kind] = bool(ok)


def relogin_count():
    return _STATE["relogins"]


def is_login_location(target, login_path):
    """
        Does `target` (a URL or Location header, possibly relative) point at
        the login path? Compares on the URL path with a boundary, not a bare
        substring, so /login matches /login, /login.php and /login/next but
        not /loginhistory or /user/login-audit.
    """
    if not login_path:
        return False
    from urllib.parse import urlparse
    path = urlparse(target).path or target
    path = "/" + path.strip("/")
    lp = "/" + login_path.strip("/")
    return path == lp or path.startswith(lp + "/") or path.startswith(lp + ".")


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

        login_path = (_STATE.get("login_path") or "").strip("/")
        if login_path.startswith(("http://", "https://")):
            from urllib.parse import urlparse
            login_path = urlparse(login_path).path.strip("/")
        loc = response.headers.get("Location", "") or ""
        if 300 <= status < 400 and is_login_location(loc, login_path):
            return True

        # A password field reappearing where we expected authed content
        if login_path:
            url = getattr(response, "url", "") or ""
            body = (response.text or "").lower()
            if is_login_location(url, login_path) and ('type="password"' in body or "type='password'" in body):
                return True
    except Exception:
        return False
    return False


def recover(session, ctx):
    """
        Re-login this session. Each session object is re-logged in on its own
        (threads sharing one session are cooldown-guarded so they do not
        stampede). A re-login that fails is retried once straight away; if that
        also fails the run is marked dead and stops loudly, because carrying on
        would fuzz logged-out pages and report them as clean (or as findings).
        Returns True only when this session is logged in again.
    """
    if not _STATE["enabled"] or _STATE["dead"] or ctx is None:
        return False
    if not (_STATE["username"] and _STATE["start_url"]):
        _mark_dead(ctx, "no stored credentials to re-login with")
        return False

    key = id(session)
    with _STATE["lock"]:
        if _STATE["dead"]:
            return False
        now = time.monotonic()
        # A thread sharing this same session just re-logged it in
        if now - _STATE["last_relogin"].get(key, float("-inf")) < _STATE["cooldown"]:
            return True

        ok = False
        for _attempt in range(2):
            try:
                ok = ctx.auth.http_login(session, _STATE["start_url"], _STATE["username"],
                                         _STATE["password"], _STATE["login_path"])
            except Exception:
                log.debug("re-login raised", exc_info=True)
                ok = False
            if ok:
                break

        if ok:
            _STATE["last_relogin"][key] = time.monotonic()
            _STATE["fails"] = 0
            _STATE["relogins"] += 1
            ctx.util.status("[*] Session had dropped; re-logged in and continuing")
            return True

        _STATE["fails"] += 1
        _mark_dead(ctx, "re-login failed")
        return False


def mark_dead(ctx, why):
    """
        Public: stop the run loudly (e.g. no authenticated session could be
        created for a phase).
    """
    if _STATE["enabled"]:
        _mark_dead(ctx, why)


def _mark_dead(ctx, why):
    _STATE["dead"] = True
    if not _STATE["warned_dead"]:
        _STATE["warned_dead"] = True
        try:
            ctx.util.status(f"[!] Authenticated session lost and could not be restored ({why}). "
                            "Stopping so results are not mistaken for a clean scan.")
        except Exception:
            pass
