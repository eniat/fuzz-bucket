from __future__ import annotations

import logging
import re
import time
from collections.abc import Collection
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlparse

import requests
from bs4 import Tag

from ..core.run_options import Options
from . import engine

if TYPE_CHECKING:
    from ..runtime.context import AppContext, Utility

log = logging.getLogger(__name__)

_PASSWORD_INPUT = re.compile(r"type\s*=\s*[\"']?password", re.I)

# Detects when an authenticated session has dropped mid-run (expired, logged
# out) and re-logs in, or stops the run loudly if it cannot. Without this a
# dead session just looks like a clean result.

# The state is on the active engine: as a module global it outlived the run, so
# the password stayed in memory and a lost session made the next scan in the
# same process send nothing.

def _state() -> dict[str, Any]:
    return engine.current().session


def configure(args: Options) -> None:
    """
        Arm the guard from the run's auth settings. No-op unless --auth.
    """
    enabled = bool(args.auth and args.username)
    login_path = args.login_path
    if not login_path:
        # Same default the HTTP login uses, so a redirect to it is recognised
        from ..core.utility import get_cfg
        login_path = get_cfg()["auth"]["login_path"]
    _state().update({
        "enabled": enabled,
        "login_path": login_path,
        "start_url": args.start_url,
        "username": args.username,
        "password": args.password,
        "last_relogin": {},
        "relogins": 0,
        "dead": False,
        "warned_dead": False,
        "logins": {},
        "login_form": None,
    })


def login_at(url: str) -> None:
    """
        Re-login against this URL's host from now on (--openapi targets, where
        the start URL may be the spec itself).
    """
    _state()["start_url"] = url


def enabled() -> bool:
    return _state()["enabled"] and not _state()["dead"]


def is_dead() -> bool:
    return _state()["dead"]


def may_login(kind: str) -> bool:
    """
        Whether another login may be sent. Once the target turned the password
        down it is not tried again: every phase and session used to post it
        anew, which can lock the account. A login that worked before may be
        repeated, that is how a dropped session is restored. kind is "http" or
        "browser", since a login page built by JavaScript only works in one.
    """
    return not _state()["dead"] and _state()["logins"].get(kind) is not False


def note_login(kind: str, ok: bool) -> None:
    """Remember how a login went. One that worked is never undone by a later one."""
    if _state()["enabled"] and not _state()["logins"].get(kind):
        _state()["logins"][kind] = bool(ok)


def relogin_count() -> int:
    return _state()["relogins"]


def note_login_form(post_url: str, fields: Collection[str]) -> None:
    """
        Remember the login form: where it posts to, and its field names. An app
        can show it in place of any page once the session is gone.
    """
    _state()["login_form"] = (_path(post_url), urlparse(post_url).query, frozenset(fields))


def _path(url: str) -> str | None:
    """The path of a URL or Location header, or None for a broken one"""
    try:
        return "/" + (urlparse(url).path or "").strip("/")
    except ValueError:
        return None


def is_login_location(target: str | None, login_path: str | None) -> bool:
    """
        Does `target` (a URL or Location header, possibly relative) point at
        the login path? Compares on the URL path with a boundary, not a bare
        substring, so /login matches /login, /login.php and /login/next but
        not /loginhistory or /user/login-audit. A login path of / is only /.
    """
    if not login_path or not target:
        return False
    path, lp = _path(target), _path(login_path)
    if path is None or lp is None:
        return False
    return path == lp or (lp != "/" and path.startswith((lp + "/", lp + ".")))


def _is_login_form(form: Tag, base: str) -> bool:
    """Whether a form is the one the run logged in with. base is what its action starts from."""
    from ..core.utility import attr
    fields = {attr(el, "name") for el in form.find_all("input")} - {""}
    post_path, post_query, login_fields = _state()["login_form"]
    if login_fields and fields == login_fields:
        return True
    try:
        action = urljoin(base, attr(form, "action"))
    except ValueError:
        return False
    # A register or change-password form can be part of any page, one that
    # posts to the login cannot. Without an action it posts to its own page.
    # /index.php?page=login and /index.php?page=account are not the same.
    return (bool(attr(form, "action")) and _path(action) == post_path
            and (not post_query or urlparse(action).query == post_query))


def looks_logged_out(response: requests.Response) -> bool:
    """
        Heuristics for a logged-out response: 401, a redirect to the login
        path, or the login form in place of the page.
    """
    if response is None:
        return False
    status = getattr(response, "status_code", 0)
    if status == 401:
        return True

    login_path = _state().get("login_path")
    if 300 <= status < 400 and is_login_location(response.headers.get("Location", ""), login_path):
        return True

    body = response.text or ""
    if not _PASSWORD_INPUT.search(body):
        return False
    url = getattr(response, "url", "") or ""
    if is_login_location(url, login_path):
        return True
    if _state()["login_form"] is None:
        return False
    from ..core.utility import page_base, parse_html
    soup = parse_html(body)
    return any(_is_login_form(form, page_base(soup, url)) for form in soup.find_all("form")
               if _PASSWORD_INPUT.search(str(form)))


def recover(session: requests.Session, ctx: AppContext) -> bool:
    """
        Re-login this session. Each session object is re-logged in on its own
        (threads sharing one session are cooldown-guarded so they do not
        stampede). A re-login that fails is retried once straight away; if that
        also fails the run is marked dead and stops loudly, because carrying on
        would fuzz logged-out pages and report them as clean (or as findings).
        Returns True only when this session is logged in again.
    """
    if not _state()["enabled"] or _state()["dead"] or ctx is None:
        return False
    if not (_state()["username"] and _state()["start_url"]):
        _mark_dead(ctx.util, "no stored credentials to re-login with")
        return False

    with _state()["lock"]:
        if _state()["dead"]:
            return False
        now = time.monotonic()
        # A thread sharing this same session just re-logged it in
        if now - _state()["last_relogin"].get(session, float("-inf")) < _state()["cooldown"]:
            return True

        ok = False
        for _attempt in range(2):
            ok = ctx.auth.http_login(session, _state()["start_url"], _state()["username"],
                                     _state()["password"], _state()["login_path"])
            if ok:
                break

        if ok:
            _state()["last_relogin"][session] = time.monotonic()
            _state()["relogins"] += 1
            ctx.util.status("[*] Session had dropped; re-logged in and continuing")
            return True

        _mark_dead(ctx.util, "re-login failed")
        return False


def mark_dead(util: Utility, why: str) -> None:
    """
        Public: stop the run loudly (e.g. no authenticated session could be
        created for a phase).
    """
    if _state()["enabled"]:
        _mark_dead(util, why)


def _mark_dead(util: Utility, why: str) -> None:
    _state()["dead"] = True
    if not _state()["warned_dead"]:
        _state()["warned_dead"] = True
        util.status(f"[!] Authenticated session lost and could not be restored ({why}). "
                        "Stopping so results are not mistaken for a clean scan.")
