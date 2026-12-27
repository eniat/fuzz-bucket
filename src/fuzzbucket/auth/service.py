from collections.abc import Sequence
from typing import Any

import requests

from ..core import utility
from ..runtime import session_guard
from .auth import build_sessions, login, selenium_login


class AuthService:
    """
        Every login of a run goes through here: a password the target turned
        down is not sent again, and a run that cannot log in stops.
    """
    def __init__(self, util: Any = utility):
        self.util = util

    def http_login(self, session: requests.Session, start_url: str, username: str,
                   password: str, login_path: str | None = None,
                   selectors: dict[str, str] | None = None,
                   headers: dict[str, str] | None = None) -> bool:
        if not session_guard.may_login("http"):
            return False
        ok = login(session, start_url, username, password, login_path, selectors, headers)
        session_guard.note_login("http", ok)
        if not ok:
            self.util.status("[!] HTTP login failed")
        return ok

    def selenium_login(self, driver: Any, base_url: str, username: str,
                       password: str, login_path: str | None = None,
                       selectors: dict[str, str] | None = None) -> bool:
        if not session_guard.may_login("browser"):
            return False
        ok = selenium_login(driver, base_url=base_url, username=username, password=password,
                           login_path=login_path, selectors=selectors)
        session_guard.note_login("browser", ok)
        if not ok:
            self.util.status("[!] Selenium login failed")
        return ok

    def build_sessions(self, auth: bool, username: str | None, password: str | None,
                       start_url: str, login_path: str | None,
                       desired_tasks: int | None = None,
                       threads_per_sess: int | None = None,
                       max_sess: int | None = None,
                       pool_headroom: float = 0.25) -> Sequence[requests.Session]:
        needs_login = bool(auth and username and password)
        pool = []
        if not needs_login or session_guard.may_login("http"):
            pool = build_sessions(
                auth=auth, username=username, password=password,
                start_url=start_url, login_path=login_path,
                desired_tasks=desired_tasks, threads_per_sess=threads_per_sess,
                max_sess=max_sess, pool_headroom=pool_headroom
            )
            if needs_login:
                session_guard.note_login("http", bool(pool))
        if auth and not pool:
            self.util.status(f"[-] Failed to create any authenticated sessions for {start_url}")
            # Carrying on unauthenticated would report logged-out pages as clean
            from types import SimpleNamespace

            session_guard.mark_dead(SimpleNamespace(util=self.util),
                                    "no authenticated session could be created")
        return pool
