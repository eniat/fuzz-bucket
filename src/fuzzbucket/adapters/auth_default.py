from collections.abc import Sequence
from typing import Any

import requests

from ..auth.auth import build_sessions, login, selenium_login
from ..runtime.ports import AuthService, UtilService


class DefaultAuth(AuthService):
    """
        Wrapper for auth functions
    """
    def __init__(self, util: UtilService | None = None):
        self.util = util

    def http_login(self, session: requests.Session, start_url: str, username: str,
                   password: str, login_path: str | None = None,
                   selectors: dict[str, str] | None = None,
                   headers: dict[str, str] | None = None) -> bool:
        ok = login(session, start_url, username, password, login_path, selectors, headers)
        if not ok and self.util:
            self.util.status("[!] HTTP login failed")
        return ok

    def selenium_login(self, driver: Any, base_url: str, username: str,
                       password: str, login_path: str | None = None,
                       selectors: dict[str, str] | None = None) -> bool:
        ok = selenium_login(driver, base_url=base_url, username=username, password=password,
                           login_path=login_path, selectors=selectors)
        if not ok and self.util:
            self.util.status("[!] Selenium login failed")
        return ok

    def build_sessions(self, auth: bool, username: str | None, password: str | None,
                       start_url: str, login_path: str | None,
                       desired_tasks: int | None = None,
                       threads_per_sess: int | None = None,
                       max_sess: int | None = None,
                       pool_headroom: float = 0.25) -> Sequence[requests.Session]:
        pool = build_sessions(
            auth=auth, username=username, password=password,
            start_url=start_url, login_path=login_path,
            desired_tasks=desired_tasks, threads_per_sess=threads_per_sess,
            max_sess=max_sess, pool_headroom=pool_headroom
        )
        if self.util and auth and (not pool):
            self.util.status(f"[-] Failed to create any authenticated sessions for {start_url}")
            # Carrying on unauthenticated would report logged-out pages as clean
            from types import SimpleNamespace

            from ..runtime import session_guard
            session_guard.mark_dead(SimpleNamespace(util=self.util),
                                    "no authenticated session could be created")
        return pool
