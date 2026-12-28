from __future__ import annotations

import json
import logging
import os
import shutil
from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from urllib3.exceptions import HTTPError

from . import runstate, sessions
from .browser_headers import TargetHeaders
from .browser_proxy import BrowserProxy

if TYPE_CHECKING:
    from selenium.webdriver import Chrome
    from selenium.webdriver.chrome.options import Options as ChromeOptions
    from selenium.webdriver.remote.webdriver import WebDriver

    from ..core.scope import Scope
    from ..runtime.context import AppContext, Config

try:
    from selenium.common.exceptions import (
        NoSuchElementException,
        TimeoutException,
        UnexpectedAlertPresentException,
        WebDriverException,
    )
except ImportError:         # the base install has no browser
    class WebDriverException(Exception):    # type: ignore[no-redef]  # noqa: N818
        pass

    class NoSuchElementException(WebDriverException):   # type: ignore[no-redef]  # noqa: N818
        pass

    class TimeoutException(WebDriverException):     # type: ignore[no-redef]  # noqa: N818
        pass

    class UnexpectedAlertPresentException(WebDriverException):  # type: ignore[no-redef]  # noqa: N818
        pass

log = logging.getLogger(__name__)

# What driving Chrome can raise: Selenium's own errors, or chromedriver gone
# from under it. Anything else is a bug and is not hidden.
BROWSER_ERRORS = (WebDriverException, HTTPError, OSError)

# Chrome-side URL blocking for HTTPS paths, which the local proxy only sees as
# a CONNECT (plain HTTP is checked there, exactly). Wildcards cannot match whole
# words, so the short verbs of the denylist (remove, drop, pay...) are not here.
_DENY_WORDS = [
    "logOut", "log-out", "log_out", "signOut", "sign-out", "sign_out", "logOff",
    "delete", "destroy", "reset", "password", "passwd", "setup", "install",
    "deactivate", "unsubscribe", "purge", "wipe",
]


def deny_patterns(scope: Scope) -> list[str]:
    """
        Chrome URL patterns for the built-in denylist, minus the words an
        --allow pattern names or matches. The rest stay blocked: one --allow
        must not open every denylisted HTTPS page to the browser. Chrome minds
        the case, so each word is there in the ways an address writes it.
    """
    allow = getattr(scope, "allow", None) or []
    words = [w for w in _DENY_WORDS
             if not any(w.lower() in r.pattern.lower() or r.search(w) for r in allow)]
    spelled = [s for w in words for s in (w.lower(), w, w[0].upper() + w[1:], w.capitalize(), w.title(), w.upper())]
    return [f"https://*/*{s}*" for s in dict.fromkeys(spelled)]


_NO_DIALOGS_JS = "for (const name of ['alert', 'confirm', 'prompt']) window[name] = () => undefined;"


def _page_of(url: str) -> str:
    return url.split("#", 1)[0].split("?", 1)[0]


def _some(hosts: Iterable[str]) -> str:
    """The first few names, for a message"""
    names = sorted(hosts)
    return ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")


def is_alive(driver: WebDriver) -> bool:
    """Whether Chrome still answers, after a command that failed."""
    try:
        return bool(driver.current_url is not None)
    except UnexpectedAlertPresentException:
        return True         # a dialog of the page is an answer too
    except BROWSER_ERRORS:
        return False


def open_page(driver: WebDriver, url: str) -> bool:
    """
        driver.get that gives up on a page that never finishes loading (a slow
        resource, or a script that keeps reloading it). What did load is kept,
        so the caller can still look at it. Returns False on a timeout.
    """
    try:
        driver.get(url)
        return True
    except TimeoutException:
        log.debug("Page load timed out: %s", url)
        try:
            driver.execute_script("window.stop();")
        except BROWSER_ERRORS:
            log.debug("Could not stop the page", exc_info=True)
        return False


def add_run_cookies(driver: WebDriver, url: str) -> None:
    """
        Give Chrome the --cookie/-r cookies for this host, and no other. The
        proxy cannot: the browser owns its cookies.
    """
    parts = urlsplit(url)
    host = parts.netloc.rpartition("@")[2]
    # Chrome ties a cookie to the scheme that set it, and a site on the
    # default port may well move the browser from HTTP to HTTPS
    places = [f"{parts.scheme}://{host}/"]
    if parts.scheme == "http" and parts.port in (None, 80):
        places.append(f"https://{parts.hostname}/")
    for name, value in sessions.target_cookies().items():
        taken = False
        for place in places:
            # Chrome only takes these two prefixes as secure cookies
            secure = place.startswith("https") and name.startswith(("__Host-", "__Secure-"))
            try:
                done = driver.execute_cdp_cmd("Network.setCookie", {
                    "name": name, "value": str(value), "url": place, "secure": secure})
                taken = taken or (done or {}).get("success", True)
            except BROWSER_ERRORS:
                log.debug("could not set cookie %s", name, exc_info=True)
        if not taken and runstate.once("browser-cookies"):
            runstate.problem("the browser did not accept every --cookie value, so it may have been logged out")


class Browser:
    """
        A Selenium Chrome plus the local filtering proxy it is forced through.
        Use start_browser(); always call close().
    """

    def __init__(self, driver: Chrome, proxy: BrowserProxy, headers: TargetHeaders | None = None,
                 status: Callable[..., None] = log.info, purpose: str = "the browser checks") -> None:
        self.driver = driver
        self.purpose = purpose
        self.without: set[str] = set()      # other hosts a page wanted a script from
        self.blocked: set[str] = set()      # scripts of the target the denylist or --scope keeps out
        self.unopened: set[str] = set()     # and pages to test
        self.wanted: set[str] = set()       # other hosts a page wanted anything from
        self.status = status
        self.proxy = proxy
        self.headers = headers

    def _refused(self) -> list[tuple[str, str]]:
        """
            (type, address) of the pages and scripts Chrome asked for since the
            last call and did not get. Its own log also has what the page does
            not show, such as a module importing another one.
        """
        asked, stopped = [], set()
        for entry in self.driver.get_log("performance"):
            event = json.loads(entry["message"])["message"]
            params = event.get("params") or {}
            if event["method"] == "Network.requestWillBeSent":
                url = params["request"]["url"]
                self.wanted.add((urlsplit(url).hostname or "").lower())
                if params.get("type") in ("Document", "Script"):
                    asked.append((params["requestId"], params["type"], url))
            elif event["method"] == "Network.loadingFailed" and params.get("blockedReason") == "inspector":
                stopped.add(params["requestId"])        # one of deny_patterns()
        # A script that redirects is missing for the sake of where it went
        moved = self.proxy.redirects
        asked = [(number, kind, moved.get(url, url) if kind == "Script" else url) for number, kind, url in asked]
        return [(kind, url) for number, kind, url in asked
                if number in stopped or not self.proxy.lets_through(url)]

    def forget(self) -> None:
        """Leave out what was opened before the pages to test, such as the login."""
        try:
            self._refused()
        except BROWSER_ERRORS:
            log.debug("Could not read Chrome's log", exc_info=True)

    def note_blocked(self, page: str) -> None:
        """
            Remember what this page needed and did not get: its scripts, or the
            page itself. A blank or half built page has nothing to find, which
            is not clean. What an --exclude names is left out on purpose.
        """
        scope = self.proxy.scope
        for kind, url in self._refused():
            if scope is not None and scope.excluded(url):
                continue
            if kind == "Document":
                # Only the page itself: a frame is a page of its own
                if _page_of(url) == _page_of(page):
                    self.unopened.add(_page_of(url))
            elif self.proxy.is_elsewhere((urlsplit(url).hostname or "").lower()):
                self.without.add((urlsplit(url).hostname or "").lower())
            else:
                self.blocked.add(_page_of(url))

    def close(self) -> None:
        if self.headers is not None:
            self.headers.close()
        try:
            if self.driver is not None:
                self.forget()       # what the last page wanted still counts
                self.driver.quit()
        except BROWSER_ERRORS:
            log.debug("driver.quit() failed", exc_info=True)
        if self.proxy is not None:
            self.proxy.close()
            self._name_refused()

    def _name_refused(self) -> None:
        """
            Say once which other hosts the pages wanted. A page without one of
            its scripts was not tested as a user gets it, so the run exits 2.
        """
        if self.without:
            runstate.problem(f"{self.purpose} opened pages without their scripts from {_some(self.without)}, as the "
                             "browser stays on the target. Add --browser-host HOST to load them, or --exclude HOST "
                             "when the pages work without")
        if self.blocked:
            runstate.problem(f"{self.purpose} opened pages without their scripts {_some(self.blocked)}, which the "
                             "denylist or --scope blocks. Add an --allow (or --scope) for them, or --exclude them "
                             "when the pages work without")
        if self.unopened:
            runstate.problem(f"{self.purpose} could not open {_some(self.unopened)}, which the denylist or --scope "
                             "blocks")
        # Chrome calls hosts of its own too (updates, accounts.google.com). They
        # are refused as well, but no page asked for them.
        new = {host for host in (self.proxy.refused & self.wanted) - self.without
               if runstate.once(f"browser-host:{host}")}
        if new:
            self.status(f"[*] The browser stays on the target, so it loaded nothing from {_some(new)}. "
                        "If the pages need it to work, add --browser-host HOST.")


def _chrome_options(cfg: Config, headless: bool, proxy_address: str) -> ChromeOptions:
    from selenium.webdriver.chrome.options import Options

    http = cfg.get("http", {})
    options = Options()
    if headless:
        options.add_argument("--headless=new")
    options.add_argument("--window-size=1920,1080")
    options.add_argument("--log-level=3")
    if http.get("user_agent"):
        options.add_argument(f"--user-agent={http['user_agent']}")
    options.add_experimental_option("excludeSwitches", ["enable-logging"])
    # Chrome's own list of what a page asked for, see Browser._refused()
    options.set_capability("goog:loggingPrefs", {"performance": "ALL"})
    # Everything, loopback included, goes through the filtering proxy
    options.add_argument(f"--proxy-server={proxy_address}")
    options.add_argument("--proxy-bypass-list=<-loopback>")
    if not http.get("verify_tls", True):
        options.add_argument("--ignore-certificate-errors")
    # Chrome refuses to start as root without this (common on Kali)
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        options.add_argument("--no-sandbox")
    return options


def _launch(options: ChromeOptions) -> Chrome:
    """
        No third-party traffic during an engagement: Selenium Manager sends
        usage stats and looks up driver versions online. Turn the stats off
        and, when a chromedriver is installed, use it directly so no lookup
        happens at all.
    """
    from selenium import webdriver
    from selenium.webdriver.chrome.service import Service

    os.environ["SE_AVOID_STATS"] = "true"
    local = shutil.which("chromedriver")
    if local:
        return webdriver.Chrome(options=options, service=Service(executable_path=local))
    return webdriver.Chrome(options=options)


def _prepare_chrome(driver: WebDriver, scope: Scope | None) -> None:
    """
        What Chrome is told before it opens a page
    """
    # A dialog fails whatever command runs while it is open, so one stored
    # alert() would keep its page from being tested. No check looks at dialogs.
    try:
        driver.execute_cdp_cmd("Page.addScriptToEvaluateOnNewDocument", {"source": _NO_DIALOGS_JS})
    except BROWSER_ERRORS:
        log.debug("Could not turn off the dialogs of the page", exc_info=True)

    # Also block denylisted URLs inside Chrome (covers HTTPS paths)
    if scope is not None and getattr(scope, "default_exclude", None) is not None:
        try:
            driver.execute_cdp_cmd("Network.enable", {})
            driver.execute_cdp_cmd("Network.setBlockedURLs", {"urls": deny_patterns(scope)})
        except BROWSER_ERRORS:
            log.debug("CDP URL blocking unavailable", exc_info=True)


def _feed_headers(driver: WebDriver, proxy: BrowserProxy) -> TargetHeaders | None:
    """
        HTTP gets the -H headers in the proxy, HTTPS inside Chrome
    """
    headers = sessions.target_headers()
    if not headers:
        return None
    try:
        return TargetHeaders(driver.capabilities["goog:chromeOptions"]["debuggerAddress"], headers,
                             proxy.is_target, proxy.headers_lost)
    except Exception:
        # A second connection through another library: without it the run
        # goes on, but says the headers were left out
        log.debug("could not watch Chrome's requests", exc_info=True)
        proxy.headers_lost()
        return None


def start_browser(ctx: AppContext, headless: bool = True, purpose: str = "the browser checks") -> Browser | None:
    """
        Start Chrome routed through a BrowserProxy that applies scope, the
        denylist, the rate limiter, the audit log and --proxy. On failure, say
        so on the console, record it so the run exits 2, and return None.
    """
    try:
        import selenium  # noqa: F401
    except ImportError:
        msg = f'Selenium is not installed, so {purpose} could not run (pip install -e ".[browser]")'
        ctx.util.status(f"[!] {msg}")
        runstate.problem(msg)
        return None

    proxy = BrowserProxy(scope=ctx.scope, timeout=float(ctx.cfg["http"].get("timeout_get_seconds", 5)) + 5)
    options = _chrome_options(ctx.cfg, headless, proxy.address)
    try:
        driver = _launch(options)
    except Exception as e:
        # Whatever stopped Chrome, the check it was for cannot run
        proxy.close()
        first = (str(e).strip().splitlines() or [e.__class__.__name__])[0][:200]
        msg = (f"Chrome could not be started, so {purpose} did not run ({e.__class__.__name__}: {first}). "
               "Check that Chrome and chromedriver are installed and their versions match")
        ctx.util.status(f"[!] {msg}")
        runstate.problem(f"Chrome could not be started for {purpose}")
        log.debug("webdriver start failed", exc_info=True)
        return None

    driver.set_page_load_timeout(float(ctx.cfg["http"].get("timeout_page_seconds", 15)))
    if "--no-sandbox" in options.arguments and runstate.once("no-sandbox"):
        ctx.util.status("[*] Running as root, so Chrome has no sandbox while it opens the target's pages. "
                        "Run FuzzBucket as a normal user to keep it on.")
    _prepare_chrome(driver, ctx.scope)
    return Browser(driver, proxy, _feed_headers(driver, proxy), ctx.util.status, purpose)
