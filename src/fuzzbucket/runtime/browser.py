import logging
import os
import shutil
from urllib.parse import urlsplit

from urllib3.exceptions import HTTPError

from . import runstate, throttle
from .browser_headers import TargetHeaders
from .browser_proxy import BrowserProxy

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
    "logout", "log-out", "log_out", "signout", "sign-out", "sign_out", "logoff",
    "delete", "destroy", "reset", "password", "passwd", "setup", "install",
    "deactivate", "unsubscribe", "purge", "wipe",
]


def deny_patterns(scope):
    """
        Chrome URL patterns for the built-in denylist, minus the words an
        --allow pattern names or matches. The rest stay blocked: one --allow
        must not open every denylisted HTTPS page to the browser.
    """
    allow = getattr(scope, "allow", None) or []
    words = [w for w in _DENY_WORDS
             if not any(w in r.pattern.lower() or r.search(w) for r in allow)]
    return [f"https://*/*{w}*" for w in words]


_NO_DIALOGS_JS = "for (const name of ['alert', 'confirm', 'prompt']) window[name] = () => undefined;"


def is_alive(driver):
    """Whether Chrome still answers, after a command that failed."""
    try:
        return bool(driver.current_url is not None)
    except UnexpectedAlertPresentException:
        return True         # a dialog of the page is an answer too
    except BROWSER_ERRORS:
        return False


def open_page(driver, url):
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


def add_run_cookies(driver, url):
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
    for name, value in throttle.target_cookies().items():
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

    def __init__(self, driver, proxy, headers=None):
        self.driver = driver
        self.proxy = proxy
        self.headers = headers

    def close(self):
        if self.headers is not None:
            self.headers.close()
        try:
            if self.driver is not None:
                self.driver.quit()
        except BROWSER_ERRORS:
            log.debug("driver.quit() failed", exc_info=True)
        if self.proxy is not None:
            self.proxy.close()


def start_browser(ctx, headless=True, purpose="the browser checks"):
    """
        Start Chrome routed through a BrowserProxy that applies scope, the
        denylist, the rate limiter, the audit log and --proxy. On failure, say
        so on the console, record it so the run exits 2, and return None.
    """
    try:
        from selenium import webdriver
        from selenium.webdriver.chrome.options import Options
    except ImportError:
        msg = f'Selenium is not installed, so {purpose} could not run (pip install -e ".[browser]")'
        ctx.util.status(f"[!] {msg}")
        runstate.problem(msg)
        return None

    scope = getattr(ctx, "scope", None)
    cfg = getattr(ctx, "cfg", None) or {}
    timeout = float(cfg.get("http", {}).get("timeout_get_seconds", 5)) + 5
    proxy = BrowserProxy(scope=scope, timeout=timeout)

    options = Options()
    if headless:
        options.add_argument("--headless=new")
    options.add_argument("--window-size=1920,1080")
    options.add_argument("--log-level=3")
    ua = cfg.get("http", {}).get("user_agent") if isinstance(cfg, dict) else None
    if ua:
        options.add_argument(f"--user-agent={ua}")
    options.add_experimental_option("excludeSwitches", ["enable-logging"])
    # Everything, loopback included, goes through the filtering proxy
    options.add_argument(f"--proxy-server={proxy.address}")
    options.add_argument("--proxy-bypass-list=<-loopback>")
    if not cfg.get("http", {}).get("verify_tls", True):
        options.add_argument("--ignore-certificate-errors")
    # Chrome refuses to start as root without this (common on Kali)
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        options.add_argument("--no-sandbox")

    # No third-party traffic during an engagement: Selenium Manager sends usage
    # stats and looks up driver versions online. Turn the stats off and, when
    # a chromedriver is installed, use it directly so no lookup happens at all.
    os.environ["SE_AVOID_STATS"] = "true"
    service = None
    local = shutil.which("chromedriver")
    if local:
        from selenium.webdriver.chrome.service import Service
        service = Service(executable_path=local)

    try:
        driver = webdriver.Chrome(options=options, service=service) if service else webdriver.Chrome(options=options)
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

    # HTTP gets the -H headers in the proxy, HTTPS inside Chrome
    feed, headers = None, throttle.target_headers()
    if headers:
        try:
            feed = TargetHeaders(driver.capabilities["goog:chromeOptions"]["debuggerAddress"], headers,
                                 proxy.is_target, proxy.headers_lost)
        except Exception:
            # A second connection through another library: without it the run
            # goes on, but says the headers were left out
            log.debug("could not watch Chrome's requests", exc_info=True)
            proxy.headers_lost()

    return Browser(driver, proxy, feed)
