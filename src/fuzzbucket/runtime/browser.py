import logging
import os
import shutil

from . import runstate
from .browser_proxy import BrowserProxy

log = logging.getLogger(__name__)

# Chrome-side URL blocking (works for HTTPS paths too, which the local proxy
# only sees as a CONNECT). Wildcard forms of the built-in safety denylist.
_DENY_PATTERNS = [
    "*logout*", "*log-out*", "*log_out*", "*signout*", "*sign-out*", "*sign_out*",
    "*logoff*", "*delete*", "*destroy*", "*reset*", "*password*", "*passwd*",
    "*setup*", "*install*", "*deactivate*", "*unsubscribe*",
]


class Browser:
    """
        A Selenium Chrome plus the local filtering proxy it is forced through.
        Use start_browser(); always call close().
    """

    def __init__(self, driver, proxy):
        self.driver = driver
        self.proxy = proxy

    def close(self):
        try:
            if self.driver is not None:
                self.driver.quit()
        except Exception:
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
    try:
        timeout = float(cfg["http"]["timeout_get_seconds"]) + 5
    except Exception:
        timeout = 10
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
        proxy.close()
        first = (str(e).strip().splitlines() or [e.__class__.__name__])[0][:200]
        msg = (f"Chrome could not be started, so {purpose} did not run ({e.__class__.__name__}: {first}). "
               "Check that Chrome and chromedriver are installed and their versions match")
        ctx.util.status(f"[!] {msg}")
        runstate.problem(f"Chrome could not be started for {purpose}")
        log.debug("webdriver start failed", exc_info=True)
        return None

    # Also block denylisted URLs inside Chrome (covers HTTPS paths). Skipped
    # when --allow is in use, since Chrome patterns cannot express re-permits.
    if scope is not None and not getattr(scope, "allow", None) and getattr(scope, "default_exclude", None) is not None:
        try:
            driver.execute_cdp_cmd("Network.enable", {})
            driver.execute_cdp_cmd("Network.setBlockedURLs", {"urls": _DENY_PATTERNS})
        except Exception:
            log.debug("CDP URL blocking unavailable", exc_info=True)

    return Browser(driver, proxy)
