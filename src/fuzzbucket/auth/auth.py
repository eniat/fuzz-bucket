import re
import time
import logging

from urllib.parse import urljoin,urlparse
from bs4 import BeautifulSoup

from ..core.utility import get_cfg
from ..runtime.throttle import buildSession

cfg = get_cfg()
log = logging.getLogger(__name__)

def seleniumLogin(driver, baseUrl, username, password, loginPath=None, selectors=None):
    """
        Log in to webapp using Selenium
    """

    # Imported lazily so non-DOM runs do not need Selenium installed
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support import expected_conditions
    from selenium.webdriver.support.wait import WebDriverWait

    try:
        # Retrieves defaults from yaml
        sel = {
            "username_field": cfg["auth"]["selectors"]["username_field"],
            "password_field": cfg["auth"]["selectors"]["password_field"],
            "submit_name": cfg["auth"]["selectors"]["submit_name"],
        }

        if selectors:
            sel.update({k: v for k, v in selectors.items() if v})

        # CLI overrides apply to Selenium login too
        override = dict(cfg["auth"].get("selectors_override") or {})
        override.update({k: v for k, v in (selectors or {}).items() if v})
        sel.update({k: v for k, v in override.items() if v})

        waits = cfg["auth"]["selenium_wait_seconds"]

        # Sets login URL
        lp = loginPath or cfg["auth"]["login_path"]
        loginUrl = lp if lp.startswith("http") else urljoin(baseUrl, lp)

        # Opens login page
        driver.get(loginUrl)

        # Waits for page to load then enters either defaults or given username
        WebDriverWait(driver, waits["short"]).until(expected_conditions.presence_of_element_located((By.NAME, sel["username_field"])) )
        driver.find_element(By.NAME, sel["username_field"]).clear()
        driver.find_element(By.NAME, sel["username_field"]).send_keys(username)

        # Waits for page to load then enters either defaults or given password
        WebDriverWait(driver, waits["short"]).until(expected_conditions.presence_of_element_located((By.NAME, sel["password_field"])))
        driver.find_element(By.NAME, sel["password_field"]).clear()
        driver.find_element(By.NAME, sel["password_field"]).send_keys(password)

        # Submits form
        driver.find_element(By.NAME, sel["submit_name"]).click()

        # Success based on URL changing or login disappearing
        WebDriverWait(driver, waits["medium"]).until(
            lambda d: (
                    expected_conditions.invisibility_of_element_located((By.NAME, sel["username_field"]))(d)
                    or d.current_url != loginUrl
                    or ("login" not in d.current_url.lower())
            )
        )

        return True

    except Exception:
        log.warning("Selenium login failed", exc_info=True)
        return False

def _detectLoginFields(form):
    """
        Best-effort detection of the username, password and submit field names
        from a login form so the tool is not tied to one app's naming.
    """
    out = {}

    # Password field: the input of type password
    pw = form.find("input", attrs={"type": re.compile(r"^password$", re.I)})
    if not pw:
        # Fall back to a name/id that looks like a password field
        pw = form.find("input", attrs={"name": re.compile(r"pass", re.I)})
    if pw and pw.get("name"):
        out["password_field"] = pw.get("name")

    # Username field: first visible text-like input that is not the password
    skipTypes = {"password", "hidden", "submit", "button", "reset", "checkbox", "radio", "file", "image"}
    for inp in form.find_all("input"):
        name = inp.get("name")
        if not name or name == out.get("password_field"):
            continue
        itype = (inp.get("type") or "text").lower()
        if itype in skipTypes:
            continue
        out["username_field"] = name
        break

    # Submit control: prefer an explicit submit with a name
    submit = form.find("input", attrs={"type": re.compile(r"^(submit|image)$", re.I)})
    if not submit:
        submit = form.find("button", attrs={"type": re.compile(r"^submit$", re.I)}) or form.find("button")
    if submit and submit.get("name"):
        out["submit_name"] = submit.get("name")

    return out


def login(session, baseUrl, username, password, loginPath=None, selectors=None, headers=None):
    """
        Log in to webapp using given/default credentials
    """

    try:
        # Retrieves defaults from yaml
        sel = {
            "username_field": cfg["auth"]["selectors"]["username_field"],
            "password_field": cfg["auth"]["selectors"]["password_field"],
            "submit_name": cfg["auth"]["selectors"]["submit_name"],
        }

        # Track which fields are pinned (by CLI override or caller) so
        # auto-detection does not clobber them.
        explicit = set()
        override = dict(cfg["auth"].get("selectors_override") or {})
        if selectors:
            override.update({k: v for k, v in selectors.items() if v})
        for k, v in override.items():
            if v:
                sel[k] = v
                explicit.add(k)

        # Sets login URL
        lp = loginPath or cfg["auth"]["login_path"]
        loginUrl = lp if lp.startswith(("http://", "https://")) else urljoin(baseUrl, lp)

        reqHeaders = {
            "User-Agent": cfg["http"]["user_agent"],
            "Referer": loginUrl,
        }

        if headers:
            reqHeaders.update(headers)

        res = session.get(loginUrl, headers=reqHeaders, timeout=cfg["http"]["timeout_get_seconds"])
        if res.status_code >= 400:
            return False

        soup = BeautifulSoup(res.text, "html.parser")

        # pick first form on the page, if not post to loginURL
        form = soup.find("form")
        postUrl = loginUrl

        if form:
            action = form.get("action")

            if action and not action.startswith("javascript:"):
                postUrl = urljoin(loginUrl, action)

        # Auto-detect the field names from the form so we are not tied to a
        # particular app's naming. Caller overrides (explicit) always win.
        if form:
            detected = _detectLoginFields(form)
            for key, val in detected.items():
                if val and key not in explicit:
                    sel[key] = val
            log.debug("login fields: %s (detected=%s, explicit=%s)", sel, detected, sorted(explicit))

        data = {}

        if form:
            for inp in form.find_all("input"):
                name = inp.get("name")

                if not name:
                    continue

                itype = (inp.get("type") or "").lower()

                if itype in ("hidden", "submit"):
                    data[name] = inp.get("value", "")

        data[sel["username_field"]] = username
        data[sel["password_field"]] = password

        data.setdefault(sel["submit_name"], "Login")

        pr = session.post(postUrl, data=data, headers=reqHeaders,timeout=cfg["http"]["timeout_post_seconds"], allow_redirects=False)

        if 300 <= pr.status_code < 400:
            return True


        gr = session.get(loginUrl, headers=reqHeaders, timeout=cfg["http"]["timeout_get_seconds"])
        if gr.status_code >= 400:
            return True

        gs = BeautifulSoup(gr.text, "html.parser")
        stillLogin = gs.find(attrs={"name": sel["username_field"]}) is not None
        if not stillLogin:
            return True

        lpPath = urlparse(loginUrl).path or "/"
        curPath = urlparse(gr.url).path or "/"
        return lpPath != curPath

    except Exception :
        log.warning("HTTP login failed", exc_info=True)
        return False

def buildSessions(auth, username, password, start_url, login_path, desiredTasks=None, threadsPerSess= None, maxSess=None, poolHeadroom=0.25):
    """
        To resolve HTTP login failures from threads spamming auth set up a pool of logged in sessions shared by threads
    """
    MAX_WORKERS = int(cfg["concurrency"]["max_workers"])
    TPS = int(threadsPerSess or cfg["concurrency"]["threads_per_session"])
    TPS = max(1, TPS)

    # Amount of tasks
    tasks = int(desiredTasks) if desiredTasks is not None else MAX_WORKERS

    # Amoount of sessiosn needed and the cap
    pool = max(1, (tasks + TPS - 1) // TPS)
    cap = int(maxSess or cfg["concurrency"].get("max_sessions_cap", pool))
    pool = min(pool, max(1, cap))

    sessPool =[]
    for i in range(pool):

        # Create slight headroom for redirects ect
        headroom = max(2, int(TPS * poolHeadroom))
        pool_size = TPS + headroom

        # Shared throttled adapter: rate limiting, retries and 429 back off
        # Non-blocking pool: a thread must not sit waiting for a connection
        # after the rate limiter gave it a slot, or requests bunch up
        sess = buildSession(poolSize=pool_size, block=False)
        sess.cookies.clear()

        wait = int(cfg["auth"]["post_cookie_clear_wait"])
        if wait > 0:
            time.sleep(wait)

        # Login once per session
        if auth and username and password:
            try:
                ok = login(sess, start_url, username, password, login_path)
                if not ok:
                    log.warning("HTTP login failed during session")
                    continue
            except Exception:
                log.debug("Session login failed", exc_info=True)
                continue
            # Delay to not cause failures
            time.sleep(0.05 * (i + 1))
        sessPool.append(sess)

    if auth and username and password and not sessPool:
        log.warning("No authenticated sessions could be created")
    return sessPool