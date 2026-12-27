import logging
import re
import time
from urllib.parse import urljoin, urlparse

import requests

from ..core.utility import get_cfg, parse_html
from ..runtime import runstate, session_guard
from ..runtime.browser import BROWSER_ERRORS, open_page
from ..runtime.throttle import SEND_ERRORS, build_session, origin, redirect_allowed

cfg = get_cfg()
log = logging.getLogger(__name__)

def selenium_login(driver, base_url, username, password, login_path=None, selectors=None):
    """
        Log in to webapp using Selenium
    """

    # Imported lazily so non-DOM runs do not need Selenium installed
    from selenium.webdriver.common.by import By
    from selenium.webdriver.common.keys import Keys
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
        lp = login_path or cfg["auth"]["login_path"]
        login_url = lp if lp.startswith("http") else urljoin(base_url, lp)

        # Opens login page
        open_page(driver, login_url)

        # Waits for a password field, by type or by its configured name
        def password_fields(d):
            return (d.find_elements(By.CSS_SELECTOR, "input[type='password' i]")
                    or d.find_elements(By.NAME, sel["password_field"]))

        WebDriverWait(driver, waits["short"]).until(password_fields)

        # Same form choice and field detection as the HTTP login, so the
        # browser is not tied to one app's naming. Overrides always win.
        soup = parse_html(driver.page_source)
        form = _pick_login_form(soup, sel["username_field"])
        for key, val in _detect_login_fields(form or soup).items():
            if val and key not in override:
                sel[key] = val

        # The page chooses where its form goes, and may itself be somewhere else
        base = urljoin(driver.current_url, (soup.find("base", href=True) or {}).get("href") or "")
        actions = [form.get("action")] if form is not None else []
        if form is not None:
            actions += [el["formaction"] for el in form.find_all(["button", "input"], formaction=True)]
        for post_url in [driver.current_url, *(urljoin(base, a) for a in actions if a and not a.startswith("javascript:"))]:
            if not _may_receive_credentials(post_url, login_url, base_url):
                _refuse_credentials(login_url, post_url)
                return False

        area = driver
        if form is not None:
            position = next(i for i, f in enumerate(soup.find_all("form")) if f is form)
            area = driver.find_elements(By.TAG_NAME, "form")[position]

        for key, value in (("username_field", username), ("password_field", password)):
            field = area.find_element(By.NAME, sel[key])
            field.clear()
            field.send_keys(value)

        # Submits form: the named button, any submit button, or Enter
        old_field = area.find_element(By.NAME, sel["password_field"])
        buttons = (area.find_elements(By.NAME, sel["submit_name"])
                   or area.find_elements(By.CSS_SELECTOR, "[type='submit' i], [type='image' i], button:not([type])")
                   or area.find_elements(By.TAG_NAME, "button"))
        if buttons:
            buttons[0].click()
        else:
            old_field.send_keys(Keys.ENTER)

        # Wait for the form to go: a new page, or a single-page app hiding it
        WebDriverWait(driver, waits["medium"]).until(expected_conditions.invisibility_of_element(old_field))

        # Success is a loaded page that no longer asks for a login. A changed
        # URL proves nothing: a wrong password often lands on /login?error=1
        def logged_in(d):
            if d.execute_script("return document.readyState") != "complete":
                return False
            return not all(any(el.is_displayed() for el in d.find_elements(By.NAME, sel[k]))
                           for k in ("username_field", "password_field"))

        WebDriverWait(driver, waits["medium"]).until(logged_in)

        return True

    except (*BROWSER_ERRORS, IndexError, ValueError):   # the form went while we looked, or has a broken address
        log.warning("Selenium login failed", exc_info=True)
        return False

def _detect_login_fields(form):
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
    skip_types = {"password", "hidden", "submit", "button", "reset", "checkbox", "radio", "file", "image"}
    for inp in form.find_all("input"):
        name = inp.get("name")
        if not name or name == out.get("password_field"):
            continue
        itype = (inp.get("type") or "text").lower()
        if itype in skip_types:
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


def _pick_login_form(soup, username_field):
    """
        The form to log in with. Pages often have a search or newsletter form
        first, so take the one with a password input. A register form has two
        (password + confirm), so fewest wins.
    """
    forms = soup.find_all("form")
    passwords = [(len(f.find_all("input", attrs={"type": re.compile(r"^password$", re.I)})), i)
                 for i, f in enumerate(forms)]
    with_password = [p for p in passwords if p[0]]
    if with_password:
        return forms[min(with_password)[1]]
    for form in forms:
        if form.find("input", attrs={"name": username_field}) is not None:
            return form
    return forms[0] if forms else None


def _may_receive_credentials(post_url, *trusted_urls):
    """
        Credentials only go to the server of the login page or the target, and
        never from an https page to a plain http one. Another port is another
        server, apart from the usual step up from http to https.
    """
    try:
        scheme, host, port = origin(post_url)
    except ValueError:
        return False        # not a valid port
    for known in map(origin, trusted_urls):
        if (scheme, host, port) == known or (known, scheme, port) == (("http", host, 80), "https", 443):
            return True
    return False


def _refuse_credentials(page_url, post_url):
    log.warning("Login form on %s posts to %s, credentials not sent", page_url, post_url)
    parts = urlparse(post_url)
    runstate.problem(f"the login form posts to {parts.scheme}://{parts.netloc}, not to the target, "
                     "so the credentials were not sent")


def _drop_replaced_cookies(session):
    """
        --cookie/-r cookies carry no domain, so once the target sets a cookie
        of the same name both copies would be sent. Keep the target's one.
    """
    issued = {c.name for c in session.cookies if c.domain}
    for c in list(session.cookies):
        if not c.domain and c.name in issued:
            session.cookies.clear(c.domain, c.path, c.name)


def _shows_login_form(html, username_field, on_login_page):
    """
        Whether a page still asks for a login. On the login page itself the
        username field or any password input is enough. Elsewhere one form must
        hold both, so a change-password form is not read as a login form.
    """
    soup = parse_html(html)
    is_password = {"type": re.compile(r"^password$", re.I)}

    if on_login_page:
        return (soup.find(attrs={"name": username_field}) is not None
                or soup.find("input", attrs=is_password) is not None)

    for form in soup.find_all("form"):
        user = form.find("input", attrs={"name": username_field})
        if user is None or (user.get("type") or "").lower() == "hidden":
            continue
        if form.find("input", attrs=is_password) is not None:
            return True
    return False


def _path(url):
    return urlparse(url).path or "/"


def _cookies(session):
    return {(c.domain, c.path, c.name): c.value for c in session.cookies}


def _field_names(form):
    """Names of a form's inputs, to know the same form by on another page"""
    return {el.get("name") for el in form.find_all("input") if el.get("name")}


def _cannot_tell(login_url):
    log.warning("No login form in the HTML of %s and no sign that the login worked", login_url)
    runstate.problem(f"{login_url} has no login form in its HTML and gave no sign that the login worked. If it is "
                     "built by JavaScript, log in yourself and pass the session with --cookie or -H")
    return False


def _where_redirected(session, response, login_urls, username_field, headers):
    """
        (landed on the login page, asks for a login again) for a redirect after
        the login POST. Many apps answer a wrong password with a redirect too,
        usually back to the login page, so the 3xx alone proves nothing.
    """
    target = urljoin(response.url, response.headers.get("Location") or "")

    # Never leave the run's scope to check. The address is all there is to go on.
    if not redirect_allowed(response.url, target):
        log.info("Login redirect to %s is not followed, judged by its address only", target)
        bounced = any(session_guard.is_login_location(target, _path(u)) for u in login_urls)
        return bounced, bounced

    landed = session.get(target, headers=headers, timeout=cfg["http"]["timeout_get_seconds"])
    _drop_replaced_cookies(session)

    if landed.status_code == 401:
        return True, True

    # A hop the scope gate stopped: still a bounce if it points at the login page
    final = landed.url
    if 300 <= landed.status_code < 400:
        final = urljoin(landed.url, landed.headers.get("Location") or "")
        if any(session_guard.is_login_location(final, _path(u)) for u in login_urls):
            return True, True

    on_login_page = any(_path(final) == _path(u) for u in login_urls)
    return on_login_page, _shows_login_form(landed.text, username_field, on_login_page)


def login(session, base_url, username, password, login_path=None, selectors=None, headers=None):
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
        lp = login_path or cfg["auth"]["login_path"]
        login_url = lp if lp.startswith(("http://", "https://")) else urljoin(base_url, lp)

        req_headers = {
            "User-Agent": cfg["http"]["user_agent"],
            "Referer": login_url,
        }

        if headers:
            req_headers.update(headers)

        res = session.get(login_url, headers=req_headers, timeout=cfg["http"]["timeout_get_seconds"])
        if res.status_code >= 400:
            return False
        _drop_replaced_cookies(session)

        soup = parse_html(res.text)

        # pick the login form on the page, if not post to loginURL
        form = _pick_login_form(soup, sel["username_field"])
        post_url = login_url

        if form:
            action = form.get("action")

            if action and not action.startswith("javascript:"):
                # Relative to where the page was really served from
                post_url = urljoin(res.url, action)

        # The page chooses the action, so it could name any host
        if not _may_receive_credentials(post_url, login_url, base_url):
            _refuse_credentials(login_url, post_url)
            return False

        # Auto-detect the field names from the form so we are not tied to a
        # particular app's naming. Caller overrides (explicit) always win.
        if form:
            detected = _detect_login_fields(form)
            for key, val in detected.items():
                if val and key not in explicit:
                    sel[key] = val
            log.debug("login fields: %s (detected=%s, explicit=%s)", sel, detected, sorted(explicit))

        # Without a login form (built by JavaScript) there is nothing to tell
        # a refused login by, so it takes a sign that this one was accepted
        had_form = _shows_login_form(res.text, sel["username_field"], True)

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

        before = _cookies(session)

        def submit():
            return session.post(post_url, data=data, headers=req_headers, timeout=cfg["http"]["timeout_post_seconds"], allow_redirects=False)

        try:
            pr = submit()
        except requests.exceptions.ConnectionError:
            # The throttle does not resend a POST, but logging in twice is
            # harmless and a dropped connection must not read as a bad password
            log.debug("Login request dropped, trying once more", exc_info=True)
            pr = submit()
        _drop_replaced_cookies(session)

        # The app turned the login down (401, 403, 422...) or broke on it
        if pr.status_code >= 400:
            return False

        # What to recognise a lost session by, later in the run
        session_guard.note_login_form(post_url, _field_names(form) if had_form and form else ())

        if 300 <= pr.status_code < 400:
            # The login page can itself be reached through a redirect
            on_login_page, asks_again = _where_redirected(session, pr, (login_url, res.url),
                                                          sel["username_field"], req_headers)
            if asks_again or had_form or not on_login_page or _cookies(session) != before:
                return not asks_again
            return _cannot_tell(login_url)

        if not had_form and _cookies(session) == before:
            gr = session.get(login_url, headers=req_headers, timeout=cfg["http"]["timeout_get_seconds"])
            moved = gr.status_code < 400 and _path(gr.url) != _path(login_url)
            return moved or _cannot_tell(login_url)

        gr = session.get(login_url, headers=req_headers, timeout=cfg["http"]["timeout_get_seconds"])
        if gr.status_code == 429 or gr.status_code >= 500:
            return False        # says nothing about the login
        if gr.status_code >= 400:
            # Some apps hide the login page once logged in, so go by the answer
            return not _shows_login_form(pr.text, sel["username_field"], True)

        # Still on the login page if it shows the username field OR any
        # password input. Checking the field name alone read a failed login
        # as a success whenever that name did not match the page (a wrong
        # --login-field, or a form the detector misread).
        if not _shows_login_form(gr.text, sel["username_field"], True):
            return True

        return _path(res.url) != _path(gr.url)

    except SEND_ERRORS:
        log.warning("HTTP login failed", exc_info=True)
        return False

def build_sessions(auth, username, password, start_url, login_path, desired_tasks=None, threads_per_sess= None, max_sess=None, pool_headroom=0.25):
    """
        To resolve HTTP login failures from threads spamming auth set up a pool of logged in sessions shared by threads
    """
    max_workers = int(cfg["concurrency"]["max_workers"])
    tps = int(threads_per_sess or cfg["concurrency"]["threads_per_session"])
    tps = max(1, tps)

    # Amount of tasks
    tasks = int(desired_tasks) if desired_tasks is not None else max_workers

    # Amoount of sessiosn needed and the cap
    pool = max(1, (tasks + tps - 1) // tps)
    cap = int(max_sess or cfg["concurrency"].get("max_sessions_cap", pool))
    pool = min(pool, max(1, cap))

    sess_pool =[]
    for i in range(pool):

        # Create slight headroom for redirects ect
        headroom = max(2, int(tps * pool_headroom))
        pool_size = tps + headroom

        # Shared throttled adapter: rate limiting, retries and 429 back off
        # Non-blocking pool: a thread must not sit waiting for a connection
        # after the rate limiter gave it a slot, or requests bunch up
        # Keeps the run-wide --cookie/-r cookies: with them the run is already
        # logged in, and dropping them would fuzz logged-out pages.
        sess = build_session(pool_size=pool_size, block=False)

        # Login once per session
        if auth and username and password:
            if not login(sess, start_url, username, password, login_path):
                # The next session would only post the same credentials again,
                # which can lock the account. Go on with those that worked.
                log.warning("HTTP login failed during session")
                sess.close()
                break
            # Delay to not cause failures
            time.sleep(0.05 * (i + 1))
        sess_pool.append(sess)

    if auth and username and password and not sess_pool:
        log.warning("No authenticated sessions could be created")
    return sess_pool
