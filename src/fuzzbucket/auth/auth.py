from __future__ import annotations

import logging
import re
import time
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup, Tag

from ..core.utility import attr, get_cfg, parse_html
from ..runtime import runstate, session_guard
from ..runtime.browser import BROWSER_ERRORS, open_page
from ..runtime.redirects import origin, redirect_allowed
from ..runtime.sessions import build_session
from ..runtime.throttle import SEND_ERRORS

if TYPE_CHECKING:
    from selenium.webdriver.remote.webdriver import WebDriver
    from selenium.webdriver.remote.webelement import WebElement

cfg = get_cfg()
log = logging.getLogger(__name__)

def _selectors(selectors: dict[str, str] | None = None) -> tuple[dict[str, str], dict[str, str]]:
    """
        The names of the login fields, and the ones that are pinned (by a CLI
        override or the caller), which auto-detection must not clobber
    """
    pinned = {**(cfg["auth"].get("selectors_override") or {}), **{k: v for k, v in (selectors or {}).items() if v}}
    pinned = {k: v for k, v in pinned.items() if v}
    defaults = {k: cfg["auth"]["selectors"][k] for k in ("username_field", "password_field", "submit_name")}
    return {**defaults, **pinned}, pinned


def _use_detected(sel: dict[str, str], form: Tag, pinned: dict[str, str]) -> None:
    """
        Take the field names from the form, so we are not tied to a particular
        app's naming
    """
    for key, val in _detect_login_fields(form).items():
        if val and key not in pinned:
            sel[key] = val


def _login_address(base_url: str, login_path: str | None) -> str:
    path = login_path or cfg["auth"]["login_path"]
    return path if path.startswith(("http://", "https://")) else urljoin(base_url, path)


def _form_targets(soup: BeautifulSoup, form: Tag | None, page_url: str) -> list[str]:
    """
        Every address the form can send the password to: the page chooses where
        its form goes, and may itself be somewhere else
    """
    if form is None:
        return [page_url]
    base_tag = soup.find("base", href=True)
    base = urljoin(page_url, attr(base_tag, "href") if base_tag else "")
    actions = [attr(form, "action")]
    actions += [attr(el, "formaction") for el in form.find_all(["button", "input"], formaction=True)]
    return [page_url, *(urljoin(base, a) for a in actions if a and not a.startswith("javascript:"))]


def _type_and_submit(area: WebDriver | WebElement, sel: dict[str, str], username: str, password: str) -> WebElement:
    """
        Fill in the form and submit it: the named button, any submit button, or
        Enter. Returns the password field.
    """
    from selenium.webdriver.common.by import By
    from selenium.webdriver.common.keys import Keys

    for key, value in (("username_field", username), ("password_field", password)):
        field = area.find_element(By.NAME, sel[key])
        field.clear()
        field.send_keys(value)

    password_field = area.find_element(By.NAME, sel["password_field"])
    buttons = (area.find_elements(By.NAME, sel["submit_name"])
               or area.find_elements(By.CSS_SELECTOR, "[type='submit' i], [type='image' i], button:not([type])")
               or area.find_elements(By.TAG_NAME, "button"))
    if buttons:
        buttons[0].click()
    else:
        password_field.send_keys(Keys.ENTER)
    return password_field


def selenium_login(driver: WebDriver, base_url: str, username: str, password: str, login_path: str | None = None,
                   selectors: dict[str, str] | None = None) -> bool:
    """
        Log in to webapp using Selenium
    """

    # Imported lazily so non-DOM runs do not need Selenium installed
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support import expected_conditions
    from selenium.webdriver.support.wait import WebDriverWait

    try:
        sel, pinned = _selectors(selectors)
        waits = cfg["auth"]["selenium_wait_seconds"]
        login_url = _login_address(base_url, login_path)

        # Opens login page
        open_page(driver, login_url)

        # Waits for a password field, by type or by its configured name
        def password_fields(d: WebDriver) -> list[WebElement]:
            return (d.find_elements(By.CSS_SELECTOR, "input[type='password' i]")
                    or d.find_elements(By.NAME, sel["password_field"]))

        WebDriverWait(driver, waits["short"]).until(password_fields)

        # Same form choice and field detection as the HTTP login, so the
        # browser is not tied to one app's naming. Overrides always win.
        soup = parse_html(driver.page_source)
        form = _pick_login_form(soup, sel["username_field"])
        _use_detected(sel, form or soup, pinned)

        for post_url in _form_targets(soup, form, driver.current_url):
            if not _may_receive_credentials(post_url, login_url, base_url):
                _refuse_credentials(login_url, post_url)
                return False

        area: WebDriver | WebElement = driver
        if form is not None:
            position = next(i for i, f in enumerate(soup.find_all("form")) if f is form)
            area = driver.find_elements(By.TAG_NAME, "form")[position]
        old_field = _type_and_submit(area, sel, username, password)

        # Wait for the form to go: a new page, or a single-page app hiding it
        WebDriverWait(driver, waits["medium"]).until(expected_conditions.invisibility_of_element(old_field))

        # Success is a loaded page that no longer asks for a login. A changed
        # URL proves nothing: a wrong password often lands on /login?error=1
        def logged_in(d: WebDriver) -> bool:
            if d.execute_script("return document.readyState") != "complete":
                return False
            return not all(any(el.is_displayed() for el in d.find_elements(By.NAME, sel[k]))
                           for k in ("username_field", "password_field"))

        WebDriverWait(driver, waits["medium"]).until(logged_in)

        return True

    except (*BROWSER_ERRORS, IndexError, ValueError):   # the form went while we looked, or has a broken address
        log.warning("Selenium login failed", exc_info=True)
        return False

def _detect_login_fields(form: Tag) -> dict[str, str]:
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
        out["password_field"] = attr(pw, "name")

    # Username field: first visible text-like input that is not the password
    skip_types = {"password", "hidden", "submit", "button", "reset", "checkbox", "radio", "file", "image"}
    for inp in form.find_all("input"):
        name = attr(inp, "name")
        if not name or name == out.get("password_field"):
            continue
        itype = (attr(inp, "type") or "text").lower()
        if itype in skip_types:
            continue
        out["username_field"] = name
        break

    # Submit control: prefer an explicit submit with a name
    submit = form.find("input", attrs={"type": re.compile(r"^(submit|image)$", re.I)})
    if not submit:
        submit = form.find("button", attrs={"type": re.compile(r"^submit$", re.I)}) or form.find("button")
    if submit and submit.get("name"):
        out["submit_name"] = attr(submit, "name")

    return out


def _pick_login_form(soup: BeautifulSoup, username_field: str) -> Tag | None:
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


def _may_receive_credentials(post_url: str, *trusted_urls: str) -> bool:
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


def _refuse_credentials(page_url: str, post_url: str) -> None:
    log.warning("Login form on %s posts to %s, credentials not sent", page_url, post_url)
    parts = urlparse(post_url)
    runstate.problem(f"the login form posts to {parts.scheme}://{parts.netloc}, not to the target, "
                     "so the credentials were not sent")


def _drop_replaced_cookies(session: requests.Session) -> None:
    """
        --cookie/-r cookies carry no domain, so once the target sets a cookie
        of the same name both copies would be sent. Keep the target's one.
    """
    issued = {c.name for c in session.cookies if c.domain}
    for c in [*session.cookies]:
        if not c.domain and c.name in issued:
            session.cookies.clear(c.domain, c.path, c.name)


def _shows_login_form(html: str, username_field: str, on_login_page: bool) -> bool:
    """
        Whether a page still asks for a login. On the login page itself the
        username field or any password input is enough. Elsewhere one form must
        hold both, so a change-password form is not read as a login form.
    """
    soup = parse_html(html)
    is_user: dict[str, Any] = {"name": username_field}
    is_password: dict[str, Any] = {"type": re.compile(r"^password$", re.I)}

    if on_login_page:
        return (soup.find(None, attrs=is_user) is not None
                or soup.find("input", attrs=is_password) is not None)

    for form in soup.find_all("form"):
        user = form.find("input", attrs=is_user)
        if user is None or attr(user, "type").lower() == "hidden":
            continue
        if form.find("input", attrs=is_password) is not None:
            return True
    return False


def _path(url: str) -> str:
    return urlparse(url).path or "/"


def _cookies(session: requests.Session) -> dict[tuple[str, str, str], str | None]:
    return {(c.domain, c.path, c.name): c.value for c in session.cookies}


def _field_names(form: Tag) -> set[str]:
    """Names of a form's inputs, to know the same form by on another page"""
    return {attr(el, "name") for el in form.find_all("input")} - {""}


def _cannot_tell(login_url: str) -> bool:
    log.warning("No login form in the HTML of %s and no sign that the login worked", login_url)
    runstate.problem(f"{login_url} has no login form in its HTML and gave no sign that the login worked. If it is "
                     "built by JavaScript, log in yourself and pass the session with --cookie or -H")
    return False


def _where_redirected(session: requests.Session, response: requests.Response, login_urls: tuple[str, str],
                      username_field: str, headers: dict[str, str]) -> tuple[bool, bool]:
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


def _login_data(form: Tag | None, sel: dict[str, str], username: str, password: str) -> dict[str, str]:
    """
        What the login form sends: its hidden fields and buttons, and the
        credentials
    """
    data = {}
    for inp in form.find_all("input") if form else ():
        if attr(inp, "name") and attr(inp, "type").lower() in ("hidden", "submit"):
            data[attr(inp, "name")] = attr(inp, "value")

    data[sel["username_field"]] = username
    data[sel["password_field"]] = password
    data.setdefault(sel["submit_name"], "Login")
    return data


def _post_login(session: requests.Session, post_url: str, data: dict[str, str],
                headers: dict[str, str]) -> requests.Response:
    def submit() -> requests.Response:
        return session.post(post_url, data=data, headers=headers, timeout=cfg["http"]["timeout_post_seconds"],
                            allow_redirects=False)
    try:
        return submit()
    except requests.exceptions.ConnectionError:
        # The throttle does not resend a POST, but logging in twice is
        # harmless and a dropped connection must not read as a bad password
        log.debug("Login request dropped, trying once more", exc_info=True)
        return submit()


def _accepted(session: requests.Session, answer: requests.Response, login_page: requests.Response, *, login_url: str,
              had_form: bool, before: dict[tuple[str, str, str], str | None], username_field: str,
              headers: dict[str, str]) -> bool:
    """
        Whether the app took the login. answer is what the POST got, login_page
        the login page as it was before, before the cookies of that moment.
    """
    if 300 <= answer.status_code < 400:
        # The login page can itself be reached through a redirect
        on_login_page, asks_again = _where_redirected(session, answer, (login_url, login_page.url),
                                                      username_field, headers)
        if asks_again or had_form or not on_login_page or _cookies(session) != before:
            return not asks_again
        return _cannot_tell(login_url)

    no_sign = not had_form and _cookies(session) == before
    again = session.get(login_url, headers=headers, timeout=cfg["http"]["timeout_get_seconds"])
    if no_sign:
        moved = again.status_code < 400 and _path(again.url) != _path(login_url)
        return moved or _cannot_tell(login_url)
    if again.status_code == 429 or again.status_code >= 500:
        return False        # says nothing about the login
    if again.status_code >= 400:
        # Some apps hide the login page once logged in, so go by the answer
        return not _shows_login_form(answer.text, username_field, True)

    # Still on the login page if it shows the username field OR any
    # password input. Checking the field name alone read a failed login
    # as a success whenever that name did not match the page (a wrong
    # --login-field, or a form the detector misread).
    if not _shows_login_form(again.text, username_field, True):
        return True
    return _path(login_page.url) != _path(again.url)


def login(session: requests.Session, base_url: str, username: str, password: str, login_path: str | None = None,
          selectors: dict[str, str] | None = None, headers: dict[str, str] | None = None) -> bool:
    """
        Log in to webapp using given/default credentials
    """

    try:
        sel, pinned = _selectors(selectors)
        login_url = _login_address(base_url, login_path)
        req_headers = {
            "User-Agent": cfg["http"]["user_agent"],
            "Referer": login_url,
            **(headers or {}),
        }

        res = session.get(login_url, headers=req_headers, timeout=cfg["http"]["timeout_get_seconds"])
        if res.status_code >= 400:
            return False
        _drop_replaced_cookies(session)

        # pick the login form on the page, if not post to loginURL
        form = _pick_login_form(parse_html(res.text), sel["username_field"])
        action = attr(form, "action") if form else ""
        # Relative to where the page was really served from
        post_url = urljoin(res.url, action) if action and not action.startswith("javascript:") else login_url

        # The page chooses the action, so it could name any host
        if not _may_receive_credentials(post_url, login_url, base_url):
            _refuse_credentials(login_url, post_url)
            return False

        if form:
            _use_detected(sel, form, pinned)
            log.debug("login fields: %s (pinned=%s)", sel, sorted(pinned))

        # Without a login form (built by JavaScript) there is nothing to tell
        # a refused login by, so it takes a sign that this one was accepted
        had_form = _shows_login_form(res.text, sel["username_field"], True)
        before = _cookies(session)

        pr = _post_login(session, post_url, _login_data(form, sel, username, password), req_headers)
        _drop_replaced_cookies(session)

        # The app turned the login down (401, 403, 422...) or broke on it
        if pr.status_code >= 400:
            return False

        # What to recognise a lost session by, later in the run
        session_guard.note_login_form(post_url, _field_names(form) if had_form and form else ())

        return _accepted(session, pr, res, login_url=login_url, had_form=had_form, before=before,
                         username_field=sel["username_field"], headers=req_headers)

    except SEND_ERRORS:
        log.warning("HTTP login failed", exc_info=True)
        return False

def build_sessions(auth: bool, username: str | None, password: str | None, start_url: str, login_path: str | None,
                   desired_tasks: int | None = None, threads_per_sess: int | None = None, max_sess: int | None = None,
                   pool_headroom: float = 0.25) -> list[requests.Session]:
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

    sess_pool: list[requests.Session] = []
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
