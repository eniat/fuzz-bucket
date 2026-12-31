from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING, Any
from urllib.parse import urldefrag, urlparse

from requests.cookies import RequestsCookieJar

from ..core.base_crawler import BaseCrawler, Control, EndpointsMap, absolute
from ..core.utility import get_cfg
from ..runtime import runstate
from ..runtime.browser import (
    BROWSER_ERRORS,
    NoSuchElementException,
    add_run_cookies,
    open_page,
)
from ..runtime.redirects import keep_https
from ..runtime.sessions import note_form_page

if TYPE_CHECKING:
    from selenium.webdriver.remote.webdriver import WebDriver
    from selenium.webdriver.remote.webelement import WebElement

    from ..runtime.browser import Browser

cfg = get_cfg()
log = logging.getLogger(__name__)


class DynamicCrawler(BaseCrawler):
    name = "dynamic"

    def _collect_driver_links(self, driver: WebDriver, domain: str, endpoints_map: EndpointsMap, visited: set[str],
                              queue: list[str]) -> None:
        """
            Record same-domain links on the rendered page as endpoints and queue
            the in-scope, unseen ones.
        """
        from selenium.webdriver.common.by import By
        for a in driver.find_elements(By.TAG_NAME, "a"):
            href = (a.get_attribute("href") or "").strip()
            if not href or href.startswith(("javascript:", "mailto:")):
                continue

            # Make URL absolute
            abs_href_n = absolute(driver.current_url, href)
            if abs_href_n is None:
                continue

            abs_href_n = keep_https(driver.current_url, abs_href_n)

            # Stay within the same domain
            parsed = urlparse(abs_href_n)
            if parsed.netloc != domain:
                continue

            # Add link to queue if not visited and in scope (never logout)
            if abs_href_n not in visited and abs_href_n not in queue and self.in_scope(abs_href_n):
                queue.append(abs_href_n)

            # Add endpoint
            endpoint_path = parsed.path or "/"
            self.note_endpoint(endpoints_map, endpoint_path, parsed.query)

    def _controls(self, form: WebElement) -> list[Control]:
        """
            A form's controls as the browser rendered them
        """
        from selenium.webdriver.common.by import By
        out = []
        for tag in ("input", "textarea", "select", "button"):
            for el in form.find_elements(By.TAG_NAME, tag):
                typ = (el.get_attribute("type") or ("submit" if tag == "button" else "text")).lower()
                name = (el.get_attribute("name") or "").strip()
                field = self.ctx.util.extract_identifier(el)
                target, field = field is not None, field or name
                # A plain or reset button sends nothing
                if typ in ("file", "button", "reset") and tag in ("input", "button"):
                    continue
                if typ in ("submit", "image") and tag in ("input", "button"):
                    label = (el.get_attribute("value") or getattr(el, "text", "") or name).strip()
                    out.append(Control(name, "button", label if name else None, label))
                    continue
                if not field:
                    continue

                kind, value, checked = self._field_value(el, tag, typ)
                sent = bool(name) and not el.get_attribute("disabled") and checked
                out.append(Control(field, kind, value, sent=sent, target=target))
        return out

    def _field_value(self, el: WebElement, tag: str, typ: str) -> tuple[str, str | list[str] | None, bool]:
        """
            (kind, value, whether a browser sends it) of a field that is not a
            button
        """
        from selenium.webdriver.common.by import By
        value = el.get_attribute("value")
        if tag == "textarea":
            return "text", getattr(el, "text", "") or value or "", True
        if tag == "select":
            try:
                selected = el.find_elements(By.CSS_SELECTOR, "option:checked")
                values = [o.get_attribute("value") or o.text for o in selected]
                return "fixed", values if el.get_attribute("multiple") else (values[0] if values else ""), True
            except BROWSER_ERRORS:
                return "fixed", value or "", True
        if typ in ("checkbox", "radio"):
            return "fixed", value or "on", bool(el.get_attribute("checked"))
        return {"hidden": "fixed", "password": "password"}.get(typ, "text"), value, True

    def _capture_driver_form(self, form: WebElement, driver: WebDriver, domain: str) -> None:
        """
            Record one browser-rendered form. A cross-domain action is skipped.
        """
        method = (form.get_attribute("method") or "GET").upper()
        url = self.form_address((form.get_attribute("action") or "").strip(), method, driver.current_url, domain)
        if url is None:
            return
        note_form_page(url, driver.current_url)
        self.keep_form(url, method, self._controls(form))

    def _log_in(self, driver: WebDriver, start_url: str) -> None:
        """
            Log Chrome in, and give the session its cookies
        """
        ok = self.ctx.auth.selenium_login(
            driver,
            base_url=start_url,
            username=self.login_username or "",
            password=self.login_password or "",
            login_path=self.login_path
        )
        if not ok:
            self.ctx.util.status("[!] Selenium login failed")
            log.warning("Selenium login failed")
            runstate.problem("the dynamic crawler could not log in, so it only saw logged-out pages")
            return

        # Copies cookies into Cookie Jar
        jar = RequestsCookieJar()
        for c in driver.get_cookies():
            jar.set(name=c["name"], value=c["value"],
                    domain=c.get("domain"), path=c.get("path") or "/")
        self.session.cookies.update(jar)

    def _open(self, browser: Browser, url: str) -> None:
        """
            Open a page, wait for its body and open a collapsed menu
        """
        from selenium.webdriver.common.by import By
        from selenium.webdriver.support import expected_conditions
        from selenium.webdriver.support.ui import WebDriverWait

        driver = browser.driver
        has_body = expected_conditions.presence_of_element_located((By.TAG_NAME, "body"))
        open_page(driver, url)
        try:
            WebDriverWait(driver, cfg["crawler"]["dom_wait"]).until(has_body)
        except BROWSER_ERRORS:
            log.debug("DOM wait timed out", exc_info=True)
        try:
            browser.note_blocked(url)
        except BROWSER_ERRORS:
            log.debug("Could not read Chrome's log", exc_info=True)

        # If there's a collapsible menu try to open it
        try:
            driver.find_element(By.CSS_SELECTOR, "[aria-label='Open Menu'], .burger").click()
            WebDriverWait(driver, 0.5).until(has_body)
        except BROWSER_ERRORS:
            log.debug("Menu expand click failed", exc_info=True)

    def _free_fields(self, driver: WebDriver) -> list[str]:
        """
            The fields of a page that are not inside <form> tags
        """
        from selenium.webdriver.common.by import By
        found = []
        for tag in ("input", "textarea", "select"):
            for el in driver.find_elements(By.TAG_NAME, tag):
                try:
                    el.find_element(By.XPATH, "ancestor::form")
                except NoSuchElementException:
                    identifier = self.ctx.util.extract_identifier(el)
                    if identifier:
                        found.append(identifier)
        return found

    def _read_page(self, driver: WebDriver, domain: str, endpoints_map: EndpointsMap, visited: set[str],
                   queue: list[str]) -> None:
        """
            Record the open page, its links and its forms
        """
        from selenium.webdriver.common.by import By
        here = urlparse(urldefrag(driver.current_url)[0])
        self.note_endpoint(endpoints_map, here.path or "/", here.query)
        self._collect_driver_links(driver, domain, endpoints_map, visited, queue)

        free_fields = self._free_fields(driver)
        if free_fields:
            here = urlparse(driver.current_url)
            if here.netloc and here.netloc != domain:
                return
            self.keep_form(f"{here.scheme}://{here.netloc}{here.path or '/'}", "POST",
                           [Control(f, "text") for f in free_fields])

        # Collect all real <form>
        for form in driver.find_elements(By.TAG_NAME, "form"):
            self._capture_driver_form(form, driver, domain)

    def run(self, start_url: str, ctx: Any = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """
            Dynamic crawl uses Selenium to handle javascript content
            return endpoint_dicts, dynamicForms
        """

        # Imported lazily so static-only and non-crawler runs do not need Selenium
        try:
            import selenium  # noqa: F401
        except ImportError:
            self.ctx.util.status('[-] Selenium not installed, skipping dynamic crawl. Install with: pip install -e ".[browser]"')
            log.warning("Selenium not installed, dynamic crawl skipped")
            runstate.problem("Selenium is not installed, so the dynamic crawl did not run")
            return [], []

        # Chrome routed through the filtering proxy (scope, denylist, rate
        # limit, audit, --proxy); a browser that will not start is reported.
        from ..runtime.browser import start_browser
        browser = start_browser(self.ctx, headless=self.headless, purpose="the dynamic crawl")
        if browser is None:
            return [], []

        endpoints_map: dict[tuple[str, str], set[str]] = {}
        domain = urlparse(start_url).netloc
        visited: set[str] = set()
        queue = [urldefrag(start_url)[0]]

        try:
            add_run_cookies(browser.driver, start_url)
            if self.auth and self.login_username and self.login_password:
                self._log_in(browser.driver, start_url)

            browser.forget()
            while queue and (not self.max_pages or len(visited) < self.max_pages):
                # Get next URL from queue
                url = urldefrag(queue.pop(0))[0]
                if url in visited:
                    continue
                visited.add(url)

                self._open(browser, url)
                self._read_page(browser.driver, domain, endpoints_map, visited, queue)
                if self.rate_limit:
                    time.sleep(self.rate_limit)

        except Exception as e:
            # Keep what was crawled, but flag the run as incomplete (exit 2)
            log.debug("Dynamic crawl stopped early", exc_info=True)
            self.ctx.util.status(f"[!] Dynamic crawl stopped early after {len(visited)} page(s): {e}")
            runstate.problem(f"dynamic crawl stopped early: {e}")
        finally:
            browser.close()

        return self.build_endpoint_dicts(endpoints_map), list(self.forms.values())
