import logging
import time
from urllib.parse import urldefrag, urlparse

from requests.cookies import RequestsCookieJar

from ..core.base_crawler import BaseCrawler, Control, absolute
from ..core.utility import get_cfg
from ..runtime import runstate
from ..runtime.browser import (
    BROWSER_ERRORS,
    NoSuchElementException,
    add_run_cookies,
    open_page,
)
from ..runtime.throttle import note_form_page

cfg = get_cfg()
log = logging.getLogger(__name__)


class DynamicCrawler(BaseCrawler):
    name = "dynamic"

    def _collect_driver_links(self, driver, domain, endpoints_map, visited, queue):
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

    def _controls(self, form):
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

                kind, sent = "text", bool(name) and not el.get_attribute("disabled")
                value = el.get_attribute("value")
                if tag == "textarea":
                    value = getattr(el, "text", "") or value or ""
                elif tag == "select":
                    kind = "fixed"
                    try:
                        selected = el.find_elements(By.CSS_SELECTOR, "option:checked")
                        values = [o.get_attribute("value") or o.text for o in selected]
                        value = values if el.get_attribute("multiple") else (values[0] if values else "")
                    except BROWSER_ERRORS:
                        value = value or ""
                elif typ in ("checkbox", "radio"):
                    kind, value = "fixed", value or "on"
                    sent = sent and bool(el.get_attribute("checked"))
                elif typ in ("hidden", "password"):
                    kind = "fixed" if typ == "hidden" else "password"
                out.append(Control(field, kind, value, sent=sent, target=target))
        return out

    def _capture_driver_form(self, form, driver, domain):
        """
            Record one browser-rendered form. A cross-domain action is skipped.
        """
        method = (form.get_attribute("method") or "GET").upper()
        url = self.form_address((form.get_attribute("action") or "").strip(), method, driver.current_url, domain)
        if url is None:
            return
        note_form_page(url, driver.current_url)
        self.keep_form(url, method, self._controls(form))

    def run(self, start_url, ctx = None):
        """
            Dynamic crawl uses Selenium to handle javascript content
            return endpoint_dicts, dynamicForms
        """

        # Imported lazily so static-only and non-crawler runs do not need Selenium
        try:
            from selenium.webdriver.common.by import By
            from selenium.webdriver.support import expected_conditions
            from selenium.webdriver.support.ui import WebDriverWait
        except ImportError:
            self.ctx.util.status('[-] Selenium not installed, skipping dynamic crawl. Install with: pip install -e ".[browser]"')
            log.warning("Selenium not installed, dynamic crawl skipped")
            runstate.problem("Selenium is not installed, so the dynamic crawl did not run")
            return [], []

        endpoints_map: dict[tuple[str, str], set[str]] = {}

        # Extract domain from start
        domain = urlparse(start_url).netloc

        # Chrome routed through the filtering proxy (scope, denylist, rate
        # limit, audit, --proxy); a browser that will not start is reported.
        from ..runtime.browser import start_browser
        browser = start_browser(self.ctx, headless=self.headless, purpose="the dynamic crawl")
        if browser is None:
            return [], []
        driver = browser.driver

        visited: set[str] = set()
        queue = [urldefrag(start_url)[0]]
        pages_loaded = 0

        try:
            add_run_cookies(driver, start_url)

            # Selenium login
            if self.auth and self.login_username and self.login_password:

                ok = self.ctx.auth.selenium_login(
                    driver,
                    base_url=start_url,
                    username=self.login_username,
                    password=self.login_password,
                    login_path=self.login_path
                )
                if not ok:
                    self.ctx.util.status("[!] Selenium login failed")
                    log.warning("Selenium login failed")
                    runstate.problem("the dynamic crawler could not log in, so it only saw logged-out pages")
                else:
                    # Copies cookies into Cookie Jar
                    jar = RequestsCookieJar()

                    for c in driver.get_cookies():
                        jar.set(name=c.get("name"), value=c.get("value"),
                                domain=c.get("domain"), path=c.get("path") or "/")

                    self.session.cookies.update(jar)

            while queue and (not self.max_pages or pages_loaded < self.max_pages):
                # Get next URL from queue
                url = queue.pop(0)
                url_n = urldefrag(url)[0]
                if url_n in visited:
                    continue

                visited.add(url_n)
                pages_loaded += 1
                open_page(driver, url_n)

                try:
                    WebDriverWait(driver, cfg["crawler"]["dom_wait"]).until(expected_conditions.presence_of_element_located((By.TAG_NAME, "body")))
                except BROWSER_ERRORS:
                    log.debug("DOM wait timed out", exc_info=True)

                # If there's a collapsible menu try to open it
                try:
                    menu_button = driver.find_element(By.CSS_SELECTOR, "[aria-label='Open Menu'], .burger")
                    menu_button.click()
                    WebDriverWait(driver, 0.5).until(
                        expected_conditions.presence_of_element_located((By.TAG_NAME, "body")))

                except BROWSER_ERRORS:
                    log.debug("Menu expand click failed", exc_info=True)

                # Log current page as endpoint
                cur_n = urldefrag(driver.current_url)[0]
                cur = urlparse(cur_n)
                cur_path = cur.path or "/"

                self.note_endpoint(endpoints_map, cur_path, cur.query)

                # Extract links
                self._collect_driver_links(driver, domain, endpoints_map, visited, queue)

                # Handle pages where fields are not inside <form> tags
                free_fields = []
                for tag in ("input", "textarea", "select"):
                    for el in driver.find_elements(By.TAG_NAME, tag):
                        try:
                            el.find_element(By.XPATH, "ancestor::form")
                        except NoSuchElementException:
                            identifier = self.ctx.util.extract_identifier(el)
                            if identifier:
                                free_fields.append(identifier)

                if free_fields:
                    parsed_current_url = urlparse(driver.current_url)
                    if parsed_current_url.netloc and parsed_current_url.netloc != domain:
                        continue
                    form_path = f"{parsed_current_url.scheme}://{parsed_current_url.netloc}{parsed_current_url.path or '/'}"

                    self.keep_form(form_path, "POST", [Control(f, "text") for f in free_fields])

                # Collect all real <form>
                for form in driver.find_elements(By.TAG_NAME, "form"):
                    self._capture_driver_form(form, driver, domain)

                if self.rate_limit:
                    time.sleep(self.rate_limit)


        except Exception as e:
            # Keep what was crawled, but flag the run as incomplete (exit 2)
            log.debug("Dynamic crawl stopped early", exc_info=True)
            self.ctx.util.status(f"[!] Dynamic crawl stopped early after {pages_loaded} page(s): {e}")
            runstate.problem(f"dynamic crawl stopped early: {e}")
        finally:
            browser.close()

        # Convert set of tuples. Built after the finally (not inside it) so a
        # crawl error propagates instead of being swallowed by the return.
        endpoint_dicts = self.build_endpoint_dicts(endpoints_map)
        return endpoint_dicts, list(self.forms.values())
