import logging
import time
from urllib.parse import urldefrag, urljoin, urlparse

from requests.cookies import RequestsCookieJar

from ..core.base_crawler import BaseCrawler
from ..core.utility import get_cfg
from ..runtime import runstate
from ..runtime.browser import add_run_cookies, open_page
from ..runtime.throttle import note_form_page

cfg = get_cfg()
log = logging.getLogger(__name__)


def _store_form_value(values, name, value):
    """Retain repeated successful controls as a multi-value form field."""
    if name not in values:
        values[name] = value
        return
    previous = values[name]
    previous_values = previous if isinstance(previous, list) else [previous]
    new_values = value if isinstance(value, list) else [value]
    values[name] = previous_values + new_values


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
            abs_href = urljoin(driver.current_url, href)
            abs_href_n = urldefrag(abs_href)[0]

            # Stay within the same domain
            parsed = urlparse(abs_href_n)
            if parsed.netloc != domain:
                continue

            # Add link to queue if not visited and in scope (never logout)
            if abs_href_n not in visited and abs_href_n not in queue and self.in_scope(abs_href_n):
                queue.append(abs_href_n)

            # Add endpoint
            endpoint_path = parsed.path or "/"
            if parsed.fragment:
                endpoint_path += "#" + parsed.fragment
            self.note_endpoint(endpoints_map, endpoint_path, parsed.query)

    def _capture_driver_form(self, form, driver, domain, forms_map, form_values_map, submit_map):
        """
            Record one browser-rendered form: its fields, submitted values
            (selected, checked, textarea, disabled and unchecked controls) and
            its submit controls. A cross-domain action is skipped.
        """
        from selenium.webdriver.common.by import By
        action = (form.get_attribute("action") or driver.current_url).strip()
        method = (form.get_attribute("method") or "GET").upper()
        abs_action = urljoin(driver.current_url, action)

        pa = urlparse(abs_action)

        if pa.netloc != domain:
            return

        fpath = f"{pa.scheme}://{pa.netloc}{pa.path or '/'}"
        # A POST keeps its action's query (/do?act=save), a GET form replaces it
        if method == "POST" and pa.query:
            fpath += "?" + pa.query

        if pa.fragment:
            fpath += f"#{pa.fragment}"

        fields = []
        form_key = (fpath, method)
        note_form_page(fpath, driver.current_url)
        captured_values = form_values_map.setdefault(form_key, {})
        # Unchecked/disabled controls stay fuzz targets with a value
        # of their own, used only when nothing better was captured
        fallback_values = {}
        for tag in ("input", "textarea", "select", "button"):
            for el in form.find_elements(By.TAG_NAME, tag):
                identifier = self.ctx.util.extract_identifier(el)
                if identifier:
                    typ = (el.get_attribute("type") or ("submit" if tag == "button" else "")).lower()
                    if tag == "input" and typ == "file":
                        continue
                    fields.append(identifier)
                    if el.get_attribute("disabled") or (
                            tag == "input" and typ in ("checkbox", "radio") and not el.get_attribute("checked")):
                        fallback_values.setdefault(identifier, el.get_attribute("value") or "on")
                        continue
                    if tag in ("input", "button") and typ in ("submit", "button", "image", "reset"):
                        submit_map.setdefault(form_key, set()).add(identifier)
                        submit_value = el.get_attribute("value") or getattr(el, "text", "") or identifier
                        _store_form_value(captured_values, identifier, submit_value)
                        continue
                    value = el.get_attribute("value")
                    if tag == "textarea":
                        value = getattr(el, "text", "") or value or ""
                    elif tag == "select":
                        try:
                            selected = el.find_elements(By.CSS_SELECTOR, "option:checked")
                            values = [o.get_attribute("value") or o.text for o in selected]
                            value = values if el.get_attribute("multiple") else (values[0] if values else "")
                        except Exception:
                            value = value or ""
                    if value is not None:
                        _store_form_value(captured_values, identifier, value)

        for name, value in fallback_values.items():
            captured_values.setdefault(name, value)
        forms_map.setdefault(form_key, set()).update(fields)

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
        forms_map: dict[tuple[str, str], set[str]] = {}
        form_values_map: dict[tuple[str, str], dict] = {}
        submit_map: dict[tuple[str, str], set[str]] = {}

        # Extract domain from start
        domain = urlparse(start_url).netloc

        # Chrome routed through the filtering proxy (scope, denylist, rate
        # limit, audit, --proxy); a browser that will not start is reported.
        from ..runtime.browser import start_browser
        browser = start_browser(self.ctx, headless=self.headless, purpose="the dynamic crawl")
        if browser is None:
            return [], []
        driver = browser.driver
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
                    try:
                        jar.set(name=c.get("name"), value=c.get("value"),
                                domain=c.get("domain"), path=c.get("path") or "/")

                    except Exception:
                        jar.set(c.get("name"), c.get("value"))

                self.session.cookies.update(jar)

        visited: set[str] = set()
        queue = [urldefrag(start_url)[0]]
        pages_loaded = 0

        try:
            while queue and (not self.max_pages or pages_loaded < self.max_pages):
                # Get next URL from queue
                url = queue.pop(0)
                url_n = urldefrag(url)[0]
                if url_n in visited:
                    continue

                visited.add(url_n)
                open_page(driver, url_n)

                try:
                    WebDriverWait(driver, cfg["crawler"]["dom_wait"]).until(expected_conditions.presence_of_element_located((By.TAG_NAME, "body")))
                except Exception:
                    log.debug("DOM wait timed out", exc_info=True)

                # If there's a collapsible menu try to open it
                try:
                    menu_button = driver.find_element(By.CSS_SELECTOR, "[aria-label='Open Menu'], .burger")
                    menu_button.click()
                    WebDriverWait(driver, 0.5).until(
                        expected_conditions.presence_of_element_located((By.TAG_NAME, "body")))

                except Exception:
                    log.debug("Menu expand click failed", exc_info=True)
                    pass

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
                        except Exception:
                            identifier = self.ctx.util.extract_identifier(el)
                            if identifier:
                                free_fields.append(identifier)

                if free_fields:
                    parsed_current_url = urlparse(driver.current_url)
                    if parsed_current_url.netloc and parsed_current_url.netloc != domain:
                        continue
                    form_path = f"{parsed_current_url.scheme}://{parsed_current_url.netloc}{parsed_current_url.path or '/'}"

                    if parsed_current_url.fragment:
                        form_path += "#" + parsed_current_url.fragment
                    forms_map.setdefault((form_path, "POST"), set()).update(free_fields)

                # Collect all real <form>
                for form in driver.find_elements(By.TAG_NAME, "form"):
                    self._capture_driver_form(form, driver, domain, forms_map, form_values_map, submit_map)

                pages_loaded += 1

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
        endpoint_dicts = [
            {"url": path, "method": method, "params": sorted(params),
             "values": dict(self.endpoint_values.get((path, method), {}))}
            for (path, method), params in endpoints_map.items()
        ]
        forms_list = [
            {"url": path, "method": method, "form_fields": sorted(fields),
             "submit_fields": sorted(submit_map.get((path, method), set())),
             "values": dict(form_values_map.get((path, method), {}))}
            for (path, method), fields in forms_map.items()
        ]

        return endpoint_dicts, forms_list
