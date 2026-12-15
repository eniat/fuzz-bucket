import logging
import time
from urllib.parse import parse_qs, urldefrag, urljoin, urlparse

from requests.cookies import RequestsCookieJar

from ..core.base_crawler import BaseCrawler
from ..core.utility import get_cfg
from ..runtime import runstate

cfg = get_cfg()
log = logging.getLogger(__name__)

class DynamicCrawler(BaseCrawler):
    name = "dynamic"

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
            return [], []

        endpoints_map: dict[tuple[str, str], set[str]] = {}
        forms_map: dict[tuple[str, str], set[str]] = {}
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
                driver.get(url_n)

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

                endpoints_map.setdefault((cur_path, "GET"), set()).update(parse_qs(cur.query).keys())

                # Extract links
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
                    params = list(parse_qs(parsed.query).keys())
                    endpoints_map.setdefault((endpoint_path, "GET"), set()).update(params)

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
                    action = (form.get_attribute("action") or driver.current_url).strip()
                    method = (form.get_attribute("method") or "GET").upper()
                    abs_action = urljoin(driver.current_url, action)

                    pa = urlparse(abs_action)

                    if pa.netloc != domain:
                        continue

                    fpath = f"{pa.scheme}://{pa.netloc}{pa.path or '/'}"

                    if pa.fragment:
                        fpath += f"#{pa.fragment}"

                    fields = []
                    for tag in ("input", "textarea", "select"):
                        for el in form.find_elements(By.TAG_NAME, tag):
                            identifier = self.ctx.util.extract_identifier(el)
                            if identifier:
                                fields.append(identifier)
                                if tag == "input" and (el.get_attribute("type") or "").lower() in ("submit", "button", "image", "reset"):
                                    submit_map.setdefault((fpath, method), set()).add(identifier)

                    forms_map.setdefault((fpath, method), set()).update(fields)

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
            {"url": path, "method": method, "params": sorted(params)}
            for (path, method), params in endpoints_map.items()
        ]
        forms_list = [
            {"url": path, "method": method, "form_fields": sorted(fields),
             "submit_fields": sorted(submit_map.get((path, method), set()))}
            for (path, method), fields in forms_map.items()
        ]

        return endpoint_dicts, forms_list
