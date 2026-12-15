import logging
import time
from urllib.parse import parse_qs, urldefrag, urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from ..core.base_crawler import BaseCrawler
from ..core.utility import get_cfg

cfg = get_cfg()
log = logging.getLogger(__name__)

class StaticCrawler(BaseCrawler):
    name = "static"

    def run(self, start_url, ctx= None):
        """
            Static crawl fetches pages with requests and parses HTML with BeautifulSoup
            return endpoint_dicts, staticForms
        """

        endpoints_map: dict[tuple[str, str], set[str]] = {}
        forms_map: dict[tuple[str, str], set[str]] = {}
        submit_map: dict[tuple[str, str], set[str]] = {}

        # Extract domain from start
        domain = urlparse(start_url).netloc

        if self.auth and self.login_username and self.login_password:
            ok = self.ctx.auth.http_login(
                self.session,
                start_url,
                self.login_username,
                self.login_password,
                self.login_path
            )
            if not ok:
                self.ctx.util.status("[!] HTTP login failed")
                log.warning("HTTP login failed")

        queue = [start_url]
        visited = {start_url}
        relogin_tried = set()
        pages_crawled = 0

        while queue:
            current_url = queue.pop(0)
            if self.max_pages and pages_crawled >= self.max_pages:
                break
            try:
                response = self.session.get(current_url,timeout=cfg["http"]["crawl_get"])
            except requests.RequestException:
                # On error requesting notify
                log.debug("Request failed during crawl", exc_info=True)
                continue
            if response.status_code != 200:
                #Skips non OK pages
                continue

            # Resolve links and form actions against the FINAL url after any
            # redirect, so a form is not mis-recorded under the requested path.
            current_url = response.url or current_url

            # If the session looks logged out (bounced to a password form),
            # re-login once and refetch. Belt-and-braces with logout avoidance.
            if (self.auth and self.login_username and self.login_password
                    and current_url not in relogin_tried and current_url != start_url):
                low = (response.text or "").lower()
                if 'type="password"' in low or "type='password'" in low:
                    relogin_tried.add(current_url)
                    if self.ctx.auth.http_login(self.session, start_url, self.login_username,
                                                self.login_password, self.login_path):
                        self.ctx.util.status("[*] Session looked logged out, re-logged in")
                        try:
                            response = self.session.get(current_url, timeout=cfg["http"]["crawl_get"])
                            current_url = response.url or current_url
                        except requests.RequestException:
                            log.debug("Refetch after re-login failed", exc_info=True)

            if self.rate_limit:
                time.sleep(self.rate_limit)

            # Only parse HTML
            content_type = response.headers.get("Content-Type", "")
            if "text/html" not in content_type:
                continue

            soup = BeautifulSoup(response.text, "html.parser")

            # Extract <a href> links
            for a in soup.find_all('a', href= True):
                href = a['href']

                if href.startswith('mailto:') or href.startswith('javascript:') or href.startswith('#'):
                    # If its #ect then record route and params
                    if href.startswith('#'):
                        frag = href[1:]
                        if frag.startswith('/'):
                            # Split fragment into path and query string
                            frag_path, _, frag_query = frag.partition('?')
                            params = list(parse_qs(frag_query).keys()) if frag_query else []
                            route_path = "/#" + frag_path.lstrip('/')
                            endpoints_map.setdefault((route_path, "GET"), set()).update(params)
                    continue

                # Convert URL to absolute
                abs_url = urljoin(current_url, href)

                # Make sure link is within the base domain and hasn't been visited
                abs_url_c = urldefrag(abs_url)[0]
                if urlparse(abs_url_c).netloc == domain and abs_url_c not in visited and self.in_scope(abs_url_c):
                    visited.add(abs_url_c)
                    queue.append(abs_url_c)

                # Record endpoint and any query parameters. Links to other hosts
                # are not endpoints of this target, so their paths are never
                # fuzzed here.
                parsed = urlparse(abs_url)
                if parsed.netloc != domain:
                    continue
                params = list(parse_qs(parsed.query).keys()) if parsed.query else []
                endpoint_path = parsed.path or "/"
                if parsed.fragment:
                    endpoint_path += "#" + parsed.fragment
                endpoints_map.setdefault((endpoint_path, "GET"), set()).update(params)

            # Find other resources like img with src attributes
            for tag in soup.find_all(['script', 'img'], src=True):
                src = tag['src']

                if src.startswith('javascript:') or src.startswith('data:'):
                    continue

                abs_src = urljoin(current_url, src)
                abs_src = urldefrag(abs_src)[0]

                if urlparse(abs_src).netloc != domain:
                    continue
                if abs_src not in visited and self.in_scope(abs_src):
                    visited.add(abs_src)
                    queue.append(abs_src)

                parsed_src = urlparse(abs_src)
                params = list(parse_qs(parsed_src.query).keys()) if parsed_src.query else []
                endpoint_path = parsed_src.path or "/"
                endpoints_map.setdefault((endpoint_path, "GET"), set()).update(params)

            #Look for  forms and parse
            for form in soup.find_all('form'):
                action = form.get('action', '')
                method = form.get('method', 'GET').upper()

                # Determine abs url
                if action and not action.startswith('javascript:'):
                    action_url = urljoin(current_url, action)
                else:
                    action_url = current_url

                action_url = urldefrag(action_url)[0]
                parsed_action = urlparse(action_url)

                # Only forms on the same domain
                if parsed_action.netloc and parsed_action.netloc != domain:
                    continue

                form_path = f"{parsed_action.scheme}://{parsed_action.netloc}{parsed_action.path or '/'}"
                if parsed_action.fragment:
                    form_path += "#" + parsed_action.fragment

                # Get clean identifiers
                fields = []
                for inp in form.find_all(['input', 'textarea', 'select']):
                    identifier = self.ctx.util.extract_identifier(inp)
                    if identifier:
                        fields.append(identifier)

                # Get all input fields
                forms_map.setdefault((form_path, method), set()).update(fields)
                # Buttons are not inputs worth injecting into
                submit_map.setdefault((form_path, method), set()).update(
                    (b.get("name") or "").strip() for b in form.find_all(["input", "button"])
                    if (b.get("type") or ("submit" if b.name == "button" else "")).lower()
                    in ("submit", "button", "image", "reset") and (b.get("name") or "").strip())

                # Check for links hidden behind forms
                try:
                    sc = getattr(self.ctx, "scope", None)
                    has_password = form.find("input", attrs={"type": lambda t: (t or "").lower() == "password"}) is not None
                    form_allowed = sc.fuzz_allows_form({"url": action_url, "method": method, "form_fields": fields}) if sc is not None else True
                    if method == "POST" and form_allowed and not has_password:
                        # Builds a base payload from inputs and text areas
                        data_base = {}
                        for inp in form.find_all("input"):
                            name = (inp.get("name") or "").strip()

                            if not name:
                                continue

                            typ = (inp.get("type") or "").lower()
                            value = inp.get("value") or ""

                            # Only include "checkbox", "radio" if they are checked
                            if typ in ("checkbox", "radio"):
                                if inp.has_attr("checked"):
                                    data_base[name] = value

                            else:
                                data_base.setdefault(name, value)

                        # Capture the text
                        for text_area in form.find_all("textarea"):
                            name = (text_area.get("name") or "").strip()
                            if name:
                                data_base.setdefault(name, text_area.text or "")

                        # Identify submits for first submit
                        submit_buttons = [((button.get("name") or "").strip(), (button.get("value") or button.text or "Submit").strip())
                            for button in form.find_all(["input", "button"])
                            if (button.get("type") or "").lower() in ("submit", "image", "button", "") and (button.get("name") or "").strip() ]

                        # Collect select values up to option capacity
                        option_cap = int(cfg["crawler"]["option_capacity"])

                        selects = {(select.get("name") or "").strip():
                            [(option.get("value") or option.text or "").strip() for option in select.find_all("option")if (option.get("value") or option.text or "").strip()]
                            [:option_cap]
                            for select in form.find_all("select") if (select.get("name") or "").strip()}

                        # Build candidate payloads
                        candidate_payloads = [dict(data_base)]

                        for select_name, values in selects.items():
                            for val in values:
                                payload = dict(data_base)
                                payload[select_name] = val
                                candidate_payloads.append(payload)

                        # send payload once record then send new form
                        for payload in candidate_payloads:
                            if submit_buttons:
                                sbn, sbv = submit_buttons[0]
                                payload.setdefault(sbn, sbv)

                            try:
                                res = self.session.post(action_url, data=payload, allow_redirects=True, timeout=cfg["http"]["crawl_post"])

                            except Exception:
                                log.debug("Submitting form via POST failed: %s", action_url, exc_info=True)
                                continue

                            # If not 200 OK then continue
                            if res.status_code != 200:
                                continue

                            if self.rate_limit:
                                time.sleep(self.rate_limit)

                            payload = urlparse(res.url or "")

                            # If not linked outside domain record and not visited record and queue
                            if payload.netloc == domain and self.in_scope(res.url or ""):
                                if res.url and res.url not in visited:
                                    visited.add(res.url)
                                    queue.append(res.url)

                                    endpoint_path = (payload.path or "/") + (f"#{payload.fragment}" if payload.fragment else "")
                                    endpoints_map.setdefault((endpoint_path, "GET"), set()).update(parse_qs(payload.query).keys())

                            # Parse forms in response
                            psoup = BeautifulSoup(res.text or "", "html.parser")

                            for form2 in psoup.find_all("form"):
                                action2 = form2.get("action", "") or res.url
                                method2 = (form2.get("method", "GET") or "GET").upper()
                                abs2 = urljoin(res.url, action2)
                                parse2 = urlparse(abs2)

                                # If not part of domain skip
                                if parse2.netloc and parse2.netloc != domain:
                                    continue

                                form_path2 = f"{parse2.scheme}://{parse2.netloc}{parse2.path or '/'}"
                                if parse2.fragment:
                                    form_path2 += "#" + parse2.fragment

                                # Collect new forms inputs and record
                                fields2 = []
                                for input2 in form2.find_all(["input", "textarea", "select"]):
                                    name2 = (input2.get("name") or input2.get("id") or input2.get("placeholder") or "").strip()
                                    if name2:
                                        fields2.append(name2)
                                forms_map.setdefault((form_path2, method2), set()).update(fields2)

                except Exception:
                    log.debug("Static crawl parsing failed on %s", current_url, exc_info=True)
                    pass

            pages_crawled += 1

        # Convert set of tuples
        endpoint_dicts = [
            {"url": path, "method": method, "params": sorted(list(params))}
            for (path, method), params in endpoints_map.items()
        ]

        forms_list = [
            {"url": path, "method": method, "form_fields": sorted(list(fields)),
             "submit_fields": sorted(submit_map.get((path, method), set()))}
            for (path, method), fields in forms_map.items()
        ]

        return endpoint_dicts, forms_list
