import logging
import time
from urllib.parse import urldefrag, urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from ..core.base_crawler import BaseCrawler
from ..core.utility import get_cfg
from ..runtime import runstate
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


class StaticCrawler(BaseCrawler):
    name = "static"

    def _request_scoped(self, method, url, *, origin, max_redirects=10, **kwargs):
        """Send a crawler request while validating every redirect destination.

        Requests follows redirects automatically by default, which can send a
        request outside the engagement scope before the crawler sees the final
        URL. Follow redirects manually and stop at the first disallowed hop.
        """
        current_method = method.upper()
        current_url = url
        request_kwargs = dict(kwargs)
        for _ in range(max_redirects + 1):
            request_kwargs["allow_redirects"] = False
            request = getattr(self.session, "request", None)
            if callable(request):
                response = request(current_method, current_url, **request_kwargs)
            else:  # small test doubles and compatible session wrappers
                response = getattr(self.session, current_method.lower())(current_url, **request_kwargs)

            location = response.headers.get("Location") if getattr(response, "headers", None) else None
            if response.status_code not in (301, 302, 303, 307, 308) or not location:
                return response

            next_url = urljoin(response.url or current_url, location)
            if urlparse(next_url).netloc.lower() != origin.lower() or not self.in_scope(next_url):
                return response

            if response.status_code == 303 or (response.status_code in (301, 302) and current_method == "POST"):
                current_method = "GET"
                request_kwargs.pop("data", None)
                request_kwargs.pop("json", None)
            current_url = next_url
        return response

    def _collect_links(self, soup, current_url, domain, endpoints_map, visited, queue):
        """
            Record <a href> links and <script>/<img src> resources as endpoints,
            and queue same-domain, in-scope ones that have not been seen.
        """
        for a in soup.find_all('a', href=True):
            href = a['href']

            if href.startswith('mailto:') or href.startswith('javascript:') or href.startswith('#'):
                # If its #ect then record route and params
                if href.startswith('#'):
                    frag = href[1:]
                    if frag.startswith('/'):
                        # Split fragment into path and query string
                        frag_path, _, frag_query = frag.partition('?')
                        self.note_endpoint(endpoints_map, "/#" + frag_path.lstrip('/'), frag_query)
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
            endpoint_path = parsed.path or "/"
            if parsed.fragment:
                endpoint_path += "#" + parsed.fragment
            self.note_endpoint(endpoints_map, endpoint_path, parsed.query)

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
            self.note_endpoint(endpoints_map, parsed_src.path or "/", parsed_src.query)

    def _capture_form_values(self, form, form_path, method, form_values_map, submit_map):
        """
            Record a form's submitted values (hidden, CSRF, selected, checked,
            textarea, disabled and unchecked controls) and its submit controls,
            so a fuzzer can change one field and keep the rest of the request real.
        """
        form_key = (form_path, method)
        captured_values = form_values_map.setdefault(form_key, {})
        # Unchecked/disabled controls are not sent by a browser, but the
        # fuzzer still sends every field, so give them a real value of
        # their own instead of "1" when nothing better was captured
        fallback_values = {}
        for control in form.find_all(["input", "textarea", "select", "button"]):
            name = (control.get("name") or "").strip()
            if not name:
                continue
            typ = (control.get("type") or ("submit" if control.name == "button" else "")).lower()
            if typ in ("submit", "button", "image", "reset"):
                _store_form_value(captured_values, name, control.get("value") or control.get_text(" ", strip=True) or name)
                continue
            if typ == "file":
                continue
            if control.has_attr("disabled") or (typ in ("checkbox", "radio") and not control.has_attr("checked")):
                fallback_values.setdefault(name, control.get("value", "on" if typ in ("checkbox", "radio") else ""))
                continue
            if control.name == "textarea":
                value = control.text or ""
            elif control.name == "select":
                options = control.find_all("option")
                selected = [o for o in options if o.has_attr("selected")]
                chosen = selected or options[:1]
                vals = [(o.get("value") if o.has_attr("value") else o.get_text()) for o in chosen]
                if control.has_attr("multiple"):
                    value = vals
                else:
                    value = vals[0] if vals else ""
            else:
                value = control.get("value", "on" if typ in ("checkbox", "radio") else "")
            _store_form_value(captured_values, name, value)
        for name, value in fallback_values.items():
            captured_values.setdefault(name, value)
        # Buttons are not inputs worth injecting into
        submit_map.setdefault((form_path, method), set()).update(
            (b.get("name") or "").strip() for b in form.find_all(["input", "button"])
            if (b.get("type") or ("submit" if b.name == "button" else "")).lower()
            in ("submit", "button", "image", "reset") and (b.get("name") or "").strip())

    def _submit_and_discover(self, form, action_url, method, fields, current_url, domain,
                             endpoints_map, forms_map, visited, queue, submitted):
        """
            Submit a same-site POST form once to reach pages behind it, record
            the page it lands on and any forms there. Gated by scope/--safe and
            never a form with a password field.
        """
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

                # Each select sends the option a browser would: the one marked
                # selected, else the first with a value. One POST per option
                # would change the target's state once for every option.
                selects = {}
                for select in form.find_all("select"):
                    name = (select.get("name") or "").strip()
                    options = [((option.get("value") or option.text or "").strip(), option.has_attr("selected"))
                               for option in select.find_all("option")]
                    options = [(value, chosen) for value, chosen in options if value]
                    if name and options:
                        selects[name] = next((value for value, chosen in options if chosen), options[0][0])

                # The same search or comment form is on every page:
                # submit it once, not once per page. Values are left
                # out, a CSRF token is new each time.
                form_id = (action_url, tuple(sorted(data_base)), tuple(sorted(selects)))
                if form_id in submitted:
                    return
                submitted.add(form_id)

                # Send the form once and record the page it lands on
                payload = {**data_base, **selects}
                if submit_buttons:
                    sbn, sbv = submit_buttons[0]
                    payload.setdefault(sbn, sbv)

                try:
                    res = self._request_scoped("POST", action_url, origin=domain,
                                               data=payload, timeout=cfg["http"]["crawl_post"])

                except Exception:
                    log.debug("Submitting form via POST failed: %s", action_url, exc_info=True)
                    return

                # If not 200 OK there is nothing to record
                if res.status_code != 200:
                    return

                if self.rate_limit:
                    time.sleep(self.rate_limit)

                payload = urlparse(res.url or "")

                # If not linked outside domain record and not visited record and queue
                if payload.netloc == domain and self.in_scope(res.url or ""):
                    if res.url and res.url not in visited:
                        visited.add(res.url)
                        queue.append(res.url)

                        endpoint_path = (payload.path or "/") + (f"#{payload.fragment}" if payload.fragment else "")
                        self.note_endpoint(endpoints_map, endpoint_path, payload.query)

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
                    if method2 == "POST" and parse2.query:
                        form_path2 += "?" + parse2.query
                    if parse2.fragment:
                        form_path2 += "#" + parse2.fragment

                    # Collect new forms inputs and record
                    fields2 = []
                    for input2 in form2.find_all(["input", "textarea", "select"]):
                        name2 = (input2.get("name") or input2.get("id") or input2.get("placeholder") or "").strip()
                        if name2:
                            fields2.append(name2)
                    forms_map.setdefault((form_path2, method2), set()).update(fields2)
                    note_form_page(form_path2, res.url)

        except Exception:
            log.debug("Static crawl parsing failed on %s", current_url, exc_info=True)
            pass

    def run(self, start_url, ctx= None):
        """
            Static crawl fetches pages with requests and parses HTML with BeautifulSoup
            return endpoint_dicts, staticForms
        """

        endpoints_map: dict[tuple[str, str], set[str]] = {}
        forms_map: dict[tuple[str, str], set[str]] = {}
        form_values_map: dict[tuple[str, str], dict] = {}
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
                runstate.problem("the crawler could not log in, so pages behind the login were not crawled")

        queue = [start_url]
        visited = {start_url}
        relogin_tried = set()
        submitted = set()
        pages_crawled = 0

        while queue:
            current_url = queue.pop(0)
            if self.max_pages and pages_crawled >= self.max_pages:
                break
            try:
                response = self._request_scoped("GET", current_url, origin=domain,
                                                timeout=cfg["http"]["crawl_get"])
            except requests.RequestException:
                # On error requesting notify
                log.debug("Request failed during crawl", exc_info=True)
                pages_crawled += 1
                continue
            if response.status_code != 200:
                # Skips non OK pages, but they count towards --max-pages: a
                # site of endless 404 or 500 links must not crawl forever
                pages_crawled += 1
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
                            response = self._request_scoped("GET", current_url, origin=domain,
                                                            timeout=cfg["http"]["crawl_get"])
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

            self._collect_links(soup, current_url, domain, endpoints_map, visited, queue)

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
                # A POST keeps its action's query (/do?act=save), a GET form replaces it
                if method == "POST" and parsed_action.query:
                    form_path += "?" + parsed_action.query
                if parsed_action.fragment:
                    form_path += "#" + parsed_action.fragment

                # Get clean identifiers
                fields = []
                for inp in form.find_all(['input', 'textarea', 'select', 'button']):
                    identifier = self.ctx.util.extract_identifier(inp)
                    if not identifier:
                        continue
                    typ = (inp.get("type") or ("submit" if inp.name == "button" else "")).lower()
                    if typ == "file":
                        continue
                    # Unchecked and disabled controls stay fuzz targets: the
                    # server may still read them even if a browser omits them
                    fields.append(identifier)

                # Get all input fields and preserve their submitted values. The
                # fuzzer must change one parameter without replacing unrelated
                # hidden, CSRF, tenant, pagination, or workflow values.
                form_key = (form_path, method)
                forms_map.setdefault(form_key, set()).update(fields)
                note_form_page(form_path, current_url)
                self._capture_form_values(form, form_path, method, form_values_map, submit_map)

                self._submit_and_discover(form, action_url, method, fields, current_url, domain,
                                          endpoints_map, forms_map, visited, queue, submitted)

            pages_crawled += 1

        # Convert set of tuples
        endpoint_dicts = [
            {"url": path, "method": method, "params": sorted(list(params)),
             "values": dict(self.endpoint_values.get((path, method), {}))}
            for (path, method), params in endpoints_map.items()
        ]

        forms_list = [
            {"url": path, "method": method, "form_fields": sorted(list(fields)),
             "submit_fields": sorted(submit_map.get((path, method), set())),
             "values": dict(form_values_map.get((path, method), {}))}
            for (path, method), fields in forms_map.items()
        ]

        return endpoint_dicts, forms_list
