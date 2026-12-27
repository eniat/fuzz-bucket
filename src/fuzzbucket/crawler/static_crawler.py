import logging
import time
from urllib.parse import urljoin, urlparse

from ..core.base_crawler import BaseCrawler, Control, absolute
from ..core.utility import get_cfg, parse_html
from ..runtime import runstate, session_guard
from ..runtime.throttle import SEND_ERRORS, note_form_page

cfg = get_cfg()
log = logging.getLogger(__name__)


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
            and queue the same-domain, in-scope links that have not been seen.
            A script or an image has no links, so it is not worth a page.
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
            abs_url_c = absolute(current_url, href)
            if abs_url_c is None:
                continue
            abs_url = urljoin(current_url, href)

            # Make sure link is within the base domain and hasn't been visited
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
            # A #section is the same page, a #/route is one of its own
            if parsed.fragment.startswith("/"):
                endpoint_path += "#" + parsed.fragment
            self.note_endpoint(endpoints_map, endpoint_path, parsed.query)

        # Find other resources like img with src attributes
        for tag in soup.find_all(['script', 'img'], src=True):
            src = tag['src']

            if src.startswith('javascript:') or src.startswith('data:'):
                continue

            abs_src = absolute(current_url, src)

            if abs_src is None or urlparse(abs_src).netloc != domain:
                continue
            parsed_src = urlparse(abs_src)
            self.note_endpoint(endpoints_map, parsed_src.path or "/", parsed_src.query)

    def _controls(self, form):
        """
            A form's controls as BeautifulSoup parsed them
        """
        out = []
        for el in form.find_all(["input", "textarea", "select", "button"]):
            typ = (el.get("type") or ("submit" if el.name == "button" else "text")).lower()
            name = (el.get("name") or "").strip()
            field = self.ctx.util.extract_identifier(el)
            target, field = field is not None, field or name
            # A plain or reset button sends nothing
            if typ in ("file", "button", "reset") and el.name in ("input", "button"):
                continue
            if typ in ("submit", "image") and el.name in ("input", "button"):
                label = (el.get("value") or el.get_text(" ", strip=True) or name).strip()
                out.append(Control(name, "button", label if name else None, label))
                continue
            if not field:
                continue

            kind, sent = "text", bool(name) and not el.has_attr("disabled")
            if el.name == "textarea":
                value = el.text or ""
            elif el.name == "select":
                kind = "fixed"
                options = [((o.get("value") if o.has_attr("value") else o.get_text(strip=True)) or "", o.has_attr("selected"))
                           for o in el.find_all("option")]
                chosen = [v for v, picked in options if picked]
                if el.has_attr("multiple"):
                    value = chosen or [v for v, _p in options[:1]]
                else:
                    # The one a browser shows, or the first that means something
                    value = next(iter(chosen or [v for v, _p in options if v]), "")
            else:
                boxed = typ in ("checkbox", "radio")
                value = el.get("value", "on" if boxed else "")
                sent = sent and (not boxed or el.has_attr("checked"))
                kind = "fixed" if boxed or typ == "hidden" else "password" if typ == "password" else "text"
            out.append(Control(field, kind, value if name else None, sent=sent, target=target))
        return out

    def _submit_and_discover(self, form, data, domain, endpoints_map, visited, queue, submitted):
        """
            Submit a same-site POST form once to reach pages behind it, record
            the page it lands on and any forms there.
        """
        # The same search or comment form is on every page: submit it once, not
        # once per page. Values are left out, a CSRF token is new each time.
        form_id = (form["url"], tuple(sorted(data)))
        if form_id in submitted:
            return
        submitted.add(form_id)

        try:
            res = self._request_scoped("POST", form["url"], origin=domain,
                                       data=data, timeout=cfg["http"]["crawl_post"])
        except SEND_ERRORS:
            log.debug("Submitting form via POST failed: %s", form["url"], exc_info=True)
            return

        # If not 200 OK there is nothing to record
        if res.status_code != 200:
            return
        if self.rate_limit:
            time.sleep(self.rate_limit)

        # If not linked outside domain record and not visited record and queue
        landed = urlparse(res.url or "")
        if landed.netloc == domain and self.in_scope(res.url) and res.url not in visited:
            visited.add(res.url)
            queue.append(res.url)
            self.note_endpoint(endpoints_map, landed.path or "/", landed.query)

        for found in parse_html(res.text).find_all("form"):
            self._read_form(found, res.url, domain)

    def _read_form(self, form, page_url, domain):
        """
            Record a form of a page. Returns (form, data a browser would send),
            or None for one that goes to another host.
        """
        method = (form.get("method") or "GET").upper()
        url = self.form_address(form.get("action"), method, page_url, domain)
        if url is None:
            return None
        note_form_page(url, page_url)
        return self.keep_form(url, method, self._controls(form))

    def run(self, start_url, ctx= None):
        """
            Static crawl fetches pages with requests and parses HTML with BeautifulSoup
            return endpoint_dicts, staticForms
        """

        endpoints_map: dict[tuple[str, str], set[str]] = {}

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
            # Whatever the answer is: a site of endless 404, 500 or download
            # links must not crawl forever
            pages_crawled += 1
            try:
                response = self._request_scoped("GET", current_url, origin=domain,
                                                timeout=cfg["http"]["crawl_get"])
            except SEND_ERRORS:
                # On error requesting notify
                log.debug("Request failed during crawl", exc_info=True)
                continue
            if response.status_code != 200:
                continue

            # Resolve links and form actions against the FINAL url after any
            # redirect, so a form is not mis-recorded under the requested path.
            current_url = response.url or current_url

            # If the session looks logged out (bounced to the login form),
            # re-login once and refetch. Belt-and-braces with logout avoidance.
            if (self.auth and self.login_username and self.login_password
                    and current_url not in relogin_tried and current_url != start_url):
                if session_guard.looks_logged_out(response):
                    relogin_tried.add(current_url)
                    if self.ctx.auth.http_login(self.session, start_url, self.login_username,
                                                self.login_password, self.login_path):
                        self.ctx.util.status("[*] Session looked logged out, re-logged in")
                        try:
                            response = self._request_scoped("GET", current_url, origin=domain,
                                                            timeout=cfg["http"]["crawl_get"])
                            current_url = response.url or current_url
                        except SEND_ERRORS:
                            log.debug("Refetch after re-login failed", exc_info=True)

            if self.rate_limit:
                time.sleep(self.rate_limit)

            # Only parse HTML
            content_type = response.headers.get("Content-Type", "")
            if "text/html" not in content_type:
                continue

            soup = parse_html(response.text)

            self._collect_links(soup, current_url, domain, endpoints_map, visited, queue)

            # Record the forms, and submit the harmless POST ones to see what
            # is behind them. Never one with a password.
            scope = getattr(self.ctx, "scope", None)
            for form in soup.find_all('form'):
                found = self._read_form(form, current_url, domain)
                if found is None:
                    continue
                form_info, data = found
                if (form_info["method"] == "POST" and (scope is None or scope.fuzz_allows_form(form_info))
                        and not any(c.kind == "password" for c in self._controls(form))):
                    self._submit_and_discover(form_info, data, domain, endpoints_map, visited, queue, submitted)

        # Convert set of tuples
        endpoint_dicts = self.build_endpoint_dicts(endpoints_map)

        return endpoint_dicts, list(self.forms.values())
