from __future__ import annotations

import logging
import time
from typing import Any
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup, Tag

from ..core.base_crawler import BaseCrawler, Control, EndpointsMap, absolute
from ..core.utility import attr, get_cfg, page_base, parse_html
from ..runtime import runstate, session_guard
from ..runtime.redirects import keep_https, redirect_allowed, to_http
from ..runtime.sessions import note_form_page
from ..runtime.throttle import SEND_ERRORS, note_unanswered

cfg = get_cfg()
log = logging.getLogger(__name__)


class StaticCrawler(BaseCrawler):
    name = "static"

    def _request_scoped(self, method: str, url: str, *, origin: str, max_redirects: int = 10,
                        **kwargs: Any) -> requests.Response:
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
            if to_http(current_url, next_url):
                runstate.problem("a page on https redirects to http, which would send the session in the clear, "
                                 "so it was not crawled")
                return response
            if not redirect_allowed(current_url, next_url):
                return response

            if response.status_code == 303 or (response.status_code in (301, 302) and current_method == "POST"):
                current_method = "GET"
                request_kwargs.pop("data", None)
                request_kwargs.pop("json", None)
            current_url = next_url
        return response

    def _collect_links(self, soup: BeautifulSoup, current_url: str, domain: str, endpoints_map: EndpointsMap,
                       visited: set[str], queue: list[str]) -> None:
        """
            Record <a href> links and <script>/<img src> resources as endpoints,
            and queue the same-domain, in-scope links that have not been seen.
            A script or an image has no links, so it is not worth a page.
        """
        base = page_base(soup, current_url)
        for a in soup.find_all('a', href=True):
            href = attr(a, 'href')
            if href.startswith('#/'):
                # A route of a single-page app: split it into path and query string
                route, _, query = href[1:].partition('?')
                self.note_endpoint(endpoints_map, "/#" + route.lstrip('/'), query)
            if href.startswith(('mailto:', 'javascript:', '#')):
                continue

            # Links to other hosts are not endpoints of this target, so their
            # paths are never fuzzed here
            abs_url = absolute(base, href)
            if abs_url is None or urlparse(abs_url).netloc != domain:
                continue
            abs_url = keep_https(current_url, abs_url)
            if abs_url not in visited and self.in_scope(abs_url):
                visited.add(abs_url)
                queue.append(abs_url)

            # Record endpoint and any query parameters
            parsed = urlparse(urljoin(base, href))
            endpoint_path = parsed.path or "/"
            # A #section is the same page, a #/route is one of its own
            if parsed.fragment.startswith("/"):
                endpoint_path += "#" + parsed.fragment
            self.note_endpoint(endpoints_map, endpoint_path, parsed.query)

        # Find other resources like img with src attributes
        for tag in soup.find_all(['script', 'img'], src=True):
            src = attr(tag, 'src')

            if src.startswith('javascript:') or src.startswith('data:'):
                continue

            abs_src = absolute(base, src)

            if abs_src is None or urlparse(abs_src).netloc != domain:
                continue
            parsed_src = urlparse(abs_src)
            self.note_endpoint(endpoints_map, parsed_src.path or "/", parsed_src.query)

    def _controls(self, form: Tag) -> list[Control]:
        """
            A form's controls as BeautifulSoup parsed them
        """
        out = []
        for el in form.find_all(["input", "textarea", "select", "button"]):
            typ = (attr(el, "type") or ("submit" if el.name == "button" else "text")).lower()
            name = attr(el, "name").strip()
            field = self.ctx.util.extract_identifier(el)
            target, field = field is not None, field or name
            # A plain or reset button sends nothing
            if typ in ("file", "button", "reset") and el.name in ("input", "button"):
                continue
            if typ in ("submit", "image") and el.name in ("input", "button"):
                label = (attr(el, "value") or el.get_text(" ", strip=True) or name).strip()
                out.append(Control(name, "button", label if name else None, label))
                continue
            if not field:
                continue

            value: str | list[str]
            kind, sent = "text", bool(name) and not el.has_attr("disabled")
            if el.name == "textarea":
                value = el.text or ""
            elif el.name == "select":
                kind = "fixed"
                options = [((attr(o, "value") if o.has_attr("value") else o.get_text(strip=True)) or "", o.has_attr("selected"))
                           for o in el.find_all("option")]
                chosen = [v for v, picked in options if picked]
                if el.has_attr("multiple"):
                    value = chosen or [v for v, _p in options[:1]]
                else:
                    # The one a browser shows, or the first that means something
                    value = next(iter(chosen or [v for v, _p in options if v]), "")
            else:
                boxed = typ in ("checkbox", "radio")
                value = attr(el, "value") if el.has_attr("value") else "on" if boxed else ""
                sent = sent and (not boxed or el.has_attr("checked"))
                kind = "fixed" if boxed or typ == "hidden" else "password" if typ == "password" else "text"
            out.append(Control(field, kind, value if name else None, sent=sent, target=target))
        return out

    def _submit_and_discover(self, form: dict[str, Any], data: dict[str, Any], domain: str,
                             endpoints_map: EndpointsMap, visited: set[str], queue: list[str],
                             submitted: set[tuple]) -> None:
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
        except SEND_ERRORS as e:
            log.debug("Submitting form via POST failed: %s", form["url"], exc_info=True)
            note_unanswered(e, "POST", form["url"])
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

        soup = parse_html(res.text)
        for found in soup.find_all("form"):
            self._read_form(found, res.url, domain, page_base(soup, res.url))

    def _read_form(self, form: Tag, page_url: str, domain: str,
                   base: str | None = None) -> tuple[dict[str, Any], dict[str, Any]] | None:
        """
            Record a form of a page. Returns (form, data a browser would send),
            or None for one that goes to another host. base is what its action
            starts from, when that is not the page.
        """
        method = (attr(form, "method") or "GET").upper()
        url = self.form_address(attr(form, "action"), method, page_url, domain, base)
        if url is None:
            return None
        note_form_page(url, page_url)
        return self.keep_form(url, method, self._controls(form))

    def _logs_in(self) -> bool:
        return bool(self.auth and self.login_username and self.login_password)

    def _log_in(self, start_url: str) -> bool:
        return self.ctx.auth.http_login(self.session, start_url, self.login_username or "",
                                        self.login_password or "", self.login_path)

    def _get(self, url: str, domain: str) -> requests.Response:
        return self._request_scoped("GET", url, origin=domain, timeout=cfg["http"]["crawl_get"])

    def _open(self, url: str, domain: str, start_url: str, relogin_tried: set[str]) -> requests.Response | None:
        """
            Fetch one page. If the session looks logged out (bounced to the
            login form), re-login once and refetch: belt-and-braces with logout
            avoidance. None for a page there is nothing to read on.
        """
        try:
            response = self._get(url, domain)
        except SEND_ERRORS as e:
            # What this page links to is never seen
            log.debug("Request failed during crawl", exc_info=True)
            note_unanswered(e, "GET", url)
            return None
        if response.status_code != 200:
            return None

        landed = response.url or url
        if (self._logs_in() and landed not in relogin_tried and landed != start_url
                and session_guard.looks_logged_out(response)):
            relogin_tried.add(landed)
            if self._log_in(start_url):
                self.ctx.util.status("[*] Session looked logged out, re-logged in")
                try:
                    response = self._get(landed, domain)
                except SEND_ERRORS:
                    log.debug("Refetch after re-login failed", exc_info=True)

        if self.rate_limit:
            time.sleep(self.rate_limit)
        # Only parse HTML
        return response if "text/html" in response.headers.get("Content-Type", "") else None

    def _may_submit(self, form_info: dict[str, Any], controls: list[Control]) -> bool:
        """
            Only a harmless POST form is submitted, never one with a password
        """
        scope = getattr(self.ctx, "scope", None)
        return (form_info["method"] == "POST" and (scope is None or scope.fuzz_allows_form(form_info))
                and not any(c.kind == "password" for c in controls))

    def run(self, start_url: str, ctx: Any = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """
            Static crawl fetches pages with requests and parses HTML with BeautifulSoup
            return endpoint_dicts, staticForms
        """

        endpoints_map: dict[tuple[str, str], set[str]] = {}

        # Extract domain from start
        domain = urlparse(start_url).netloc

        if self._logs_in() and not self._log_in(start_url):
            self.ctx.util.status("[!] HTTP login failed")
            log.warning("HTTP login failed")
            runstate.problem("the crawler could not log in, so pages behind the login were not crawled")

        # Nothing has to link to it, and its answer need not be a page to read
        start = urlparse(start_url)
        self.note_endpoint(endpoints_map, start.path or "/", start.query)

        queue = [start_url]
        visited = {start_url}
        relogin_tried: set = set()
        submitted: set = set()
        pages_crawled = 0

        while queue and not (self.max_pages and pages_crawled >= self.max_pages):
            url = queue.pop(0)
            # Whatever the answer is: a site of endless 404, 500 or download
            # links must not crawl forever
            pages_crawled += 1
            response = self._open(url, domain, start_url, relogin_tried)
            if response is None:
                continue

            # Resolve links and form actions against the FINAL url after any
            # redirect, so a form is not mis-recorded under the requested path.
            page_url = response.url or url
            here = urlparse(page_url)
            self.note_endpoint(endpoints_map, here.path or "/", here.query)
            soup = parse_html(response.text)
            self._collect_links(soup, page_url, domain, endpoints_map, visited, queue)

            # Record the forms, and submit the harmless ones to see what is
            # behind them
            for form in soup.find_all('form'):
                found = self._read_form(form, page_url, domain, page_base(soup, page_url))
                if found is None:
                    continue
                form_info, data = found
                if self._may_submit(form_info, self._controls(form)):
                    self._submit_and_discover(form_info, data, domain, endpoints_map, visited, queue, submitted)

        return self.build_endpoint_dicts(endpoints_map), list(self.forms.values())
