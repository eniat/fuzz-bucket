"""
    Parameter/endpoint mining (--mine) over crawled pages and scripts.
"""
import logging
import re
from typing import Any
from urllib.parse import parse_qs, urljoin, urlparse

import requests

from ...runtime import runstate, sessions, throttle
from ...runtime.context import AppContext
from ...runtime.redirects import keep_https
from .. import mining
from ..reporting import Finding
from ..run_options import Options
from ..utility import page_base, parse_html

log = logging.getLogger(__name__)

# Extensions whose responses yield nothing worth mining (binary / styling), so
# we do not fetch them during discovery.
_BINARY_ASSET_EXT = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".css", ".map",
    ".pdf", ".zip", ".gz", ".mp4", ".webm", ".mp3", ".wav", ".avi", ".mov",
)
# The above plus scripts: valid to read for mining, but pointless to fuzz.
_FUZZ_SKIP_EXT = _BINARY_ASSET_EXT + (".js", ".mjs", ".ts")

_SCRIPT_SRC = re.compile(r"""(?i)<script\b[^>]+src\s*=\s*["']([^"']+)""")


def _url_ext(url: str) -> str:
    path = urlparse(url).path.lower()
    dot = path.rfind(".")
    slash = path.rfind("/")
    return path[dot:] if dot > slash else ""


def _is_binary_asset(url: str) -> bool:
    return _url_ext(url) in _BINARY_ASSET_EXT


def _is_fuzz_skippable_asset(url: str) -> bool:
    return _url_ext(url) in _FUZZ_SKIP_EXT


class _Mine:
    """
        What the crawled pages and their scripts give away. Params are attached
        only where they were found: a page's own params to that page, a
        script's params to the pages that load it and to the endpoints the
        script references. Spraying every mined param onto every endpoint
        multiplied traffic about tenfold for no extra coverage.
    """
    MAX_SCRIPTS = 25

    def __init__(self, app_ctx: AppContext, session: requests.Session, base: str) -> None:
        self.scope = app_ctx.scope
        self.say = app_ctx.util.status
        self.timeout = app_ctx.cfg["http"]["timeout_get_seconds"]
        self.session = session
        self.base = base
        self.page_params: dict = {}     # page url (no query) -> params mined for it
        self.ep_params: dict = {}       # mined endpoint (no query) -> params from the same source
        self.endpoints: set = set()
        self.leads: list = []
        self.scripts: set = set()

    def in_reach(self, url: str) -> bool:
        """Whether this is on the target's own host and in scope"""
        return urlparse(url).netloc.lower() == urlparse(self.base).netloc.lower() and self.scope.allows_url(url)

    def pages(self, endpoints: list[dict[str, Any]]) -> list[str]:
        """
            The pages of the crawl worth reading, the start page always first.
            The scripts come last: most are read with the page that loads them,
            which is what tells where their relative addresses go.
        """
        # Endpoint URLs may be site-relative
        urls = dict.fromkeys(urljoin(self.base, ep["url"]) for ep in endpoints if ep.get("url"))
        # Images, fonts and styles yield nothing to mine
        pages = [u for u in urls if not _is_binary_asset(u) and self.in_reach(u)]
        if self.base not in pages and self.scope.allows_url(self.base):
            pages.insert(0, self.base)
        return sorted(pages, key=_is_fuzz_skippable_asset)

    def _fetch(self, url: str) -> tuple[str, str]:
        """(text, the address it came from in the end)"""
        try:
            res = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            return res.text or "", res.url or url
        except throttle.SEND_ERRORS:
            log.debug("mining fetch failed: %s", url, exc_info=True)
            return "", url

    def _note(self, text: str, url: str, page: str, start: str) -> None:
        """
            Record what a page, or a script the page loads, mentions. start is
            what a relative address in it starts from: the page, also for a
            script, wherever its own file is.
        """
        params = mining.mine_params(text, links=False)
        found = mining.mine_endpoints(text, base=start, host=urlparse(self.base).netloc.lower())
        self.page_params.setdefault(page, set()).update(params)
        for u in found:
            self.ep_params.setdefault(u.split("?", 1)[0], set()).update(params)
        self.endpoints |= found
        self.leads += [{**lead, "url": url} for lead in mining.dom_taint_leads(text)]

    def read(self, url: str) -> None:
        """
            Fetch one page and the scripts of this host it loads
        """
        if url in self.scripts:
            return
        html, landed = self._fetch(url)
        if not html:
            return
        page = url.split("?", 1)[0]
        start = keep_https(landed, page_base(parse_html(html), landed))
        self._note(html, url, page, start)
        for m in _SCRIPT_SRC.finditer(html):
            js_url = mining.resolve(start, m.group(1))
            if js_url is None or js_url in self.scripts or not self.in_reach(js_url):
                continue
            if len(self.scripts) >= self.MAX_SCRIPTS:
                if runstate.once("mine-scripts"):
                    self.say(f"[!] Mining read the first {self.MAX_SCRIPTS} scripts of the site and skipped the rest")
                break
            self.scripts.add(js_url)
            js, _ = self._fetch(js_url)
            if js:
                self._note(js, js_url, page, start)

    def attach_params(self, endpoints: list[dict[str, Any]], cap: int) -> int:
        """
            Add the mined params to the endpoints they were found on. Returns
            how many.
        """
        added = 0
        for ep in endpoints:
            have = list(ep.get("params") or [])
            extra = sorted(self.page_params.get(self._key(ep), set()) - set(have))[:cap]
            if extra:
                ep["params"] = have + extra
                added += len(extra)
        return added

    def new_endpoints(self, endpoints: list[dict[str, Any]], cap: int) -> tuple[list[dict[str, Any]], int]:
        """
            The mined endpoints the crawl did not have, and how many of their
            params were not in the address itself
        """
        existing = {self._key(ep) for ep in endpoints}
        new, params = [], 0
        for u in sorted(self.endpoints):
            bare = u.split("?", 1)[0]
            full = urljoin(self.base, bare)
            # Scripts, styles and images are not fuzzed
            if _is_fuzz_skippable_asset(bare) or full in existing or not self.in_reach(full):
                continue
            values = {k: v[0] for k, v in parse_qs(urlparse(u).query, keep_blank_values=True).items()}
            extra = sorted(self.ep_params.get(bare, set()) - set(values))[:cap]
            if values or extra:
                new.append({"url": bare, "method": "GET", "params": [*values, *extra], "values": values})
                existing.add(full)
                params += len(extra)
        return new, params

    def _key(self, ep: dict[str, Any]) -> str:
        return urljoin(self.base, ep.get("url") or "").split("?", 1)[0]

    def findings(self) -> list[Finding]:
        """The DOM-XSS source to sink leads, to look at by hand"""
        return [Finding(type="dom_taint", url=lead["url"], method="GET",
                        param=None, payload=None,
                        indicator="%s -> %s" % (lead["source"], lead["sink"]),
                        status_code=None, count=1, payload_samples=[],
                        response_snippet=lead.get("snippet", ""), confidence="tentative")
                for lead in self.leads]


def run_mining(app_ctx: AppContext, args: Options, endpoints: list[dict[str, Any]],
               base: str) -> tuple[list[dict[str, Any]], list[Finding]]:
    """
        Discovery pass: fetch discovered pages and their same-host scripts, mine
        extra params and endpoints out of the HTML/JS, attach them to the
        endpoint set, and flag DOM-XSS source->sink leads. Returns
        (augmented_endpoints, dom_findings).
    """
    session = sessions.build_session()
    mine = _Mine(app_ctx, session, base)
    try:
        # Reuse the run's auth: a fresh session is not logged in, so an authenticated
        # scan would otherwise mine login pages instead of the real app.
        if args.auth and args.username and args.password:
            ok = app_ctx.auth.http_login(session, start_url=base, username=args.username,
                                         password=args.password, login_path=args.login_path,
                                         selectors=None, headers=None)
            if not ok:
                runstate.problem("the login failed for --mine, so it only saw the pages without a login")

        for url in mine.pages(endpoints)[:max(1, int(app_ctx.cfg["crawler"]["max_pages_default"]))]:
            mine.read(url)
    finally:
        session.close()

    cap = max(1, int(args.mine_cap or 10))
    attached = mine.attach_params(endpoints, cap)
    new, new_params = mine.new_endpoints(endpoints, cap)
    endpoints.extend(new)
    findings = mine.findings()

    app_ctx.util.status(f"[+] Mining: {attached + new_params} param(s) attached where they were found, "
                       f"{len(new)} new endpoint(s) added ({len(mine.endpoints)} seen), "
                       f"{len(findings)} DOM-XSS lead(s)")
    return endpoints, findings
