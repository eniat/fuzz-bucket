from __future__ import annotations

import logging
import shlex
import threading
import time
from collections.abc import Collection, Iterator
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, quote, urlparse
from uuid import uuid4

import requests
from requests.cookies import RequestsCookieJar

from ..core.base_fuzzer import AbstractFuzzer, Found, given
from ..core.report import redact_body, redact_url
from ..core.reporting import Finding
from ..core.utility import is_fuzzable_field, query_string
from ..runtime import runstate
from ..runtime.browser import BROWSER_ERRORS, Browser, is_alive, open_page
from ..runtime.context import AppContext, Config

if TYPE_CHECKING:
    from selenium.webdriver.remote.webdriver import WebDriver


log = logging.getLogger(__name__)

# Storage keys the DOM payloads write their canary under (see xss.dom_payloads
# in defaults.yaml). A dom_storage hit only counts when one of these holds
# exactly this test's canary: an app that merely saves the raw parameter into
# storage holds the whole payload string, not the bare token.
_STORAGE_PROOF_JS = """
const t = arguments[0];
const get = (s, k) => { try { return (s.getItem(k) || '').trim().toLowerCase(); } catch (e) { return ''; } };
let ls = false, ss = false;
try { ls = get(localStorage, 'x') === t; } catch (e) {}
try { ss = get(sessionStorage, 'y') === t; } catch (e) {}
return ls || ss;
"""


def _new_token() -> str:
    return f"XSSCanary-{uuid4().hex[:8]}"


def _candidates(url: str, fields: list[str], payloads: list[str], values: dict[str, Any] | None = None,
                fuzz_only: Collection[str] | None = None) -> Iterator[tuple[str, str, list[tuple[str, str]], tuple]]:
    """
        The page loads that test one page: every payload in one parameter at a
        time, the others at their captured value (or '1'), so a page that
        routes on ?page=x still opens. The #fragment is a source of its own and
        goes with the first parameter. Every payload has its own canary:
        localStorage and sessionStorage outlive the page load, so a shared one
        that a vulnerable page stored would "confirm" every later page.
        Yields (url, raw payload, [(label, canary), ...], key), where the key
        is the same for the same test of the same page.
    """
    parts = urlparse(url)
    page = parts._replace(query="", fragment="").geturl()
    there = {name: (v[0] if len(v) == 1 else v) for name, v in parse_qs(parts.query, keep_blank_values=True).items()}
    known = {**there, **(values or {})}
    sent = {**there, **{f: known.get(f, "1") for f in fields}}
    targets = [f for f in fields if (f in fuzz_only if fuzz_only else is_fuzzable_field(f))]
    # Nothing but a token in the query: the fragment is still tested
    for number, target in enumerate(targets or ([] if fuzz_only else [None])):
        others = tuple(sorted((name, str(value)) for name, value in sent.items() if name != target))
        for raw in payloads:
            query, fragment, canaries = dict(sent), "", []
            if target is not None:
                canaries.append((target, _new_token()))
                query[target] = raw.replace("{CANARY}", canaries[-1][1])
            if number == 0:
                canaries.append(("#fragment", _new_token()))
                fragment = "#" + quote(raw.replace("{CANARY}", canaries[-1][1]), safe="")
            yield (f"{page}?{query_string(query, quote_keys=True)}{fragment}", raw, canaries,
                   (page, raw, target, others))


def _cookie_domain(domain: str, host: str) -> str | None:
    """
        The domain to give Chrome for a session cookie: "" for one that belongs
        to this host alone, None for a cookie of another host.
    """
    domain, host = (domain or "").lstrip(".").lower(), (host or "").lower()
    # http.cookiejar stores a name without a dot as localhost.local
    if domain in ("", host, f"{host}.local"):
        return ""
    return domain if host.endswith("." + domain) else None


class DomXSSFuzzer(AbstractFuzzer):
    """
        Submits payload via query then loads and checks JS for payload
    """
    name: str = "xss_dom"

    def __init__(self, base_url: str, session: requests.Session | None = None,
                 bail_event: threading.Event | None = None, cfg: Config | None = None, auth: bool = False,
                 login_username: str | None = None, login_password: str | None = None, login_path: str | None = None,
                 token: str | None = None, headers: dict[str, str] | None = None, headless: bool = True,
                 ctx: AppContext | None = None) -> None:
        super().__init__(base_url=base_url, session=session, headers=headers, bail_event=bail_event, cfg=cfg)
        if ctx is None:
            raise ValueError("XSS Dom Fuzzer requires an AppContext")
        self.ctx = ctx

        if self.cfg["http"]["add_referer"]:
            self.headers["Referer"] = self.base_url

        self.pre_payloads = list(self.cfg["xss"]["dom_payloads"] or [])
        self.token = token or f"XSSCanary-{uuid4().hex[:8]}"
        self.token_low = self.token.lower()

        self.candidates: list = []


        self.headless = headless

        # A session from the pool is already logged in
        self.use_login(auth and session is None, login_username, login_password, login_path, "XSSFuzzer")
        self.auth = auth


    def prepare(self, ctx: Found) -> None:
        """
            Build payloads and candidates
        """
        if ctx is None:
            self.candidates = []
            return

        parsed = urlparse(self.base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        # A targeted GET is here twice, as an endpoint and as a form
        dedup: dict = {}

        def add(url: str, fields: list[str], item: dict[str, Any]) -> None:
            if not url or not fields:
                return
            url = url if url.startswith("http") else f"{origin}{url}"
            for full, raw, canaries, key in _candidates(url, fields, self.pre_payloads, item.get("values"),
                                                        item.get("fuzz_only")):
                dedup.setdefault(key, (full, raw, canaries))

        for form in given(ctx, "forms"):
            # A page only reads what is in its address, so only GET forms
            if (form.get("method") or "GET").upper() == "GET":
                add(form.get("url") or "", form.get("form_fields") or [], form)

        for ep in given(ctx, "endpoints"):
            if isinstance(ep, dict):
                add(ep.get("url") or "", list(ep.get("params") or []), ep)

        self.candidates = list(dedup.values())


    def _share_cookies(self, driver: WebDriver, origin: str) -> None:
        """
            Give Chrome the cookies of the session
        """
        host = urlparse(origin).hostname or ""
        try:
            open_page(driver, origin)
            for c in self.session.cookies:
                domain = _cookie_domain(c.domain, host)
                # only push cookies that match the current origin
                if not c.name or not c.value or domain is None:
                    continue
                cookie: dict[str, Any] = {"name": c.name, "value": c.value, "path": c.path or "/"}
                # --cookie/-r cookies have no domain: Chrome then uses the current page's
                if domain:
                    cookie["domain"] = domain
                if c.expires is not None:
                    cookie["expiry"] = int(c.expires)
                try:
                    driver.add_cookie(cookie)
                except BROWSER_ERRORS:
                    log.debug("driver.add_cookie failed for %s", c.name, exc_info=True)
        except BROWSER_ERRORS:
            log.debug("Preloading origin & cookie copy failed", exc_info=True)

    def _log_in(self, driver: WebDriver, origin: str) -> bool:
        """
            Log Chrome in, and give the session its cookies. False when the
            login fails, which is reported.
        """
        if not self.ctx.auth.selenium_login(
                driver,
                base_url=origin,
                username=self.login_username or "",
                password=self.login_password or "",
                login_path=self.login_path,
                selectors=None
        ):
            self.ctx.util.status("[!] Selenium login failed")
            log.warning("Selenium login failed during domXSS")
            runstate.problem("the browser could not log in, so DOM XSS was not tested")
            return False

        try:
            jar = RequestsCookieJar()
            for c in driver.get_cookies():
                if c.get("name") and c.get("value"):
                    jar.set(name=c["name"], value=c["value"], domain=c.get("domain"), path=c.get("path") or "/")
            self.session.cookies.update(jar)
        except BROWSER_ERRORS:
            log.debug("Copying cookies from driver back to session failed during collection", exc_info=True)
        return True

    def _try_all(self, browser: Browser) -> dict[Any, Finding]:
        """
            Open every candidate. Returns {key: finding}.
        """
        findings: dict = {}
        page_rep: set | None = set() if self.bail_event is not None else None
        total, untested = len(self.candidates), 0
        for number, (fin_url, raw, canaries) in enumerate(self.candidates):
            # If bail on first then bail
            if self.bailed():
                break
            # Normalize the page key
            page_key = fin_url.split("?", 1)[0].split("#", 1)[0]
            if page_rep is not None and page_key in page_rep:
                continue

            try:
                self._try_candidate(browser.driver, fin_url, page_key, raw, canaries, findings, page_rep)
                browser.note_blocked(fin_url)
            except BROWSER_ERRORS:
                log.debug("DOM candidate failed for %s", fin_url, exc_info=True)
                if not is_alive(browser.driver):
                    runstate.problem(f"Chrome stopped during the DOM XSS check, so {total - number} of "
                                     f"{total} page loads were not tested")
                    return findings
                untested += 1
        if untested:
            runstate.problem(f"{untested} of {total} page loads failed in the DOM XSS check (see --log)")
        return findings

    def run(self, ctx: Found) -> list[Finding]:
        """
            Load every candidate in Chrome and look at what its payload did
        """
        self.prepare(ctx)
        if not self.candidates:
            return []

        # Chrome is routed through the filtering proxy (scope, denylist, rate
        # limit, audit, --proxy); a browser that will not start is reported.
        from ..runtime.browser import start_browser
        browser = start_browser(self.ctx, headless=self.headless, purpose="DOM XSS")
        if browser is None:
            return []

        parsed = urlparse(self.base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        try:
            self._share_cookies(browser.driver, origin)
            if self.auth and not self._log_in(browser.driver, origin):
                return []
            browser.forget()
            return list(self._try_all(browser).values())
        finally:
            browser.close()


    def _try_candidate(self, driver: WebDriver, fin_url: str, page_key: str, raw: str,
                       canaries: list[tuple[str, str]], findings: dict[Any, Finding],
                       page_rep: set[str] | None) -> None:
        """
            Open one candidate and record what its payload did
        """
        open_page(driver, fin_url)
        # time set in config/defaults
        time.sleep(self.cfg["xss"]["dom_delay_seconds"])

        # The canary that fired says which part of the URL did it
        fired = ((label, self._fired(driver, tok)) for label, tok in canaries)
        label, indicator = next((hit for hit in fired if hit[1]), (None, None))
        if not indicator:
            return

        # record result
        results_key = (page_key, indicator, label)
        find = findings.get(results_key)
        if find is not None:
            find.count = (find.count or 0) + 1
            samples = find.payload_samples
            if raw not in samples and len(samples) < self.cfg["xss"]["max_samples_per_group"]:
                samples.append(raw)
            return

        find = findings[results_key] = Finding(
            type="xss_dom",
            url=page_key,
            method="GET",
            param=label or None,
            payload=raw,
            indicator=indicator,
            status_code=200,
            count=1,
            payload_samples=[raw],
            response_snippet=(driver.page_source or "")[:200],
            # The element is in the page, but no script ran
            confidence="firm" if indicator == "dom_element_ctx" else "confirmed"
        )
        shown_url = redact_url(fin_url)
        find.evidence = {
            "request": {"method": "GET", "url": shown_url, "headers": {}, "body": None},
            "response": {"status": None, "headers": {},
                         "body": redact_body((driver.page_source or "")[:4000])},
            "curl": "curl -i " + shlex.quote(shown_url),
            "replay": "Open the request URL in a browser: confirmed by script execution "
                      f"({indicator}), which curl alone cannot show.",
        }
        find.bail = True
        # --bail-on-hit is done with this page, the others are still tested
        if page_rep is not None:
            page_rep.add(page_key)


    def _fired(self, driver: WebDriver, tok: str) -> str | None:
        """
            The indicator when this canary's payload ran on the open page
        """
        # Check for DOM XSS, against this test's own canary only
        flag = self.ctx.prob.probe_dom(driver, tok.lower())

        if flag.get("gflag"):
            return "dom_global_flag"
        if flag.get("el"):
            return "dom_element_ctx"
        if not (flag.get("ls") or flag.get("ss")):
            return None

        # dom_storage only counts when our payload's own key holds exactly
        # this canary (an app saving the raw parameter to storage holds the
        # whole payload, not the bare token). The old page_source check could
        # not tell: Chrome serialises escaped text with its quotes restored,
        # so a safely encoded reflection still looked like an event handler.
        return "dom_storage" if driver.execute_script(_STORAGE_PROOF_JS, tok.lower()) else None


    def analyze_response(self, response: requests.Response, meta: dict[str, Any]) -> Finding | None:
        """
            analyze the response for dom XSS
        """
        pass
