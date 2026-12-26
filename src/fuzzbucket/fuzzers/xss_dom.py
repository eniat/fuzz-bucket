import logging
import shlex
import time
from urllib.parse import quote, urlparse
from uuid import uuid4

from requests.cookies import RequestsCookieJar

from ..core.base_fuzzer import AbstractFuzzer
from ..core.reporting import Finding
from ..runtime import runstate
from ..runtime.browser import open_page
from ..runtime.context import AppContext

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


def _new_token():
    return f"XSSCanary-{uuid4().hex[:8]}"


def _candidate(url, params, raw):
    """
        One page load that tests both sources: the payload in every query
        parameter and in the #fragment, each with its own canary.
        Returns (url, raw payload, [(label, canary), ...]).
    """
    in_query, in_fragment = _new_token(), _new_token()
    query = "&".join(f"{p}={quote(raw.replace('{CANARY}', in_query), safe='')}" for p in params)
    fragment = quote(raw.replace("{CANARY}", in_fragment), safe="")
    sep = "&" if "?" in url else "?"
    return (f"{url.split('#', 1)[0]}{sep}{query}#{fragment}", raw,
            [(",".join(params), in_query), ("#fragment", in_fragment)])


def _cookie_domain(domain, host):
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

    def __init__(self, base_url, session=None, bail_event=None, cfg=None, auth=False, login_username=None, login_password=None, login_path=None, token=None, headers=None, headless=True, ctx: AppContext | None = None):
        super().__init__(base_url=base_url, session=session, headers=headers, bail_event=bail_event, cfg=cfg)
        self.ctx = ctx
        if self.ctx is None:
            raise ValueError("XSS Dom Fuzzer requires an AppContext")

        if self.cfg["http"]["add_referer"]:
            self.headers["Referer"] = self.base_url

        self.pre_payloads = list(self.cfg["xss"]["dom_payloads"] or [])
        self.payloads: list = []
        self.token = token or f"XSSCanary-{uuid4().hex[:8]}"
        self.token_low = self.token.lower()

        self.candidates: list = []


        self.headless = headless

        # A session from the pool is already logged in
        self.use_login(auth and session is None, login_username, login_password, login_path, "XSSFuzzer")
        self.auth = auth


    def prepare(self, ctx):
        """
            Build payloads and candidates
        """
        self.payloads = []

        seen = set()
        for raw in (self.pre_payloads or []):
            if raw in seen:
                continue
            seen.add(raw)
            self.payloads.append(raw.replace("{CANARY}", self.token))

        if ctx is None:
            self.candidates = []
            return

        if isinstance(ctx, dict):
            forms = ctx.get("forms")
            endpoints = ctx.get("endpoints")
        else:
            forms = getattr(ctx, "forms", None)
            endpoints = getattr(ctx, "endpoints", None)

        parsed = urlparse(self.base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        # Build candidates
        cand = []

        for form in (forms or []):
            # Build URLs from forms
            url = form.get("url")
            method = (form.get("method") or "GET").upper()
            fields = form.get("form_fields") or []

            # Only fuzz get forms with fields
            if not url or method != "GET" or not fields:
                continue
            if not url.startswith("http"):
                url = f"{origin}{url}"

            # Try all DOM specific payloads. Each test gets its own canary:
            # localStorage/sessionStorage outlive the page load, so a shared
            # token stored by one vulnerable page would "confirm" every later
            # page on the same origin.
            for raw in (self.pre_payloads or []):
                cand.append(_candidate(url, fields, raw))

        for ep in (endpoints or []):
            # Build URLs from endpoints
            if not isinstance(ep, dict):
                continue

            raw_url = ep.get("url")
            params = list(ep.get("params") or [])
            if ep.get("fuzz_only"):
                params = [p for p in params if p in ep.get("fuzz_only")]

            if not raw_url or not params:
                continue

            # Normalize URLs
            full_url = raw_url if raw_url.startswith("http") else f"{origin}{raw_url}"

            for raw in (self.pre_payloads or []):
                cand.append(_candidate(full_url, params, raw))

        dedup = {}
        for (u, raw, canaries) in cand:
            page_key = u.split("?", 1)[0].split("#", 1)[0]
            dedup.setdefault((page_key, raw, canaries[0][0]), (u, raw, canaries))
        self.candidates = list(dedup.values())


    def run(self, ctx):
        """
            Build batch and execute via run_batch
        """
        self.prepare(ctx)

        parsed = urlparse(self.base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        candidates = self.candidates or []
        if not candidates:
            return []

        findings = {}
        page_rep = set() if self.bail_event is not None else None

        # Chrome is routed through the filtering proxy (scope, denylist, rate
        # limit, audit, --proxy); a browser that will not start is reported.
        from ..runtime.browser import start_browser
        browser = start_browser(self.ctx, headless=self.headless, purpose="DOM XSS")
        if browser is None:
            return []

        driver = browser.driver
        try:
            try:
                # Extra to match cookies from initial session
                open_page(driver, origin)

                if getattr(self, "session", None):
                    for c in self.session.cookies:
                        name = getattr(c, "name", None)
                        value = getattr(c, "value", None)
                        if not name or not value:
                            continue

                        domain = _cookie_domain(getattr(c, "domain", ""), parsed.hostname)
                        path = getattr(c, "path", "/") or "/"

                        # only push cookies that match the current origin
                        if domain is None:
                            continue

                        ck = {"name": name, "value": value, "path": path}
                        # --cookie/-r cookies have no domain: Chrome then uses the current page's
                        if domain:
                            ck["domain"] = domain
                        exp = getattr(c, "expires", None)

                        if exp is not None:
                            try:
                                ck["expiry"] = int(exp)
                            except Exception:
                                log.debug("Cookie expiry conversion failed ", exc_info=True)

                        try:
                            driver.add_cookie(ck)
                        except Exception:
                            log.debug("driver.add_cookie failed for %s", name, exc_info=True)
            except Exception:
                log.debug("Preloading origin & cookie copy failed", exc_info=True)

            # If selenium login true
            if self.auth:
                base_for_login = f"{parsed.scheme}://{parsed.netloc}"

                if not self.ctx.auth.selenium_login(
                        driver,
                        base_url=base_for_login,
                        username=self.login_username,
                        password=self.login_password,
                        login_path=self.login_path,
                        selectors=None
                ):
                    self.ctx.util.status("[!] Selenium login failed")
                    log.warning("Selenium login failed during domXSS")
                    runstate.problem("the browser could not log in, so DOM XSS was not tested")
                    return []

                try:
                    jar = RequestsCookieJar()
                    for c in driver.get_cookies():
                        name, value = c.get("name"), c.get("value")
                        domain, path = c.get("domain"), c.get("path") or "/"

                        if name and value:
                            jar.set(name=name, value=value, domain=domain, path=path)

                    if getattr(self, "session", None):
                        try:
                            self.session.cookies.update(jar)
                        except Exception:
                            log.debug("Copying cookies from driver back to session failed during updating", exc_info=True)
                except Exception:
                    log.debug("Copying cookies from driver back to session failed during collection", exc_info=True)

            for fin_url, raw, canaries in candidates:
                # If bail on first then bail
                if self.bail_event and self.bail_event.is_set():
                    break
                # Normalize the page key
                page_key = fin_url.split("?", 1)[0].split("#", 1)[0]

                if page_rep is not None and page_key in page_rep:
                    continue

                try:
                    open_page(driver, fin_url)
                    # time set in config/defaults
                    time.sleep(self.cfg["xss"]["dom_delay_seconds"])

                    # The canary that fired says which part of the URL did it
                    fired = ((label, self._fired(driver, tok)) for label, tok in canaries)
                    label, indicator = next((hit for hit in fired if hit[1]), (None, None))

                    if not indicator:
                        continue

                    # record result
                    results_key = (page_key, indicator, label)

                    if results_key not in findings:

                        findings[results_key] = Finding(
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
                        findings[results_key].evidence = {
                            "request": {"method": "GET", "url": fin_url, "headers": {}, "body": None},
                            "response": {"status": None, "headers": {},
                                         "body": (driver.page_source or "")[:4000]},
                            "curl": "curl -i " + shlex.quote(fin_url),
                            "replay": "Open the request URL in a browser: confirmed by script execution "
                                      f"({indicator}), which curl alone cannot show.",
                        }
                        findings[results_key].bail = True
                        if page_rep is not None:
                            page_rep.add(page_key)
                        if self.bail_event:
                            try:
                                self.bail_event.set()
                            except Exception:
                                pass
                    else:
                        find = findings[results_key]
                        find.count = (find.count or 0) + 1
                        if raw not in (find.payload_samples or []):
                            if len(find.payload_samples or []) < self.cfg["xss"]["max_samples_per_group"]:
                                find.payload_samples.append(raw)

                except Exception:
                    log.debug("DOM candidate failed for %s", fin_url, exc_info=True)
                    continue
        finally:
            browser.close()

        return list(findings.values())


    def _fired(self, driver, tok):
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
        try:
            return "dom_storage" if driver.execute_script(_STORAGE_PROOF_JS, tok.lower()) else None
        except Exception:
            log.debug("storage proof check failed", exc_info=True)
            return None


    def analyze_response(self, response, meta):
        """
            analyze the response for dom XSS
        """
        pass
