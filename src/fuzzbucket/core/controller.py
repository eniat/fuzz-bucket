import time
import logging

from urllib.parse import urlparse, urljoin, parse_qs

from .. import __version__
from ..core.utility import get_cfg
from ..core import targeting
from ..core import report
from ..core.scope import Scope, ScopeError
from ..runtime import runstate
from ..runtime import throttle
from ..runtime import console
from ..runtime import session_guard
from ..adapters.auth_default import DefaultAuth
from ..adapters.util_default import DefaultUtil
from ..adapters.base_default import DefaultBase
from ..adapters.dete_default import DefaultDete
from ..adapters.prob_default import DefaultProb
from ..adapters.repo_default import DefaultRepo
from ..adapters.fuzz_default import DefaultFuzz
from ..adapters.craw_default import DefaultCraw
from ..runtime.context import AppContext
from ..phases.fuzzer_phases import PhaseContext
from ..phases.endpoints import EndpointsPhase
from ..phases.forms import FormsPhase
from ..phases.dom import DomXSSPhase
from ..runtime.logging_setup import setupLogging

log = logging.getLogger(__name__)

def build_ctx(args) -> AppContext:
    util = DefaultUtil()
    return AppContext(auth=DefaultAuth(util=util),
                      util=util,dete=DefaultDete(),
                      base=DefaultBase(),
                      prob=DefaultProb(),
                      repo=DefaultRepo(),
                      fuzz=DefaultFuzz(),
                      craw=DefaultCraw(),
                      cfg= get_cfg(),args=args)

def applyOverrides(cfg, args):
    """
        Fold CLI overrides into the shared config before any session is built.
        Mutates cfg in place so every module that already holds a reference sees it.
    """
    rate = cfg.setdefault("rate", {})

    if getattr(args, "rate_limit", None) is not None:
        rate["min_interval_seconds"] = args.rate_limit
    if getattr(args, "max_rps", None) is not None:
        rate["max_rps"] = args.max_rps
    if getattr(args, "retries", None) is not None:
        rate["retries"] = args.retries
    if getattr(args, "retry_backoff", None) is not None:
        rate["retry_backoff_seconds"] = args.retry_backoff

    if getattr(args, "max_workers", None):
        cfg["concurrency"]["max_workers"] = int(args.max_workers)
    if getattr(args, "timeout", None) is not None:
        # Every non-timing request honours --timeout: fuzzing, baselines and the
        # crawler. Blind-SQLi timing probes keep their own (longer) ceiling but
        # never less than --timeout.
        cfg["http"]["timeout_get_seconds"] = args.timeout
        cfg["http"]["timeout_post_seconds"] = args.timeout
        cfg["http"]["crawl_get"] = args.timeout
        cfg["http"]["crawl_post"] = args.timeout
    if getattr(args, "user_agent", None):
        cfg["http"]["user_agent"] = args.user_agent
    cfg["http"]["user_agent"] = str(cfg["http"].get("user_agent") or "FuzzBucket").replace("{version}", __version__)
    if getattr(args, "proxy", None):
        cfg["http"]["proxy"] = args.proxy
    if getattr(args, "insecure", False):
        cfg["http"]["verify_tls"] = False

    if getattr(args, "fuzz_all_fields", False):
        cfg["fuzz"]["fuzz_all_fields"] = True

    # Payload mutation. Reset every run so a mutated run never bleeds into the
    # next one through the shared (cached) cfg.
    tamper = _split_params(getattr(args, "tamper", None)) or []
    expand = bool(getattr(args, "mutate", False))
    if tamper or expand:
        cfg["mutate"] = {
            "tamper": tamper,
            "expand": expand,
            "cap": int(getattr(args, "mutate_cap", 5000) or 5000),
        }
    else:
        cfg.pop("mutate", None)

    # Login field overrides, honoured by both HTTP and Selenium login
    selOver = {}
    if getattr(args, "login_field", None):
        selOver["username_field"] = args.login_field
    if getattr(args, "password_field", None):
        selOver["password_field"] = args.password_field
    if getattr(args, "submit_name", None):
        selOver["submit_name"] = args.submit_name
    if selOver:
        cfg.setdefault("auth", {}).setdefault("selectors_override", {}).update(selOver)


def parseHeaders(items):
    """
        Parse repeated --header "Key: Value" into a dict
    """
    out = {}
    for raw in (items or []):
        if ":" not in raw:
            log.warning("Ignoring malformed --header (expected 'Key: Value'): %s", raw)
            continue
        key, _, val = raw.partition(":")
        key = key.strip()
        if key:
            out[key] = val.strip()
    return out


def parseCookies(items):
    """
        Parse repeated --cookie "name=value" into a dict
    """
    out = {}
    for raw in (items or []):
        if "=" not in raw:
            log.warning("Ignoring malformed --cookie (expected 'name=value'): %s", raw)
            continue
        key, _, val = raw.partition("=")
        key = key.strip()
        if key:
            out[key] = val.strip()
    return out


def preflightProxy(appCtx, args):
    """
        Quick reachability check for the proxy so misconfiguration fails loudly
        and early rather than as a wall of per-request errors.
    """
    proxy = appCtx.cfg["http"].get("proxy")
    if not proxy:
        return True

    verify = appCtx.cfg["http"].get("verify_tls", True)
    appCtx.util.status(f"[*] Routing all requests through proxy {proxy}"
                       + ("" if verify else " (TLS verification disabled)"))

    sess = throttle.buildSession()
    try:
        sess.get(args.start_url, timeout=appCtx.cfg["http"]["timeout_get_seconds"])
        return True
    except Exception as e:
        appCtx.util.status(f"[!] Proxy pre-flight to {args.start_url} failed: {e.__class__.__name__}. "
                           "Check the proxy is running and the address is correct"
                           + ("" if not verify else ", or pass --insecure for HTTPS through Burp")
                           + ". Not starting the scan.")
        log.debug("Proxy preflight failed", exc_info=True)
        return False
    finally:
        try:
            sess.close()
        except Exception:
            pass


def printSummary(appCtx, startTime):
    """
        One line run summary so the pacing and request volume are visible
    """
    elapsed = max(0.0, time.monotonic() - startTime)
    snap = throttle.STATS.snapshot()
    rps = (snap["requests"] / elapsed) if elapsed > 0 else 0.0

    appCtx.util.status(
        console.colorize(
            "\n[+] Run summary: %d requests in %.1fs (%.1f req/s), "
            "%d retries, %d throttled (429/503), %d network errors (%d timeouts)"
            % (snap["requests"], elapsed, rps, snap["retries"], snap["throttled"], snap["errors"],
               snap.get("timeouts", 0)),
            "green", "bold")
    )


_CHECK_FLAGS = ("fuzz_paths", "fuzz_params", "xss_params", "xss_forms",
                "xss_stored", "xss_dom", "fuzz_sqli", "fuzz_sqli_b",
                "fuzz_cmdi", "fuzz_ssti", "fuzz_redirect", "fuzz_crlf", "all")


def applyChecks(args):
    """
        Translate --checks tokens into the internal per-check booleans the
        phase builder reads. Front-end only; keeps the pipeline unchanged.
    """
    for name in _CHECK_FLAGS:
        if not hasattr(args, name):
            setattr(args, name, False)

    raw = getattr(args, "checks", None)
    if not raw:
        return

    tokens = [t.strip().lower() for chunk in raw for t in chunk.split(",") if t.strip()]
    unknown = []
    for t in tokens:
        if t == "all":
            args.all = True
        elif t == "sqli":
            args.fuzz_sqli = True
        elif t in ("sqli-blind", "blind"):
            args.fuzz_sqli_b = True
        elif t == "xss":
            args.xss_params = True
            args.xss_forms = True
        elif t in ("xss-stored", "stored"):
            args.xss_stored = True
        elif t in ("xss-dom", "dom"):
            args.xss_dom = True
        elif t == "traversal":
            args.fuzz_paths = True
        elif t in ("traversal-params", "param-traversal"):
            args.fuzz_params = True
        elif t in ("cmdi", "cmd", "command"):
            args.fuzz_cmdi = True
        elif t == "ssti":
            args.fuzz_ssti = True
        elif t in ("redirect", "open-redirect", "openredirect"):
            args.fuzz_redirect = True
        elif t == "crlf":
            args.fuzz_crlf = True
        else:
            unknown.append(t)
    if unknown:
        log.warning("Unknown --checks token(s) ignored: %s", ", ".join(unknown))


def promptPassword(args):
    """
        Prompt for the login password if auth is on and it was not given, so
        client credentials stay out of shell history and the process list.
    """
    if getattr(args, "auth", False) and getattr(args, "username", None) and not getattr(args, "password", None):
        import sys
        if sys.stdin.isatty():
            import getpass
            try:
                args.password = getpass.getpass(f"Password for {args.username}: ")
            except Exception:
                pass


def wordlistDefaults(args):
    """
        Wordlist flags are optional overrides: default to the bundled starter
        lists so a check always has payloads to send.
    """
    if getattr(args, "wordlist", None):
        return
    if not getattr(args, "swordlist", None):
        args.swordlist = "sqli"
    if not getattr(args, "xwordlist", None):
        args.xwordlist = "xss"
    if not getattr(args, "pwordlist", None):
        args.pwordlist = "lfi"


def _split_params(value):
    if not value:
        return None
    out = []
    for chunk in value:
        out.extend(p.strip() for p in chunk.split(",") if p.strip())
    return out or None


def _run_json_target(appCtx, args, spec, onlyParams, wordlistSqli, wordlistXss):
    """
        Fuzz a JSON request body (API target): each scalar leaf is an injection
        point, fuzzed for SQLi and/or reflected XSS per --checks.
    """
    from uuid import uuid4

    checks = set()
    if args.fuzz_sqli or getattr(args, "all", False):
        checks.add("sqli")
    if args.xss_params or args.xss_forms or getattr(args, "all", False):
        checks.add("xss")
    if not checks:
        appCtx.util.status("[-] JSON body target: choose --checks sqli and/or xss.")
        return []

    leaves = targeting.json_leaf_paths(spec.json_body)
    if onlyParams:
        keep = set(onlyParams)
        leaves = [p for p in leaves if targeting.json_path_str(p) in keep]
    if not leaves:
        appCtx.util.status("[-] No JSON leaves to target.")
        return []

    appCtx.util.status(f"[+] Targeting JSON body of {spec.method} {spec.url} ({len(leaves)} leaf value(s))\n")

    fuzzer = appCtx.fuzz.create(
        "json_inject",
        baseUrl=spec.url,
        method=spec.method,
        template=spec.json_body,
        paths=leaves,
        checks=checks,
        sqliWordlist=wordlistSqli,
        xssWordlist=wordlistXss,
        token=f"XSSCanary-{uuid4().hex[:8]}",
        ctx=appCtx,
    )
    results = fuzzer.run() or []
    return appCtx.util.collapse_duplicates(results)


def _run_inject_points(appCtx, args, spec, wordlistSqli, wordlistXss):
    """
        Fuzz --inject-header / --inject-cookie points against the target, with
        the rest of the request intact. Additive to the main target.
    """
    from uuid import uuid4

    injectHeaders = _split_params(getattr(args, "inject_header", None)) or []
    injectCookies = _split_params(getattr(args, "inject_cookie", None)) or []
    if not injectHeaders and not injectCookies:
        return []

    checks = set()
    if args.fuzz_sqli or getattr(args, "all", False):
        checks.add("sqli")
    if args.xss_params or args.xss_forms or getattr(args, "all", False):
        checks.add("xss")
    if not checks:
        appCtx.util.status("[-] --inject-header/--inject-cookie need --checks sqli and/or xss.")
        return []

    params = dict(spec.query_values) or None
    data = None if spec.json_body is not None else (dict(spec.body_values) or None)

    appCtx.util.status(f"[+] Fuzzing injection point(s): "
                       f"{', '.join('header:' + h for h in injectHeaders)}"
                       f"{', ' if injectHeaders and injectCookies else ''}"
                       f"{', '.join('cookie:' + c for c in injectCookies)}\n")

    fuzzer = appCtx.fuzz.create(
        "hc_inject",
        baseUrl=spec.url,
        method=spec.method,
        params=params,
        data=data,
        jsonBody=spec.json_body,
        inject_headers=injectHeaders,
        inject_cookies=injectCookies,
        base_cookies=spec.cookies,
        checks=checks,
        sqliWordlist=wordlistSqli,
        xssWordlist=wordlistXss,
        token=f"XSSCanary-{uuid4().hex[:8]}",
        ctx=appCtx,
    )
    return appCtx.util.collapse_duplicates(fuzzer.run() or [])


def _active_selected(args):
    """
        Which active checks (cmdi/ssti/redirect/crlf) are on, honouring --checks
        all. Returns a set of the detector tokens.
    """
    sel = set()
    allOn = getattr(args, "all", False)
    if getattr(args, "fuzz_cmdi", False) or allOn:
        sel.add("cmdi")
    if getattr(args, "fuzz_ssti", False) or allOn:
        sel.add("ssti")
    if getattr(args, "fuzz_redirect", False) or allOn:
        sel.add("redirect")
    if getattr(args, "fuzz_crlf", False) or allOn:
        sel.add("crlf")
    return sel


def _run_active_on_points(appCtx, selected, points):
    """Run the selected active detectors over a list of injection points."""
    from ..fuzzers.active_checks import run_point
    activeCfg = appCtx.cfg.get("active", {}) or {}
    cmdiTime = bool(activeCfg.get("cmdi_timing_enabled", False))
    cmdiDelay = int(activeCfg.get("cmdi_timing_delay", 5) or 5)
    findings = []
    for point in points:
        baseText = ""
        if "cmdi" in selected or "ssti" in selected:
            base = point.send("1")
            baseText = (getattr(base, "text", "") or "") if base is not None else ""
        hits = run_point(point, selected, baseline_text=baseText,
                         cmdi_time=cmdiTime, cmdi_delay=cmdiDelay)
        runstate.add_findings(hits)
        findings.extend(hits)
    return findings


def _run_oob_on_points(appCtx, args, points):
    """Fire OOB callbacks over a list of injection points and correlate hits."""
    from ..fuzzers import oob
    from ..runtime import throttle
    classes = _split_params(getattr(args, "oob_classes", None))
    pollUrl = getattr(args, "oob_poll", None)
    client = oob.HTTPOOBClient(pollUrl, throttle.buildSession()) if pollUrl else oob.NullOOBClient()
    host = args.oob_host
    appCtx.util.status(f"[+] OOB checks on {len(points)} parameter(s), callbacks to *.{host}"
                       + (f" (polling {pollUrl})" if pollUrl else " (no poll endpoint; check your collaborator)"))
    findings, correlation = oob.run_oob(points, host, client=client, classes=classes)
    runstate.add_findings(findings)
    existing = getattr(args, "_oob_correlation", None) or []
    args._oob_correlation = existing + correlation
    if not findings:
        appCtx.util.status(f"[*] OOB: sent {len(correlation)} callback payload(s); "
                           "no confirmed hits (check your collaborator for the tokens).")
    return findings


def _run_active_checks(appCtx, args, spec, onlyParams):
    """
        Active checks (cmdi/SSTI/open-redirect/CRLF) on a targeted request's
        query and body parameters. Each parameter is an injection point; the rest
        of the request is sent intact.
    """
    selected = _active_selected(args)
    if not selected:
        return []

    points, session = _targeted_injection_points(appCtx, spec, onlyParams)
    if not points:
        return []

    appCtx.util.status(f"[+] Active checks ({', '.join(sorted(selected))}) on "
                       f"{len(points)} parameter(s)\n")
    try:
        findings = _run_active_on_points(appCtx, selected, points)
    finally:
        try:
            session.close()
        except Exception:
            pass
    return appCtx.util.collapse_duplicates(findings)


def _run_active_oob_crawl(appCtx, args, endpoints, base):
    """
        Crawler-mode counterpart: run the active checks and/or OOB over the
        query parameters of every in-scope discovered endpoint.
    """
    selected = _active_selected(args)
    oobHost = getattr(args, "oob_host", None)
    if not selected and not oobHost:
        return []

    from ..runtime import throttle

    scope = getattr(appCtx, "scope", None)
    eps = [e for e in endpoints
           if (scope is None or scope.fuzz_allows_endpoint(urljoin(base, e.get("url", "")), e.get("params")))]

    session = throttle.buildSession()
    out = []
    try:
        points = _crawl_injection_points(appCtx, eps, session, base)
        if not points:
            return []
        if selected:
            appCtx.util.status(f"[+] Active checks ({', '.join(sorted(selected))}) on "
                               f"{len(points)} crawled parameter(s)")
            out += _run_active_on_points(appCtx, selected, points)
        if oobHost:
            out += _run_oob_on_points(appCtx, args, points)
    finally:
        try:
            session.close()
        except Exception:
            pass
    return appCtx.util.collapse_duplicates(out)


def _crawl_injection_points(appCtx, endpoints, session, base=""):
    """
        Build an InjectionPoint per query parameter of each crawled GET endpoint,
        all sharing one session. Other params keep their captured (or '1') value.
    """
    from ..fuzzers.active_checks import InjectionPoint
    cfg = appCtx.cfg
    points = []
    seen = set()

    def make_send(sendUrl, method, baseVals, field):
        def send(value, allow_redirects=True):
            params = dict(baseVals)
            params[field] = value
            try:
                return session.request(method, sendUrl, params=params,
                                       timeout=cfg["http"]["timeout_get_seconds"],
                                       allow_redirects=allow_redirects)
            except Exception:
                log.debug("crawl active send failed for %s", sendUrl, exc_info=True)
                return None
        return send

    for ep in endpoints:
        url = ep.get("url")
        params = ep.get("params") or []
        method = (ep.get("method") or "GET").upper()
        if not url or not params or method != "GET":
            continue
        url = urljoin(base, url)  # crawled URLs may be site-relative
        parsed = urlparse(url)
        baseVals = {k: (v[0] if v else "1") for k, v in parse_qs(parsed.query).items()}
        for p in params:
            baseVals.setdefault(p, "1")
        sendUrl = parsed._replace(query="", fragment="").geturl()
        for field in params:
            key = (sendUrl, field)
            if key in seen:
                continue
            seen.add(key)
            points.append(InjectionPoint(send=make_send(sendUrl, method, baseVals, field),
                                         param=field, method=method, url=url))
    return points


def _targeted_injection_points(appCtx, spec, onlyParams):
    """
        Build an InjectionPoint per query/body parameter of a targeted request,
        on a fresh throttled session (returned so the caller can close it). Each
        point sets one value and sends the rest of the request intact.
    """
    from ..fuzzers.active_checks import InjectionPoint
    from ..runtime import throttle
    from copy import deepcopy
    from .targeting import json_leaf_paths, json_path_str, json_set

    cfg = appCtx.cfg
    only = set(onlyParams or [])
    # A JSON body's injection points are its scalar leaves (user.name,
    # items.0.q), not form fields; a query/form request uses its query and
    # body fields. -p narrows either by name.
    jsonLeaves = []
    queryFields = []
    bodyFields = []
    if spec.json_body is not None:
        jsonLeaves = [p for p in json_leaf_paths(spec.json_body)
                      if not only or json_path_str(p) in only]
    else:
        queryFields = [f for f in spec.query_values.keys() if not only or f in only]
        bodyFields = [f for f in spec.body_values.keys() if not only or f in only]
    if not (jsonLeaves or queryFields or bodyFields):
        return [], None

    session = throttle.buildSession()
    method = (spec.method or "GET").upper()
    # Query params are passed separately, so strip any query already on the URL
    # or requests would send both and the server keeps the untouched copy.
    sendUrl = urlparse(spec.url)._replace(query="", fragment="").geturl()

    def make_send(field, is_query):
        def send(value, allow_redirects=True):
            params = dict(spec.query_values)
            data = dict(spec.body_values)
            if is_query:
                params[field] = value
            else:
                data[field] = value
            kw = {
                "cookies": dict(spec.cookies) or None,
                "timeout": cfg["http"]["timeout_get_seconds"],
                "allow_redirects": allow_redirects,
            }
            if params:
                kw["params"] = params
            if data:
                kw["data"] = data
            try:
                return session.request(method, sendUrl, **kw)
            except Exception:
                log.debug("targeted send failed for %s", sendUrl, exc_info=True)
                return None
        return send

    def make_json_send(path):
        # Send the whole JSON body with just this leaf replaced.
        def send(value, allow_redirects=True):
            body = deepcopy(spec.json_body)
            json_set(body, path, value)
            try:
                return session.request(
                    method, sendUrl, json=body,
                    cookies=dict(spec.cookies) or None,
                    timeout=cfg["http"]["timeout_post_seconds"],
                    allow_redirects=allow_redirects)
            except Exception:
                log.debug("targeted json send failed for %s", sendUrl, exc_info=True)
                return None
        return send

    points = [InjectionPoint(send=make_json_send(p), param=json_path_str(p),
                             method=method, url=spec.url)
              for p in jsonLeaves]
    points += [InjectionPoint(send=make_send(f, True), param=f, method=method, url=spec.url)
               for f in queryFields]
    points += [InjectionPoint(send=make_send(f, False), param=f, method=method, url=spec.url)
               for f in bodyFields]
    return points, session


def _run_oob_checks(appCtx, args, spec, onlyParams):
    """
        Out-of-band checks: fire DNS/HTTP callback payloads at each injection
        point under --oob-host and correlate hits (via --oob-poll, or by writing
        the token map to the report for manual checking).
    """
    host = getattr(args, "oob_host", None)
    if not host:
        return []

    points, session = _targeted_injection_points(appCtx, spec, onlyParams)
    if not points:
        appCtx.util.status("[-] --oob-host needs a target with query/body params.")
        return []

    try:
        findings = _run_oob_on_points(appCtx, args, points)
    finally:
        try:
            session.close()
        except Exception:
            pass
    return appCtx.util.collapse_duplicates(findings)


# Extensions whose responses yield nothing worth mining (binary / styling), so
# we do not fetch them during discovery.
_BINARY_ASSET_EXT = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".bmp",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".css", ".map",
    ".pdf", ".zip", ".gz", ".mp4", ".webm", ".mp3", ".wav", ".avi", ".mov",
)
# The above plus scripts: valid to read for mining, but pointless to fuzz.
_FUZZ_SKIP_EXT = _BINARY_ASSET_EXT + (".js", ".mjs", ".ts")


def _url_ext(url):
    path = urlparse(url).path.lower()
    dot = path.rfind(".")
    slash = path.rfind("/")
    return path[dot:] if dot > slash else ""


def _is_binary_asset(url):
    return _url_ext(url) in _BINARY_ASSET_EXT


def _is_fuzz_skippable_asset(url):
    return _url_ext(url) in _FUZZ_SKIP_EXT


def _run_mining(appCtx, args, endpoints, base):
    """
        Discovery pass: fetch discovered pages and their same-host scripts, mine
        extra params and endpoints out of the HTML/JS, attach them to the
        endpoint set, and flag DOM-XSS source->sink leads. Returns
        (augmented_endpoints, dom_findings).
    """
    from ..core import mining
    from ..core.reporting import Finding
    from ..runtime import throttle

    cfg = appCtx.cfg
    cap_pages = max(1, int(getattr(args, "max_pages", 50) or 50))
    cap_js = 25

    scope = getattr(appCtx, "scope", None)
    session = throttle.buildSession()
    timeout = cfg["http"]["timeout_get_seconds"]
    base_host = urlparse(base).netloc.lower()

    # Reuse the run's auth: a fresh session is not logged in, so an authenticated
    # scan would otherwise mine login pages instead of the real app.
    if getattr(args, "auth", False) and getattr(args, "username", None) and getattr(args, "password", None):
        try:
            ok = appCtx.auth.http_login(session, start_url=base, username=args.username,
                                        password=args.password, login_path=getattr(args, "login_path", None),
                                        selectors=None, headers=None)
            if not ok:
                appCtx.util.status("[!] Mining: login failed; mining the app as an anonymous user")
        except Exception:
            log.debug("mining login failed", exc_info=True)

    def fetch(url):
        try:
            r = session.get(url, timeout=timeout, allow_redirects=True)
            return r.text or ""
        except Exception:
            log.debug("mining fetch failed: %s", url, exc_info=True)
            return ""

    import re as _re
    script_src = _re.compile(r"""(?i)<script\b[^>]+src\s*=\s*["']([^"']+)""")

    page_urls = []
    seen_pages = set()
    for ep in endpoints:
        u = ep.get("url")
        if not u:
            continue
        u = urljoin(base, u)  # endpoint URLs may be site-relative
        if urlparse(u).netloc.lower() != base_host:
            continue
        if _is_binary_asset(u):            # images/fonts/styles yield nothing to mine
            continue
        if scope is not None and not scope.allows_url(u):
            continue
        if u not in seen_pages:
            seen_pages.add(u)
            page_urls.append(u)
    if base not in seen_pages:
        page_urls.insert(0, base)

    mined_eps, leads = set(), []
    # Params are attached only where they were found: a page's own params to
    # that page, a script's params to the pages that load it and to the
    # endpoints the script references. Spraying every mined param onto every
    # endpoint multiplied traffic about tenfold for no extra coverage.
    page_params = {}        # page url (no query) -> params mined for it
    ep_params = {}          # mined endpoint (no query) -> params from the same source
    cap = max(1, int(getattr(args, "mine_cap", 10) or 10))
    js_seen = set()

    def note(text, owner_pages):
        params = mining.mine_params(text, links=False)
        eps = mining.mine_endpoints(text, base=base)
        for page in owner_pages:
            page_params.setdefault(page, set()).update(params)
        for u in eps:
            ep_params.setdefault(u.split("?", 1)[0], set()).update(params)
        return eps

    try:
        for url in page_urls[:cap_pages]:
            html = fetch(url)
            if not html:
                continue
            pageKey = url.split("?", 1)[0]
            mined_eps |= note(html, [pageKey])
            leads += [{**l, "url": url} for l in mining.dom_taint_leads(html)]
            for m in script_src.finditer(html):
                js_url = urljoin(url, m.group(1))
                if urlparse(js_url).netloc.lower() not in ("", base_host):
                    continue
                if scope is not None and not scope.allows_url(js_url):
                    continue
                if js_url in js_seen:
                    continue
                js_seen.add(js_url)
                if len(js_seen) > cap_js:
                    break
                js = fetch(js_url)
                if not js:
                    continue
                mined_eps |= note(js, [pageKey])
                leads += [{**l, "url": js_url} for l in mining.dom_taint_leads(js)]
    finally:
        try:
            session.close()
        except Exception:
            pass

    new_total = 0
    for ep in endpoints:
        absKey = urljoin(base, ep.get("url") or "").split("?", 1)[0]
        have = list(ep.get("params") or [])
        extra = sorted(page_params.get(absKey, set()) - set(have))[:cap]
        if extra:
            ep["params"] = have + extra
            new_total += len(extra)

    existing = {urljoin(base, ep.get("url") or "").split("?", 1)[0] for ep in endpoints}
    added = 0
    for u in sorted(mined_eps):
        bare = u.split("?", 1)[0]
        if _is_fuzz_skippable_asset(bare):   # don't fuzz scripts/styles/images
            continue
        if urlparse(urljoin(base, bare)).netloc.lower() != base_host:
            continue
        if scope is not None and not scope.allows_url(urljoin(base, bare)):
            continue
        q = urlparse(u).query
        qp = [k for k in parse_qs(q, keep_blank_values=True)] if q else []
        extra = sorted(ep_params.get(bare, set()) - set(qp))[:cap]
        allp = list(dict.fromkeys(qp + extra))
        if urljoin(base, bare) not in existing and allp:
            endpoints.append({"url": bare, "method": "GET", "params": allp})
            existing.add(urljoin(base, bare))
            added += 1
            new_total += len(extra)

    findings = []
    for lead in leads:
        f = Finding(type="dom_taint", url=lead.get("url", base), method="GET",
                    param=None, payload=None,
                    indicator="%s -> %s" % (lead["source"], lead["sink"]),
                    status_code=None, count=1, payload_samples=[],
                    response_snippet=lead.get("snippet", ""), confidence="tentative")
        findings.append(f)

    appCtx.util.status(f"[+] Mining: {new_total} param(s) attached where they were found, "
                       f"{added} new endpoint(s) added ({len(mined_eps)} seen), "
                       f"{len(findings)} DOM-XSS lead(s)")
    return endpoints, findings


def _write_oob_correlation(args, outFolder):
    """
        Write the OOB token->injection-point map to the report folder so the
        operator can match collaborator hits to the exact payload by hand.
    """
    corr = getattr(args, "_oob_correlation", None)
    if not corr:
        return
    import json
    from pathlib import Path
    path = Path(outFolder) / "oob_correlation.jsonl"
    with open(path, "w", encoding="utf-8") as f:
        for rec in corr:
            f.write(json.dumps(rec) + "\n")


def _reportCrawl(appCtx, args, endpoints, forms):
    """
        One-line crawl summary by default; the full endpoint/form dump only
        under -v so the console is not drowned in it.
    """
    if getattr(args, "verbose", False):
        appCtx.repo.crawler_print(endpoints, forms)
    else:
        appCtx.util.status(f"[+] Crawled {len(endpoints or [])} endpoint(s) and {len(forms or [])} form(s) "
                           "(use -v for the full list)")


def _build_phases(args, wlPathsParams, wlXss, wlSqli):
    """
        The ordered phase list for a run (shared by crawl and targeted modes)
    """
    phases = []

    if getattr(args, "all", False):
        phases.append(FormsPhase(run_xss_forms=False, run_xss_stored=False, run_sqli=False, run_sqli_b=True, wordlistXss=wlXss, wordlistSqli=wlSqli))
        phases.append(FormsPhase(run_xss_forms=False, run_xss_stored=False, run_sqli=True, run_sqli_b=False, wordlistXss=wlXss, wordlistSqli=wlSqli))
        # Blind SQLi on crawled GET endpoints (targeted mode covers these via a
        # synthetic form, so only wire it when crawling to avoid double probes).
        phases.append(EndpointsPhase(run_paths=False, run_params=False, run_xss_params=False, run_sqli=True,
                                     run_sqli_b=getattr(args, "use_crawler", False),
                                     wordlistPathsParams=wlPathsParams, wordlistXss=wlXss, wordlistSqli=wlSqli))
        phases.append(EndpointsPhase(run_paths=False, run_params=False, run_xss_params=True, wordlistPathsParams=wlPathsParams, wordlistXss=wlXss))
        phases.append(FormsPhase(run_xss_forms=True, run_xss_stored=False, run_sqli=False, run_sqli_b=False, wordlistXss=wlXss, wordlistSqli=wlSqli))
        phases.append(DomXSSPhase())
        phases.append(FormsPhase(run_xss_forms=False, run_xss_stored=True, run_sqli=False, run_sqli_b=False, wordlistXss=wlXss, wordlistSqli=wlSqli))
        phases.append(EndpointsPhase(run_paths=True, run_params=False, run_xss_params=False, wordlistPathsParams=wlPathsParams, wordlistXss=wlXss))
        phases.append(EndpointsPhase(run_paths=False, run_params=True, run_xss_params=False, wordlistPathsParams=wlPathsParams, wordlistXss=wlXss))
        return phases

    # Blind SQLi on GET URL params is only needed when crawling: targeted mode
    # already builds a synthetic form from the query string, which the Forms
    # phase fuzzes blind, so wiring it here too would double the (slow) timing
    # probes. In crawl mode the GET endpoints never reach the blind fuzzer
    # otherwise, so this is the only path that time-tests them.
    endpointBlind = args.fuzz_sqli_b and getattr(args, "use_crawler", False)

    if args.fuzz_paths or args.fuzz_params or args.xss_params or args.fuzz_sqli or endpointBlind:
        phases.append(EndpointsPhase(
            run_paths=args.fuzz_paths, run_params=args.fuzz_params, run_xss_params=args.xss_params,
            run_sqli=args.fuzz_sqli, run_sqli_b=endpointBlind,
            wordlistPathsParams=wlPathsParams, wordlistXss=wlXss, wordlistSqli=wlSqli))

    if args.xss_forms or args.xss_stored or args.fuzz_sqli or args.fuzz_sqli_b:
        phases.append(FormsPhase(
            run_xss_forms=args.xss_forms, run_xss_stored=args.xss_stored,
            run_sqli=args.fuzz_sqli, run_sqli_b=args.fuzz_sqli_b,
            wordlistXss=wlXss, wordlistSqli=wlSqli))

    if args.xss_dom:
        phases.append(DomXSSPhase())

    return phases


def run_phases(appCtx, args, endpoints, forms, rawForms, base, wordlists):
    """
        Filter forms, build the phase context and run the selected phases.
        Shared by the crawler path and the no-crawl targeted path so both get
        the same fuzzers, dedup, progress bar, proxy and throttle.
    """
    wlPathsParams, wlXss, wlSqli = wordlists

    scope = getattr(appCtx, "scope", None)
    if scope is not None:
        nE, nF = len(endpoints), len(forms)
        endpoints = [e for e in endpoints if scope.fuzz_allows_endpoint(urljoin(base, e.get("url", "")), e.get("params"))]
        forms = [f for f in forms if scope.fuzz_allows_form(f)]
        if len(endpoints) != nE or len(forms) != nF:
            appCtx.util.status(
                f"[*] Scope: fuzzing {len(endpoints)}/{nE} endpoint(s) and {len(forms)}/{nF} form(s); "
                "the rest are out of scope or on the safety denylist (logout/delete/reset/password/...). "
                "Use --allow to re-permit, --scope to narrow.")

    # Submit buttons are sent with their own value, never fuzzed (fuzzing a
    # button only produces noise and false positives)
    for f in forms:
        subs = set(f.get("submitFields") or [])
        if subs and not f.get("fuzz_only"):
            keep = [x for x in f.get("formFields", []) if x not in subs and appCtx.util.is_fuzzable_field(x)]
            if keep:
                f["fuzz_only"] = keep

    filteredForms = [
        f for f in forms
        if any(appCtx.util.is_fuzzable_field(field) for field in f.get("formFields", []))
    ]

    # Warn when a selected check has nothing to test, instead of a silent clean result
    endpointChecks = args.fuzz_paths or args.fuzz_params or args.xss_params or args.fuzz_sqli or getattr(args, "all", False)
    formChecks = args.xss_forms or args.xss_stored or args.fuzz_sqli or args.fuzz_sqli_b or getattr(args, "all", False)
    if endpointChecks and not endpoints:
        appCtx.util.status("[!] Endpoint checks selected but no in-scope URL parameters were found to test.")
    if formChecks and not filteredForms:
        appCtx.util.status("[!] Form checks selected but no in-scope, fuzzable forms were found to test.")

    if not endpoints and not forms:
        appCtx.util.status("[-] No endpoints or forms to fuzz.")
        if not (args.xss_forms or args.xss_stored or args.xss_dom or args.fuzz_sqli or getattr(args, "all", False)):
            return []

    phaseCtx = PhaseContext(
        args=args, cfg=appCtx.cfg, endpoints=endpoints, forms=filteredForms,
        rawForms=rawForms, baseUrl=base, shared={}, log=log, runtime=appCtx,
    )

    phases = _build_phases(args, wlPathsParams, wlXss, wlSqli)
    if not phases:
        appCtx.util.status("[-] No phases selected to run")
        return []

    allVulnerabilities = []
    for phase in phases:
        try:
            phase.prepare(phaseCtx)
            out = phase.run(phaseCtx) or []
        except Exception as e:
            appCtx.util.status(f"[!] Phase '{getattr(phase, 'name', '?')}' crashed: "
                               f"{e.__class__.__name__}: {e} (run with --log for the traceback)")
            runstate.problem(f"phase '{getattr(phase, 'name', '?')}' crashed ({e.__class__.__name__})")
            log.debug("Phase failed", exc_info=True)
            out = []
        finally:
            try:
                phase.teardown(phaseCtx)
            except Exception:
                log.debug("Phase teardown failed", exc_info=True)
        if out:
            allVulnerabilities.extend(out)

    return appCtx.util.collapse_duplicates(allVulnerabilities)


def run(args):
    appCtx = build_ctx(args)
    cfg = appCtx.cfg
    runstate.reset()

    applyChecks(args)
    promptPassword(args)
    wordlistDefaults(args)

    # A bad pattern must stop the run before any traffic: dropping it would
    # silently widen (--scope) or loosen (--exclude) what gets touched.
    try:
        appCtx.scope = Scope(
            scope=getattr(args, "scope", None),
            exclude=getattr(args, "exclude", None),
            allow=getattr(args, "allow", None),
            safe=getattr(args, "safe", False),
        )
    except ScopeError as e:
        appCtx.util.status(f"[!] {e}. Not starting the scan.")
        return 2

    # CLI overrides and the shared request throttle must be set before any
    # session is created by a crawler or fuzzer.
    applyOverrides(cfg, args)

    # A raw request file (-r) seeds the target plus its headers and cookies.
    # CLI --header/--cookie win over the file's values.
    headers = parseHeaders(getattr(args, "header", None))
    cookies = parseCookies(getattr(args, "cookie", None))
    args._reqspec = None
    if getattr(args, "request", None):
        try:
            with open(args.request, "r", encoding="utf-8", errors="ignore") as f:
                args._reqspec = targeting.parse_raw_request(
                    f.read(), default_scheme=("https" if getattr(args, "ssl", False) else "http"))
            headers = {**args._reqspec.headers, **headers}
            cookies = {**args._reqspec.cookies, **cookies}
            if not args.start_url:
                args.start_url = args._reqspec.url
        except Exception as e:
            appCtx.util.status(f"[!] Failed to read request file {args.request}: {e}")
            return 2

    throttle.configure(cfg, headers=headers, cookies=cookies)
    report.set_redaction(not getattr(args, "no_redact", False))

    console.configure(
        color=False if getattr(args, "no_color", False) else None,
        progress=False if getattr(args, "no_progress", False) else None,
        banner=not getattr(args, "no_banner", False),
        verbose=getattr(args, "verbose", False),
    )
    console.printBanner(__version__)

    # Detect and recover a dropped authenticated session during fuzzing
    session_guard.configure(args)

    # Report folder + per-request audit log
    outFolder = None
    if getattr(args, "out", None):
        try:
            outFolder = report.output_dir(args.out, args.start_url)
            throttle.set_audit_log(str(outFolder / "requests.jsonl"))
            appCtx.util.status(f"[*] Writing report to {outFolder}")
        except Exception as e:
            appCtx.util.status(f"[!] Could not create report folder under {args.out}: {e}")
            outFolder = None

    if args.log:
        setupLogging(
            level=args.log_level,
            logFile=args.log_file,
            toConsole=args.log_console,
            jsonMode=args.log_json,
            maxBytes=6_500_000,
            backUpCount=3)

    appCtx.util.status("Starting run")
    if not preflightProxy(appCtx, args):
        throttle.set_audit_log(None)
        return 2

    _write_notices(appCtx, args)

    mut = cfg.get("mutate")
    if mut:
        bits = []
        if mut.get("expand"):
            bits.append("expand")
        if mut.get("tamper"):
            bits.append("tamper=" + ",".join(mut["tamper"]))
        appCtx.util.status(f"[*] Payload mutation on ({'; '.join(bits)}), "
                           f"capped at {mut.get('cap')} per wordlist")

    startTime = time.monotonic()
    findings = None
    status = 0
    interrupted = False
    try:
        findings = _dispatch(args, appCtx)
    except KeyboardInterrupt:
        interrupted = True
        status = 130
        appCtx.util.status("\n[!] Interrupted by user, stopping and summarising partial results...")
        findings = appCtx.util.collapse_duplicates(runstate.findings())
    except FileNotFoundError as e:
        log.debug("Run failed", exc_info=True)
        appCtx.util.status(f"[!] {e}")
        runstate.problem(str(e))
        findings = appCtx.util.collapse_duplicates(runstate.findings()) or None
    except Exception as e:
        log.debug("Run failed", exc_info=True)
        appCtx.util.status(f"[!] Run failed with an unexpected error: {e.__class__.__name__}: {e} "
                           "(use --log for the traceback)")
        runstate.problem(f"unexpected error ({e.__class__.__name__})")
        findings = appCtx.util.collapse_duplicates(runstate.findings()) or None
    finally:
        printSummary(appCtx, startTime)
        throttle.set_audit_log(None)

    # A scan that never got a response from the target is not a clean scan
    snap = throttle.STATS.snapshot()
    if not interrupted and snap["requests"] == 0 and snap["errors"] > 0:
        runstate.problem("no response was received from the target (unreachable, DNS failure, "
                         "timeouts or a broken proxy)")

    # A lost, unrecoverable session means results are unreliable
    if session_guard.is_dead():
        runstate.problem("the authenticated session was lost and could not be restored")

    problems = runstate.problems()
    for why in problems:
        appCtx.util.status(f"[!] Scan incomplete: {why}")
    if problems and status == 0:
        status = 2

    # Central reporting for any fuzzing run (findings is None for crawler-only)
    if findings is not None:
        findings = appCtx.util.collapse_duplicates(findings)
        report.print_findings_table(findings, show_tentative=getattr(args, "report_all", False))
        if outFolder is not None:
            try:
                stats = throttle.STATS.snapshot()
                if interrupted:
                    stats["interrupted"] = True
                if problems:
                    stats["incomplete"] = problems
                report.write_reports(outFolder, args.start_url, findings, stats=stats)
                _write_oob_correlation(args, outFolder)
                appCtx.util.status(f"[+] Report written to {outFolder}")
            except Exception as e:
                appCtx.util.status(f"[!] Failed to write report: {e}")
        if status == 0:
            status = report.exit_code(findings)

    return status


def _target_allowed(appCtx, url):
    scope = getattr(appCtx, "scope", None)
    if scope is None or scope.allows_url(url):
        return True
    appCtx.util.status(f"[!] Target {url} is out of --scope or on the safety denylist "
                       "(logout/delete/reset/password/...); nothing was sent. "
                       "Use --allow to re-permit it if it is in scope for this engagement.")
    runstate.problem("the target is out of --scope or on the safety denylist, so nothing was tested")
    return False


def _write_notices(appCtx, args):
    """
        One-off notices about checks that change target state, so an operator
        never mistakes a run for read-only.
    """
    if getattr(args, "xss_stored", False) or getattr(args, "all", False):
        appCtx.util.status("[*] Note: stored-XSS testing (xss-stored, part of 'all') submits payloads "
                           "that persist in the target (comments, profiles...). Leave it out of "
                           "--checks for a read-only scan.")
    if getattr(args, "use_crawler", False) and not getattr(args, "safe", False):
        appCtx.util.status("[*] Note: the crawler submits same-site POST forms (never ones with password "
                           "fields or denylisted names) to find pages behind them. Use --safe to stop that.")


def _dispatch(args, appCtx):

    if args.wordlist:
        args.wordlist = appCtx.util.sort_wordlist(args.wordlist)

    # Specific wordlists
    pWordlist = appCtx.util.sort_wordlist(args.pwordlist) if args.pwordlist else None
    xWordlist = appCtx.util.sort_wordlist(args.xwordlist) if args.xwordlist else None
    sWordlist = appCtx.util.sort_wordlist(args.swordlist) if args.swordlist else None

    # Checks if wordlist given or falls back to base
    wordlistPathsParams = pWordlist or args.wordlist
    wordlistXss = xWordlist or args.wordlist
    wordlistSqli = sWordlist or args.wordlist

    # If no fuzzer selected run crawler on its own
    if (not args.fuzz_paths
            and not args.fuzz_params
            and not args.xss_params
            and not args.xss_forms
            and not args.xss_stored
            and not args.xss_dom
            and not args.fuzz_sqli
            and not args.fuzz_sqli_b
            and not getattr(args, "fuzz_cmdi", False)
            and not getattr(args, "fuzz_ssti", False)
            and not getattr(args, "fuzz_redirect", False)
            and not getattr(args, "fuzz_crlf", False)
            and not getattr(args, "oob_host", None)
            and not getattr(args, "inject_header", None)
            and not getattr(args, "inject_cookie", None)
            and not getattr(args, "all", False)):

        crawler = appCtx.craw.create(
            kind=args.crawler_mode,
            maxPages=args.max_pages,
            rateLimit=args.rate_limit,
            headless= not args.no_headless,
            auth= args.auth,
            loginUsername = args.username,
            loginPassword = args.password,
            loginPath = args.login_path,
            ctx=appCtx
        )


        endpoints, forms = crawler.run(args.start_url)
        _reportCrawl(appCtx, args, endpoints, forms)
        return None

    if args.use_crawler:

        appCtx.util.status("\n[+] Using crawler to discover endpoints and forms...")

        crawler = appCtx.craw.create(
            kind= args.crawler_mode,
            maxPages= args.max_pages,
            rateLimit= args.rate_limit,
            headless=not args.no_headless,
            auth=args.auth,
            loginUsername=args.username,
            loginPassword=args.password,
            loginPath=args.login_path,
            ctx=appCtx
        )
        endpoints, forms = crawler.run(args.start_url)
        _reportCrawl(appCtx, args, endpoints, forms)

        # Derive base url for relative links
        parsed = urlparse(args.start_url)
        base = f"{parsed.scheme}://{parsed.netloc}"

        mineFindings = []
        if getattr(args, "mine", False):
            endpoints, mineFindings = _run_mining(appCtx, args, endpoints, base)

        appCtx.util.status(f"[+] Beginning fuzzing... \n")

        main = run_phases(appCtx, args, endpoints, forms, forms[:], base,
                          (wordlistPathsParams, wordlistXss, wordlistSqli))

        # Active checks and OOB over the crawled endpoints (targeted mode runs
        # these on the single target; here they cover the whole crawl).
        activeOob = _run_active_oob_crawl(appCtx, args, endpoints, base)

        return (main or []) + mineFindings + activeOob

    # No crawler. If the URL carries an explicit FUZZ marker, use the legacy
    # single-point mode below; otherwise aim at the target's own params/body.
    if getattr(args, "mine", False):
        appCtx.util.status("[!] --mine needs --use-crawler to have pages to mine; ignoring --mine")

    hasFuzz = bool(args.start_url) and "FUZZ" in args.start_url

    if not hasFuzz:
        spec = getattr(args, "_reqspec", None) or targeting.spec_from_args(args)
        onlyParams = _split_params(getattr(args, "param", None))

        try:
            targeting.check_method(spec)
        except ValueError as e:
            appCtx.util.status(f"[!] {e}. Not starting the scan.")
            runstate.problem(str(e))
            return []

        # One gate for every targeted check (endpoint/form phases, active
        # checks, OOB, header/cookie and JSON injection): nothing is sent to a
        # target that --scope excludes or the safety denylist blocks.
        if not _target_allowed(appCtx, spec.url):
            return []

        # Header/cookie injection points are additive to the main target
        extra = _run_inject_points(appCtx, args, spec, wordlistSqli, wordlistXss)

        # Active checks (cmdi/SSTI/open-redirect/CRLF) on query/body params
        active = _run_active_checks(appCtx, args, spec, onlyParams)

        # Out-of-band checks (--oob-host), additive to the main target
        oob = _run_oob_checks(appCtx, args, spec, onlyParams)

        # JSON body target (API): fuzz the JSON leaves, not form fields
        if spec.json_body is not None:
            main = _run_json_target(appCtx, args, spec, onlyParams, wordlistSqli, wordlistXss)
            return (main or []) + extra + active + oob

        endpoints, forms, base = targeting.build_targets(spec, onlyParams=onlyParams)

        if not endpoints and not forms:
            if extra or active or oob:
                return extra + active + oob
            appCtx.util.status("[-] No parameters to target. Provide a URL with a query string, "
                               "--data, or -r a request file (or put FUZZ in the URL for a single marker).")
            return []

        appCtx.util.status(f"[+] Targeting {spec.method} {spec.url}\n")
        main = run_phases(appCtx, args, endpoints, forms, forms[:], base,
                          (wordlistPathsParams, wordlistXss, wordlistSqli))
        return (main or []) + extra + active + oob

    # Legacy single-URL FUZZ marker mode
    if not _target_allowed(appCtx, args.start_url.replace("FUZZ", "")):
        return []
    unsupported = [name for name, on in (
        ("--fuzz-sqli", args.fuzz_sqli), ("--fuzz-sqli-b", args.fuzz_sqli_b),
        ("--xss-forms", args.xss_forms), ("--xss-stored", args.xss_stored), ("--xss-dom", args.xss_dom),
    ) if on]
    if unsupported:
        appCtx.util.status(
            f"[!] {', '.join(unsupported)} do not work with a FUZZ marker in the URL. "
            "Drop FUZZ to aim at the params/body directly, or add --use-crawler.")

    if args.xss_params:

        fuzzer = appCtx.fuzz.create(
            "xss_param",
            baseUrl=args.start_url,
            wordlistPath=wordlistXss,
            session=None,
            auth=args.auth,
            loginUsername=args.username,
            loginPassword=args.password,
            loginPath=args.login_path,
            ctx=appCtx
        )

        results = fuzzer.run()
        return appCtx.util.collapse_duplicates(results)

    results = []

    if args.fuzz_paths:
        fuzzer = appCtx.fuzz.create(
            "path",
            baseUrl=args.start_url,
            wordlistPath=wordlistPathsParams,
            session=None,
            loginUsername=args.username,
            loginPassword=args.password,
            loginPath=args.login_path,
            auth=args.auth,
            ctx = appCtx
        )

        for p in appCtx.util.get_parents(urlparse(args.start_url).path):
            res = fuzzer.run(path=p) or []
            results.extend(res)

        interesting200 = getattr(fuzzer, "interesting200", None)
        if interesting200:
            results.extend(interesting200)
        interesting = getattr(fuzzer, "interesting", None)
        if interesting:
            results.extend(interesting)

    if args.fuzz_params:
        fuzzer = appCtx.fuzz.create(
            "param",
            baseUrl=args.start_url,
            wordlistPath=wordlistPathsParams,
            session=None,
            auth=args.auth,
            loginUsername=args.username,
            loginPassword=args.password,
            loginPath=args.login_path,
            ctx=appCtx
        )
        res = fuzzer.run() or []
        results.extend(res)

    return appCtx.util.collapse_duplicates(results)
