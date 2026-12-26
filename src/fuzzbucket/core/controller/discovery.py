"""
    Parameter/endpoint mining (--mine) over crawled pages and scripts.
"""
import logging
from urllib.parse import parse_qs, urljoin, urlparse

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


def _url_ext(url):
    path = urlparse(url).path.lower()
    dot = path.rfind(".")
    slash = path.rfind("/")
    return path[dot:] if dot > slash else ""


def _is_binary_asset(url):
    return _url_ext(url) in _BINARY_ASSET_EXT


def _is_fuzz_skippable_asset(url):
    return _url_ext(url) in _FUZZ_SKIP_EXT


def run_mining(app_ctx, args, endpoints, base):
    """
        Discovery pass: fetch discovered pages and their same-host scripts, mine
        extra params and endpoints out of the HTML/JS, attach them to the
        endpoint set, and flag DOM-XSS source->sink leads. Returns
        (augmented_endpoints, dom_findings).
    """
    from ...runtime import throttle
    from .. import mining
    from ..reporting import Finding

    cfg = app_ctx.cfg
    cap_pages = max(1, int(getattr(args, "max_pages", 50) or 50))
    cap_js = 25

    scope = getattr(app_ctx, "scope", None)
    session = throttle.build_session()
    timeout = cfg["http"]["timeout_get_seconds"]
    base_host = urlparse(base).netloc.lower()

    # Reuse the run's auth: a fresh session is not logged in, so an authenticated
    # scan would otherwise mine login pages instead of the real app.
    if getattr(args, "auth", False) and getattr(args, "username", None) and getattr(args, "password", None):
        try:
            ok = app_ctx.auth.http_login(session, start_url=base, username=args.username,
                                        password=args.password, login_path=getattr(args, "login_path", None),
                                        selectors=None, headers=None)
            if not ok:
                app_ctx.util.status("[!] Mining: login failed; mining the app as an anonymous user")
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
    if base not in seen_pages and (scope is None or scope.allows_url(base)):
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
            page_key = url.split("?", 1)[0]
            mined_eps |= note(html, [page_key])
            leads += [{**lead, "url": url} for lead in mining.dom_taint_leads(html)]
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
                mined_eps |= note(js, [page_key])
                leads += [{**lead, "url": js_url} for lead in mining.dom_taint_leads(js)]
    finally:
        try:
            session.close()
        except Exception:
            pass

    new_total = 0
    for ep in endpoints:
        abs_key = urljoin(base, ep.get("url") or "").split("?", 1)[0]
        have = list(ep.get("params") or [])
        extra = sorted(page_params.get(abs_key, set()) - set(have))[:cap]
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
            endpoints.append({"url": bare, "method": "GET", "params": allp,
                              "values": {k: v[0] for k, v in parse_qs(q, keep_blank_values=True).items()}})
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

    app_ctx.util.status(f"[+] Mining: {new_total} param(s) attached where they were found, "
                       f"{added} new endpoint(s) added ({len(mined_eps)} seen), "
                       f"{len(findings)} DOM-XSS lead(s)")
    return endpoints, findings
