"""
    Targeted mode (one URL, -r request or --data): JSON bodies, header and
    cookie injection, and the active/OOB checks on the target's own fields.
"""
import logging
from urllib.parse import urlparse

from ...runtime import engine, runstate, session_guard, throttle
from .. import targeting
from ..baseline import no_baseline
from ..report import build_evidence
from .active import (
    active_selected,
    guard_points,
    open_session,
    run_active_on_points,
    run_oob_on_points,
)
from .options import split_params

log = logging.getLogger(__name__)

def run_json_target(app_ctx, args, spec, only_params, wordlist_sqli, wordlist_xss):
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

    # Checks with no JSON version: never let them pass for tested
    missing = [token for token, attr in (("sqli-blind", "fuzz_sqli_b"), ("xss-stored", "xss_stored"),
                                         ("xss-dom", "xss_dom"), ("traversal", "fuzz_paths"),
                                         ("traversal-params", "fuzz_params"))
               if getattr(args, attr, False) or getattr(args, "all", False)]
    if missing and runstate.once("json-checks"):
        app_ctx.util.status(f"[!] JSON body target: {', '.join(missing)} cannot test a JSON body and did not run on it.")
        # Named outright they were asked for, --checks all takes what applies
        if not getattr(args, "all", False):
            runstate.problem(f"{', '.join(missing)} cannot test a JSON body, so nothing was checked for it there")
    if not checks:
        app_ctx.util.status("[-] JSON body target: choose --checks sqli and/or xss.")
        return []

    leaves = targeting.json_leaf_paths(spec.json_body)
    if only_params:
        keep = set(only_params)
        leaves = [p for p in leaves if targeting.json_path_str(p) in keep]
    if not leaves:
        app_ctx.util.status("[-] No JSON leaves to target.")
        if not only_params:
            runstate.problem("the JSON body has no value to fuzz, so it was not tested")
        return []

    # Logged in before the baseline: a baseline of the login page would make
    # every logged-in answer look like a SQL injection.
    session = open_session(app_ctx, args, spec.url)
    if session is None:
        return []

    app_ctx.util.status(f"[+] Targeting JSON body of {spec.method} {spec.url} ({len(leaves)} leaf value(s))\n")

    fuzzer = app_ctx.fuzz.create(
        "json_inject",
        base_url=spec.url,
        method=spec.method,
        template=spec.json_body,
        paths=leaves,
        checks=checks,
        sqli_wordlist=wordlist_sqli,
        xss_wordlist=wordlist_xss,
        token=f"XSSCanary-{uuid4().hex[:8]}",
        session=session,
        ctx=app_ctx,
    )
    try:
        results = fuzzer.run() or []
    finally:
        session.close()
    return app_ctx.util.collapse_duplicates(results)


def run_inject_points(app_ctx, args, spec, wordlist_sqli, wordlist_xss):
    """
        Fuzz --inject-header / --inject-cookie points against the target, with
        the rest of the request intact. Additive to the main target.
    """
    from uuid import uuid4

    inject_headers = split_params(getattr(args, "inject_header", None)) or []
    inject_cookies = split_params(getattr(args, "inject_cookie", None)) or []
    if not inject_headers and not inject_cookies:
        return []

    checks = set()
    if args.fuzz_sqli or getattr(args, "all", False):
        checks.add("sqli")
    if args.xss_params or args.xss_forms or getattr(args, "all", False):
        checks.add("xss")
    if not checks:
        app_ctx.util.status("[-] --inject-header/--inject-cookie need --checks sqli and/or xss.")
        return []

    session = open_session(app_ctx, args, spec.url)
    if session is None:
        return []

    params = dict(spec.query_values) or None
    data = None if spec.json_body is not None else (dict(spec.body_values) or None)

    app_ctx.util.status(f"[+] Fuzzing injection point(s): "
                       f"{', '.join('header:' + h for h in inject_headers)}"
                       f"{', ' if inject_headers and inject_cookies else ''}"
                       f"{', '.join('cookie:' + c for c in inject_cookies)}\n")

    fuzzer = app_ctx.fuzz.create(
        "hc_inject",
        base_url=spec.url,
        method=spec.method,
        params=params,
        data=data,
        json_body=spec.json_body,
        inject_headers=inject_headers,
        inject_cookies=inject_cookies,
        base_cookies=_request_cookies(spec, session),
        checks=checks,
        sqli_wordlist=wordlist_sqli,
        xss_wordlist=wordlist_xss,
        token=f"XSSCanary-{uuid4().hex[:8]}",
        session=session,
        ctx=app_ctx,
    )
    try:
        results = fuzzer.run() or []
    finally:
        session.close()
    return app_ctx.util.collapse_duplicates(results)


def run_active_checks(app_ctx, args, spec, only_params):
    """
        Active checks (cmdi/SSTI/open-redirect/CRLF) on a targeted request's
        query and body parameters. Each parameter is an injection point; the rest
        of the request is sent intact.
    """
    selected = active_selected(args)
    if not selected:
        return []

    points, session = _targeted_injection_points(app_ctx, args, spec, only_params)
    if not points:
        return []

    app_ctx.util.status(f"[+] Active checks ({', '.join(sorted(selected))}) on "
                       f"{len(points)} parameter(s)\n")
    try:
        findings = run_active_on_points(app_ctx, selected, points)
    finally:
        session.close()
    return app_ctx.util.collapse_duplicates(findings)


def _request_cookies(spec, session):
    """
        The request's own cookies, minus any the session already holds. Those
        include every -r cookie, and after a login the target's fresh value:
        sending the captured one next to it would log the request out again.
    """
    held = {c.name for c in session.cookies}
    return {k: v for k, v in spec.cookies.items() if k not in held} or None


def _targeted_injection_points(app_ctx, args, spec, only_params, query_only=False):
    """
        Build an InjectionPoint per query/body parameter of a targeted request,
        on a fresh session, logged in under --auth (returned so the caller can
        close it). Each point sets one value and sends the rest of the request
        intact. query_only leaves the body fields out. No points come back if
        the login failed.
    """
    from copy import deepcopy

    from ...fuzzers.active_checks import InjectionPoint
    from ..targeting import json_leaf_paths, json_path_str, json_set

    cfg = app_ctx.cfg
    only = set(only_params or [])
    # Query fields, plus the body: a JSON body's injection points are its scalar
    # leaves (user.name, items.0.q), not form fields. -p narrows any by name.
    json_leaves = []
    body_fields = []
    query_fields = [f for f in spec.query_values.keys() if not only or f in only]
    if spec.json_body is not None and not query_only:
        json_leaves = [p for p in json_leaf_paths(spec.json_body)
                      if not only or json_path_str(p) in only]
    elif not query_only:
        body_fields = [f for f in spec.body_values.keys() if not only or f in only]
    if not (json_leaves or query_fields or body_fields):
        return [], None

    session = open_session(app_ctx, args, spec.url)
    if session is None:
        return [], None
    method = (spec.method or "GET").upper()
    # Query params are passed separately, so strip any query already on the URL
    # or requests would send both and the server keeps the untouched copy.
    send_url = urlparse(spec.url)._replace(query="", fragment="").geturl()

    def make_send(field, is_query):
        def send(value, allow_redirects=True):
            params = dict(spec.query_values)
            data = {} if spec.json_body is not None else dict(spec.body_values)
            if is_query:
                params[field] = value
            else:
                data[field] = value
            kw = {
                "cookies": _request_cookies(spec, session),
                "timeout": cfg["http"]["timeout_get_seconds"],
                "allow_redirects": allow_redirects,
                "csrf_skip": [] if is_query else [field],
            }
            if params:
                kw["params"] = params
            if data:
                kw["data"] = data
            if spec.json_body is not None:
                kw["json"] = spec.json_body
            try:
                return session.request(method, send_url, **kw)
            except throttle.SEND_ERRORS:
                log.debug("targeted send failed for %s", send_url, exc_info=True)
                return None
        return send

    def make_json_send(path):
        # Send the whole JSON body with just this leaf replaced.
        def send(value, allow_redirects=True):
            body = deepcopy(spec.json_body)
            json_set(body, path, value)
            try:
                return session.request(
                    method, send_url, json=body, params=spec.query_values or None,
                    cookies=_request_cookies(spec, session),
                    timeout=cfg["http"]["timeout_post_seconds"],
                    allow_redirects=allow_redirects)
            except throttle.SEND_ERRORS:
                log.debug("targeted json send failed for %s", send_url, exc_info=True)
                return None
        return send

    points = [InjectionPoint(send=make_json_send(p), param=json_path_str(p),
                             method=method, url=spec.url)
              for p in json_leaves]
    points += [InjectionPoint(send=make_send(f, True), param=f, method=method, url=spec.url)
               for f in query_fields]
    points += [InjectionPoint(send=make_send(f, False), param=f, method=method, url=spec.url)
               for f in body_fields]
    return guard_points(app_ctx, session, points), session


def run_oob_checks(app_ctx, args, spec, only_params):
    """
        Out-of-band checks: fire DNS/HTTP callback payloads at each injection
        point under --oob-host and correlate hits (via --oob-poll, or by writing
        the token map to the report for manual checking).
    """
    host = getattr(args, "oob_host", None)
    if not host:
        return []

    points, session = _targeted_injection_points(app_ctx, args, spec, only_params)
    if not points:
        if session_guard.is_dead():     # the login failed, already reported
            return []
        app_ctx.util.status("[-] --oob-host needs a target with query/body params.")
        return []

    try:
        findings = run_oob_on_points(app_ctx, args, points)
    finally:
        session.close()
    return app_ctx.util.collapse_duplicates(findings)


def _path_injection_points(spec, path_meta, session, cfg):
    """
        Build an InjectionPoint per OpenAPI path parameter. For the target
        parameter the segment carries the payload (URL-encoded for the path);
        the other path parameters keep their valid value, so the route still
        resolves. Query, cookies and any JSON body are sent intact (the
        operation's headers are on the session).
    """
    from urllib.parse import quote, urljoin

    from ...fuzzers.active_checks import InjectionPoint

    base = path_meta.get("base") or ""
    template = path_meta.get("template") or ""
    values = path_meta.get("values") or {}
    if not values:
        return []

    method = (spec.method or "GET").upper()
    query = dict(spec.query_values) or None
    body = spec.json_body

    def make_send(target):
        def send(value, allow_redirects=True):
            filled = template
            for name, val in values.items():
                sub = quote(str(value), safe="") if name == target else quote(str(val), safe="")
                filled = filled.replace("{" + name + "}", sub)
            url = urljoin(base + "/", filled.lstrip("/"))
            kw = {"timeout": cfg["http"]["timeout_get_seconds"], "allow_redirects": allow_redirects}
            if query:
                kw["params"] = query
            cookies = _request_cookies(spec, session)
            if cookies:
                kw["cookies"] = cookies
            if body is not None:
                kw["json"] = body
            try:
                return session.request(method, url, **kw)
            except throttle.SEND_ERRORS:
                log.debug("path-param send failed for %s", url, exc_info=True)
                return None
        return send

    points = []
    for name in path_meta.get("fuzz", values):
        url = urljoin(base + "/", template.lstrip("/"))
        points.append(InjectionPoint(send=make_send(name), param=f"path:{name}",
                                     method=method, url=url))
    return points


def _fuzz_points(app_ctx, args, points, what, wl_sqli, wl_xss, wl_paths=None):
    """
        A SQLi and reflected XSS pass over injection points the phases cannot
        reach, and path traversal when it is given a wordlist
    """
    from uuid import uuid4

    from ...fuzzers import sqli_verify
    from ...fuzzers._inject_common import analyze_injection, analyze_traversal

    def load(wordlist, *wanted):
        on = any(getattr(args, name, False) for name in (*wanted, "all"))
        return app_ctx.util.load_wordlist(wordlist) if on and wordlist else []

    sqli = load(wl_sqli, "fuzz_sqli")
    xss = load(wl_xss, "xss_params", "xss_forms")
    paths = load(wl_paths, "fuzz_params")
    if not (sqli or xss or paths):
        return []

    app_ctx.util.status(f"[+] {what} checks on {len(points)} parameter(s)")
    findings = []
    resume = engine.current().resume
    for point in points:
        token = f"XSSCanary-{uuid4().hex[:8]}"
        tries = [("sqli", raw, raw) for raw in sqli]
        tries += [("xss", raw, app_ctx.util.canary(raw, token)) for raw in xss]
        tries += [("traversal", raw, raw) for raw in paths]
        if resume:
            tries = [t for t in tries if not resume.is_done(resume.point_key(point, *t[:2]))]
        if not tries:
            continue

        base = point.send("1")
        base_text = (getattr(base, "text", "") or "") if base is not None else ""
        base_status = getattr(base, "status_code", 0) if base is not None else 0
        if base is None and (sqli or paths):
            no_baseline(point.method, point.url)

        pending = []
        for kind, raw, value in tries:
            resp = point.send(value)
            if resp is None:
                continue
            if kind == "traversal":
                found = analyze_traversal(app_ctx, resp, param=point.param, payload=raw, method=point.method,
                                          baseline={"content": base_text, "status_code": base_status})
            else:
                found = analyze_injection(app_ctx, resp, kind=kind, param=point.param, payload=raw,
                                          method=point.method, token=token, token_b=token.encode(),
                                          base_text=base_text, base_status=base_status, base_url=point.url)
            if found:
                found.evidence = found.evidence or build_evidence(resp)
                pending.append(found)
            if resume and resp.status_code not in throttle.BACKOFF_STATUSES:
                resume.mark(resume.point_key(point, kind, raw))
        # Anything but a SQL error is re-tested with a plain control value
        sqli_verify.verify_pending(pending, lambda _f, p=point, bs=base_status: (p.send, bs, p.param))
        findings += pending
        runstate.add_findings(pending)
    return findings


def fuzz_query_points(app_ctx, args, spec, only_params, wordlists):
    """
        The query parameters of a request that has a body (POST /api?id=1),
        fuzzed in that same request. The phases would send them as a plain GET.
    """
    has_body = spec.json_body is not None or bool(spec.body_values)
    if not has_body or not spec.query_values:
        return []
    fuzzed = [name for name in spec.query_values if not only_params or name in only_params]
    if fuzzed and getattr(args, "fuzz_sqli_b", False):
        runstate.problem(f"sqli-blind cannot test the query parameters of a request with a body, so "
                         f"{', '.join(fuzzed)} was not checked for it")

    wl_paths, wl_xss, wl_sqli = wordlists
    if not any(getattr(args, name, False) for name in ("all", "fuzz_sqli", "xss_params", "xss_forms", "fuzz_params")):
        return []
    points, session = _targeted_injection_points(app_ctx, args, spec, only_params, query_only=True)
    if not points:
        return []
    try:
        findings = _fuzz_points(app_ctx, args, points, "Query-parameter", wl_sqli, wl_xss, wl_paths)
    finally:
        session.close()
    return app_ctx.util.collapse_duplicates(findings)


def run_path_param_checks(app_ctx, args, spec, path_meta, wl_sqli, wl_xss):
    """
        Fuzz OpenAPI path parameters (e.g. the {id} in /users/{id}): the active
        checks and OOB over them, plus a SQLi / reflected-XSS pass. Only used
        for --openapi targets, where path parameters are a real injection
        surface a query-string target does not have.
    """
    if not path_meta or not (path_meta.get("values")):
        return []

    only = set(split_params(getattr(args, "param", None)) or [])
    if only:
        path_meta = dict(path_meta)
        # Only the named ones are fuzzed, the others keep their valid value
        path_meta["fuzz"] = [k for k in path_meta["values"] if k in only or f"path:{k}" in only]
        if not path_meta["fuzz"]:
            return []

    cfg = app_ctx.cfg
    session = open_session(app_ctx, args, spec.url)
    if session is None:
        return []
    findings = []
    try:
        points = _path_injection_points(spec, path_meta, session, cfg)
        if not points:
            return []
        guard_points(app_ctx, session, points)

        selected = active_selected(args)
        if selected:
            findings += run_active_on_points(app_ctx, selected, points)
        if getattr(args, "oob_host", None):
            findings += run_oob_on_points(app_ctx, args, points)

        findings += _fuzz_points(app_ctx, args, points, "Path-parameter", wl_sqli, wl_xss)
    finally:
        session.close()
    return app_ctx.util.collapse_duplicates(findings)
