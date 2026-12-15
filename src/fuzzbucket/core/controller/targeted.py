"""
    Targeted mode (one URL, -r request or --data): JSON bodies, header and
    cookie injection, and the active/OOB checks on the target's own fields.
"""
import logging
from urllib.parse import urlparse

from ...runtime import runstate
from .. import targeting
from .active import active_selected, run_active_on_points, run_oob_on_points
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
    if not checks:
        app_ctx.util.status("[-] JSON body target: choose --checks sqli and/or xss.")
        return []

    leaves = targeting.json_leaf_paths(spec.json_body)
    if only_params:
        keep = set(only_params)
        leaves = [p for p in leaves if targeting.json_path_str(p) in keep]
    if not leaves:
        app_ctx.util.status("[-] No JSON leaves to target.")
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
        ctx=app_ctx,
    )
    results = fuzzer.run() or []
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
        base_cookies=spec.cookies,
        checks=checks,
        sqli_wordlist=wordlist_sqli,
        xss_wordlist=wordlist_xss,
        token=f"XSSCanary-{uuid4().hex[:8]}",
        ctx=app_ctx,
    )
    return app_ctx.util.collapse_duplicates(fuzzer.run() or [])


def run_active_checks(app_ctx, args, spec, only_params):
    """
        Active checks (cmdi/SSTI/open-redirect/CRLF) on a targeted request's
        query and body parameters. Each parameter is an injection point; the rest
        of the request is sent intact.
    """
    selected = active_selected(args)
    if not selected:
        return []

    points, session = _targeted_injection_points(app_ctx, spec, only_params)
    if not points:
        return []

    app_ctx.util.status(f"[+] Active checks ({', '.join(sorted(selected))}) on "
                       f"{len(points)} parameter(s)\n")
    try:
        findings = run_active_on_points(app_ctx, selected, points)
    finally:
        try:
            session.close()
        except Exception:
            pass
    return app_ctx.util.collapse_duplicates(findings)


def _targeted_injection_points(app_ctx, spec, only_params):
    """
        Build an InjectionPoint per query/body parameter of a targeted request,
        on a fresh throttled session (returned so the caller can close it). Each
        point sets one value and sends the rest of the request intact.
    """
    from copy import deepcopy

    from ...fuzzers.active_checks import InjectionPoint
    from ...runtime import throttle
    from ..targeting import json_leaf_paths, json_path_str, json_set

    cfg = app_ctx.cfg
    only = set(only_params or [])
    # A JSON body's injection points are its scalar leaves (user.name,
    # items.0.q), not form fields; a query/form request uses its query and
    # body fields. -p narrows either by name.
    json_leaves = []
    query_fields = []
    body_fields = []
    if spec.json_body is not None:
        json_leaves = [p for p in json_leaf_paths(spec.json_body)
                      if not only or json_path_str(p) in only]
    else:
        query_fields = [f for f in spec.query_values.keys() if not only or f in only]
        body_fields = [f for f in spec.body_values.keys() if not only or f in only]
    if not (json_leaves or query_fields or body_fields):
        return [], None

    session = throttle.build_session()
    method = (spec.method or "GET").upper()
    # Query params are passed separately, so strip any query already on the URL
    # or requests would send both and the server keeps the untouched copy.
    send_url = urlparse(spec.url)._replace(query="", fragment="").geturl()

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
                return session.request(method, send_url, **kw)
            except Exception:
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
                    method, send_url, json=body,
                    cookies=dict(spec.cookies) or None,
                    timeout=cfg["http"]["timeout_post_seconds"],
                    allow_redirects=allow_redirects)
            except Exception:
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
    return points, session


def run_oob_checks(app_ctx, args, spec, only_params):
    """
        Out-of-band checks: fire DNS/HTTP callback payloads at each injection
        point under --oob-host and correlate hits (via --oob-poll, or by writing
        the token map to the report for manual checking).
    """
    host = getattr(args, "oob_host", None)
    if not host:
        return []

    points, session = _targeted_injection_points(app_ctx, spec, only_params)
    if not points:
        app_ctx.util.status("[-] --oob-host needs a target with query/body params.")
        return []

    try:
        findings = run_oob_on_points(app_ctx, args, points)
    finally:
        try:
            session.close()
        except Exception:
            pass
    return app_ctx.util.collapse_duplicates(findings)


def _path_injection_points(spec, path_meta, session, cfg):
    """
        Build an InjectionPoint per OpenAPI path parameter. For the target
        parameter the segment carries the payload (URL-encoded for the path);
        the other path parameters keep their valid value, so the route still
        resolves. Query, headers, cookies and any JSON body are sent intact.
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
    headers = dict(spec.headers) or None
    cookies = dict(spec.cookies) or None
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
            if headers:
                kw["headers"] = headers
            if cookies:
                kw["cookies"] = cookies
            if body is not None:
                kw["json"] = body
            try:
                return session.request(method, url, **kw)
            except Exception:
                log.debug("path-param send failed for %s", url, exc_info=True)
                return None
        return send

    points = []
    for name in values:
        url = urljoin(base + "/", template.lstrip("/"))
        points.append(InjectionPoint(send=make_send(name), param=f"path:{name}",
                                     method=method, url=url))
    return points


def run_path_param_checks(app_ctx, args, spec, path_meta, wl_sqli, wl_xss):
    """
        Fuzz OpenAPI path parameters (e.g. the {id} in /users/{id}): the active
        checks and OOB over them, plus a SQLi / reflected-XSS pass. Only used
        for --openapi targets, where path parameters are a real injection
        surface a query-string target does not have.
    """
    if not path_meta or not (path_meta.get("values")):
        return []

    from uuid import uuid4

    from ...fuzzers import sqli_verify
    from ...fuzzers._inject_common import analyze_injection
    from ...runtime import throttle

    only = set(split_params(getattr(args, "param", None)) or [])
    if only:
        path_meta = dict(path_meta)
        path_meta["values"] = {k: v for k, v in path_meta["values"].items()
                               if k in only or f"path:{k}" in only}
        if not path_meta["values"]:
            return []

    cfg = app_ctx.cfg
    session = throttle.build_session()
    findings = []
    try:
        points = _path_injection_points(spec, path_meta, session, cfg)
        if not points:
            return []

        selected = active_selected(args)
        if selected:
            findings += run_active_on_points(app_ctx, selected, points)
        if getattr(args, "oob_host", None):
            findings += run_oob_on_points(app_ctx, args, points)

        want_sqli = bool(getattr(args, "fuzz_sqli", False) or getattr(args, "all", False))
        want_xss = bool(getattr(args, "xss_params", False) or getattr(args, "xss_forms", False)
                        or getattr(args, "all", False))
        if want_sqli or want_xss:
            app_ctx.util.status(f"[+] Path-parameter checks on {len(points)} parameter(s)")
        for point in points:
            base = point.send("1")
            base_text = (getattr(base, "text", "") or "") if base is not None else ""
            base_status = getattr(base, "status_code", 0) if base is not None else 0
            pending = []
            if want_sqli:
                for raw in app_ctx.util.load_wordlist(wl_sqli) if wl_sqli else []:
                    resp = point.send(raw)
                    if resp is None:
                        continue
                    f = analyze_injection(app_ctx, resp, kind="sqli", param=point.param,
                                          payload=raw, method=point.method, token="", token_b=b"",
                                          base_text=base_text, base_status=base_status, base_url=point.url)
                    if f:
                        pending.append(f)
            if want_xss:
                token = f"XSSCanary-{uuid4().hex[:8]}"
                token_b = token.encode()
                for raw in app_ctx.util.load_wordlist(wl_xss) if wl_xss else []:
                    value = app_ctx.util.canary(raw, token)
                    resp = point.send(value)
                    if resp is None:
                        continue
                    f = analyze_injection(app_ctx, resp, kind="xss", param=point.param,
                                          payload=raw, method=point.method, token=token, token_b=token_b,
                                          base_text=base_text, base_status=base_status, base_url=point.url)
                    if f:
                        pending.append(f)
            # A bare 5xx or status change is re-tested with a plain control value
            sqli_verify.verify_pending(
                pending, lambda _f, p=point, bs=base_status: (p.send, bs, p.param))
            findings += pending
            runstate.add_findings(pending)
    finally:
        try:
            session.close()
        except Exception:
            pass
    return app_ctx.util.collapse_duplicates(findings)
