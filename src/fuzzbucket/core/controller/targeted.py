"""
    Targeted mode (one URL, -r request or --data): JSON bodies, header and
    cookie injection, and the active/OOB checks on the target's own fields.
"""
from __future__ import annotations

import logging
from collections.abc import Callable
from copy import deepcopy
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse
from uuid import uuid4

import requests

from ...fuzzers import sqli_verify
from ...fuzzers._inject_common import analyze_injection, analyze_traversal
from ...runtime import engine, runstate, session_guard, throttle
from ...runtime.context import AppContext, Config, Wordlists
from .. import targeting
from ..baseline import no_baseline
from ..report import build_evidence
from ..run_options import Options
from .active import (
    active_selected,
    guard_points,
    open_session,
    run_active_on_points,
    run_oob_on_points,
)
from .options import split_params

if TYPE_CHECKING:
    from ...core.reporting import Finding
    from ...core.targeting import RequestSpec
    from ...fuzzers.active_checks import InjectionPoint

log = logging.getLogger(__name__)

# Per-parameter checks with no version for a header or a cookie
_NOT_ON_HEADERS = (("sqli-blind", "fuzz_sqli_b"), ("xss-stored", "xss_stored"), ("xss-dom", "xss_dom"),
                   ("traversal-params", "fuzz_params"), ("cmdi", "fuzz_cmdi"), ("ssti", "fuzz_ssti"),
                   ("redirect", "fuzz_redirect"), ("crlf", "fuzz_crlf"), ("--oob-host", "oob_host"))


def run_json_target(app_ctx: AppContext, args: Options, spec: RequestSpec, only_params: list[str] | None,
                    wordlist_sqli: Path | None, wordlist_xss: Path | None) -> list[Finding]:
    """
        Fuzz a JSON request body (API target): each scalar leaf is an injection
        point, fuzzed for SQLi and/or reflected XSS per --checks.
    """
    from uuid import uuid4

    checks = set()
    if args.fuzz_sqli or args.all:
        checks.add("sqli")
    if args.xss_params or args.xss_forms or args.all:
        checks.add("xss")

    # Checks with no JSON version: never let them pass for tested
    missing = [token for token, attr in (("sqli-blind", "fuzz_sqli_b"), ("xss-stored", "xss_stored"),
                                         ("xss-dom", "xss_dom"), ("traversal", "fuzz_paths"),
                                         ("traversal-params", "fuzz_params"))
               if getattr(args, attr) or args.all]
    if missing and runstate.once("json-checks"):
        app_ctx.util.status(f"[!] JSON body target: {', '.join(missing)} cannot test a JSON body and did not run on it.")
        # Named outright they were asked for, --checks all takes what applies
        if not args.all:
            runstate.problem(f"{', '.join(missing)} cannot test a JSON body, so nothing was checked for it there")
    leaves = targeting.json_leaf_paths(spec.json_body)
    if not leaves and not only_params and (checks or active_selected(args) or args.oob_host):
        runstate.problem("the JSON body has no value to fuzz, so it was not tested")
    if not checks:
        app_ctx.util.status("[-] JSON body target: choose --checks sqli and/or xss.")
        return []

    if only_params:
        keep = set(only_params)
        leaves = [p for p in leaves if targeting.json_path_str(p) in keep]
    if not leaves:
        app_ctx.util.status("[-] No JSON leaves to target.")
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


def run_inject_points(app_ctx: AppContext, args: Options, spec: RequestSpec, wordlist_sqli: Path | None,
                      wordlist_xss: Path | None) -> list[Finding]:
    """
        Fuzz --inject-header / --inject-cookie points against the target, with
        the rest of the request intact. Additive to the main target.
    """
    from uuid import uuid4

    inject_headers = split_params(args.inject_header) or []
    inject_cookies = split_params(args.inject_cookie) or []
    if not inject_headers and not inject_cookies:
        return []

    checks = set()
    if args.fuzz_sqli or args.all:
        checks.add("sqli")
    if args.xss_params or args.xss_forms or args.all:
        checks.add("xss")

    # Checks that only know parameters: never let them pass for tested here
    missing = [token for token, attr in _NOT_ON_HEADERS if getattr(args, attr)]
    if missing or not checks:
        why = f"{', '.join(missing) or 'the selected checks'} cannot test --inject-header/--inject-cookie"
        if runstate.once("inject-checks"):
            app_ctx.util.status(f"[!] {why}: only sqli and xss can.")
        runstate.problem(f"{why}, so nothing was checked for it there")
    if not checks:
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


def run_active_checks(app_ctx: AppContext, args: Options, spec: RequestSpec,
                      only_params: list[str] | None) -> list[Finding]:
    """
        Active checks (cmdi/SSTI/open-redirect/CRLF) on a targeted request's
        query and body parameters. Each parameter is an injection point; the rest
        of the request is sent intact.
    """
    selected = active_selected(args)
    if not selected:
        return []

    points, session = _targeted_injection_points(app_ctx, args, spec, only_params)
    if session is None or not points:
        return []

    app_ctx.util.status(f"[+] Active checks ({', '.join(sorted(selected))}) on "
                       f"{len(points)} parameter(s)\n")
    try:
        findings = run_active_on_points(app_ctx, selected, points)
    finally:
        session.close()
    return app_ctx.util.collapse_duplicates(findings)


def _request_cookies(spec: RequestSpec, session: requests.Session) -> Any:
    """
        The request's own cookies, minus any the session already holds. Those
        include every -r cookie, and after a login the target's fresh value:
        sending the captured one next to it would log the request out again.
    """
    held = {c.name for c in session.cookies}
    return {k: v for k, v in spec.cookies.items() if k not in held} or None


def _wanted_points(spec: RequestSpec, only: set[str], query_only: bool) -> list[tuple[str, Any, str]]:
    """
        The (where, field or leaf path, name) of every parameter of a request.
        A JSON body's injection points are its scalar leaves (user.name,
        items.0.q), not form fields. -p narrows any by name.
    """
    if query_only:
        body = []
    elif spec.json_body is not None:
        body = [("json", path, targeting.json_path_str(path)) for path in targeting.json_leaf_paths(spec.json_body)]
    else:
        body = [("body", field, field) for field in spec.body_values]
    # The leaves of a JSON body come first, the fields of a form last
    query = [("query", field, field) for field in spec.query_values]
    points = body + query if spec.json_body is not None else query + body
    return [point for point in points if not only or point[2] in only]


def _point_sender(app_ctx: AppContext, spec: RequestSpec, session: requests.Session, where: str,
                  key: Any) -> Callable[..., Any]:
    """
        send(value) for one parameter: the rest of the request goes out intact
    """
    http = app_ctx.cfg["http"]
    method = (spec.method or "GET").upper()
    # Query params are passed separately, so strip any query already on the URL
    # or requests would send both and the server keeps the untouched copy.
    url = urlparse(spec.url)._replace(query="", fragment="").geturl()

    def send(value: str, allow_redirects: bool = True, timeout: float | None = None) -> requests.Response | None:
        params, data, body = dict(spec.query_values), dict(spec.body_values), spec.json_body
        if where == "query":
            params[key] = value
        elif where == "body":
            data[key] = value
        else:
            body = deepcopy(body)
            targeting.json_set(body, key, value)
        kw: dict[str, Any] = {"cookies": _request_cookies(spec, session), "allow_redirects": allow_redirects,
              "timeout": timeout or http["timeout_post_seconds" if where == "json" else "timeout_get_seconds"],
              "csrf_skip": [key] if where == "body" else []}
        if params:
            kw["params"] = params
        if body is not None:
            kw["json"] = body
        elif data:
            kw["data"] = data
        return throttle.answer(lambda: session.request(method, url, **kw), method, url)
    return send


def _targeted_injection_points(app_ctx: AppContext, args: Options, spec: RequestSpec, only_params: list[str] | None,
                               query_only: bool = False) -> tuple[list[InjectionPoint], requests.Session | None]:
    """
        Build an InjectionPoint per query/body parameter of a targeted request,
        on a fresh session, logged in under --auth (returned so the caller can
        close it). Each point sets one value and sends the rest of the request
        intact. query_only leaves the body fields out. No points come back if
        the login failed.
    """
    from ...fuzzers.active_checks import InjectionPoint

    wanted = _wanted_points(spec, set(only_params or []), query_only)
    session = open_session(app_ctx, args, spec.url) if wanted else None
    if session is None:
        return [], None

    def own_value(where: str, key: Any) -> Any:
        if where == "json":
            return targeting.json_get(spec.json_body, key)
        return (spec.query_values if where == "query" else spec.body_values)[key]

    points = [InjectionPoint(send=_point_sender(app_ctx, spec, session, where, key), param=name,
                             method=(spec.method or "GET").upper(), url=spec.url, value=own_value(where, key))
              for where, key, name in wanted]
    return guard_points(app_ctx, session, points), session


def run_oob_checks(app_ctx: AppContext, args: Options, spec: RequestSpec,
                   only_params: list[str] | None) -> list[Finding]:
    """
        Out-of-band checks: fire DNS/HTTP callback payloads at each injection
        point under --oob-host and correlate hits (via --oob-poll, or by writing
        the token map to the report for manual checking).
    """
    host = args.oob_host
    if not host:
        return []

    points, session = _targeted_injection_points(app_ctx, args, spec, only_params)
    if session is None or not points:
        if session_guard.is_dead():     # the login failed, already reported
            return []
        app_ctx.util.status("[-] --oob-host needs a target with query/body params.")
        return []

    try:
        findings = run_oob_on_points(app_ctx, args, points)
    finally:
        session.close()
    return app_ctx.util.collapse_duplicates(findings)


def _path_injection_points(spec: RequestSpec, path_meta: dict[str, Any], session: requests.Session,
                           cfg: Config) -> list[InjectionPoint]:
    """
        Build an InjectionPoint per OpenAPI path parameter. For the target
        parameter the segment carries the payload (URL-encoded for the path);
        the other path parameters keep their valid value, so the route still
        resolves. Query, cookies and the JSON or form body are sent intact (the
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

    # A payload is part of the path here, the page is the route
    page = urljoin(base + "/", template.lstrip("/"))

    def make_send(target: str) -> Callable[..., Any]:
        def send(value: str, allow_redirects: bool = True, timeout: float | None = None) -> requests.Response | None:
            filled = template
            for name, val in values.items():
                sub = quote(str(value), safe="") if name == target else quote(str(val), safe="")
                filled = filled.replace("{" + name + "}", sub)
            url = urljoin(base + "/", filled.lstrip("/"))
            kw: dict[str, Any] = {"timeout": timeout or cfg["http"]["timeout_get_seconds"], "allow_redirects": allow_redirects}
            if query:
                kw["params"] = query
            cookies = _request_cookies(spec, session)
            if cookies:
                kw["cookies"] = cookies
            if body is not None:
                kw["json"] = body
            elif spec.body_values:
                kw["data"] = dict(spec.body_values)
            return throttle.answer(lambda: session.request(method, url, **kw), method, url, page)
        return send

    points = []
    for name in path_meta.get("fuzz", values):
        points.append(InjectionPoint(send=make_send(name), param=f"path:{name}",
                                     method=method, url=page, value=values.get(name)))
    return points


def _point_tries(app_ctx: AppContext, point: InjectionPoint, token: str, sqli: list[str], xss: list[str],
                 paths: list[str]) -> list[tuple[str, str, str]]:
    """
        The (check, wordlist entry, value to send) of one point, without those
        an earlier --resume run completed
    """
    resume = engine.current().resume
    tries = [("sqli", raw, raw) for raw in sqli]
    tries += [("xss", raw, app_ctx.util.canary(raw, token)) for raw in xss]
    tries += [("traversal", raw, raw) for raw in paths]
    return [t for t in tries if not (resume and resume.is_done(resume.point_key(point, *t[:2])))]


def _fuzz_point(app_ctx: AppContext, point: InjectionPoint, token: str,
                tries: list[tuple[str, str, str]]) -> tuple[list[Finding], int]:
    """
        Send every try to one point. Returns the findings and the status of
        the page without a payload.
    """
    resume = engine.current().resume
    base = point.send("1")
    base_text = (getattr(base, "text", "") or "") if base is not None else ""
    base_status = getattr(base, "status_code", 0) if base is not None else 0
    if base is None and any(kind != "xss" for kind, _raw, _value in tries):
        no_baseline(point.method, point.url)

    findings = []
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
            if point.param.startswith("path:"):
                # Its payload is in the address, so each one would be a finding
                # of its own. The page is the route, the evidence has the request
                found.url = point.url
            findings.append(found)
        if resume and resp.status_code not in throttle.BACKOFF_STATUSES:
            resume.mark(resume.point_key(point, kind, raw))
    return findings, base_status


def _fuzz_points(app_ctx: AppContext, args: Options, points: list[InjectionPoint], what: str, wl_sqli: Path | None,
                 wl_xss: Path | None, wl_paths: Path | None = None) -> list[Finding]:
    """
        A SQLi and reflected XSS pass over injection points the phases cannot
        reach, and path traversal when it is given a wordlist
    """
    def load(wordlist: Path | None, *wanted: Any) -> list[str]:
        on = any(getattr(args, name) for name in (*wanted, "all"))
        return app_ctx.util.load_wordlist(wordlist) if on and wordlist else []

    sqli = load(wl_sqli, "fuzz_sqli")
    xss = load(wl_xss, "xss_params", "xss_forms")
    paths = load(wl_paths, "fuzz_params")
    if not (sqli or xss or paths):
        return []

    app_ctx.util.status(f"[+] {what} checks on {len(points)} parameter(s)")
    findings = []
    for point in points:
        token = f"XSSCanary-{uuid4().hex[:8]}"
        tries = _point_tries(app_ctx, point, token, sqli, xss, paths)
        if not tries:
            continue
        found, base_status = _fuzz_point(app_ctx, point, token, tries)
        # Anything but a SQL error is re-tested with a plain control value
        sqli_verify.verify_pending(found, lambda _f, p=point, bs=base_status: (p.send, bs, p.param, p.value))
        findings += found
        runstate.add_findings(found)
    return findings


def report_untested(args: Options, spec: RequestSpec, only_params: list[str] | None,
                    path_values: dict[str, Any] | None) -> None:
    """
        Name the checks that were asked for and cannot test a form body or an
        OpenAPI path parameter. With --checks all the others cover it.
    """
    only = set(only_params or [])
    path = [name for name in (path_values or {}).get("values") or {}
            if not only or name in only or f"path:{name}" in only]
    body = [name for name in spec.body_values if not only or name in only] if spec.json_body is None else []
    gaps = []
    if body:
        # The path itself is only tested next to a query string
        gaps.append((body, "a form body", ("traversal-params", "fuzz_params"), ("xss-dom", "xss_dom"),
                     *([] if spec.query_values else [("traversal", "fuzz_paths")])))
    if path:
        gaps.append((path, "a path parameter", ("sqli-blind", "fuzz_sqli_b"), ("xss-stored", "xss_stored"),
                     ("xss-dom", "xss_dom"), ("traversal-params", "fuzz_params")))
    for names, what, *checks in gaps:
        missing = [token for token, attr in checks if getattr(args, attr)]
        if missing:
            runstate.problem(f"{', '.join(missing)} cannot test {what}, so {', '.join(names)} was not checked for it")


def fuzz_query_points(app_ctx: AppContext, args: Options, spec: RequestSpec, only_params: list[str] | None,
                      wordlists: Wordlists) -> list[Finding]:
    """
        The query parameters of a request that has a body (POST /api?id=1),
        fuzzed in that same request. The phases would send them as a plain GET.
    """
    has_body = spec.json_body is not None or bool(spec.body_values)
    if not has_body or not spec.query_values:
        return []
    fuzzed = [name for name in spec.query_values if not only_params or name in only_params]
    if fuzzed and args.fuzz_sqli_b:
        runstate.problem(f"sqli-blind cannot test the query parameters of a request with a body, so "
                         f"{', '.join(fuzzed)} was not checked for it")

    wl_paths, wl_xss, wl_sqli = wordlists
    if not any(getattr(args, name) for name in ("all", "fuzz_sqli", "xss_params", "xss_forms", "fuzz_params")):
        return []
    points, session = _targeted_injection_points(app_ctx, args, spec, only_params, query_only=True)
    if session is None or not points:
        return []
    try:
        findings = _fuzz_points(app_ctx, args, points, "Query-parameter", wl_sqli, wl_xss, wl_paths)
    finally:
        session.close()
    return app_ctx.util.collapse_duplicates(findings)


def run_path_param_checks(app_ctx: AppContext, args: Options, spec: RequestSpec, path_meta: dict[str, Any] | None,
                          wl_sqli: Path | None, wl_xss: Path | None) -> list[Finding]:
    """
        Fuzz OpenAPI path parameters (e.g. the {id} in /users/{id}): the active
        checks and OOB over them, plus a SQLi / reflected-XSS pass. Only used
        for --openapi targets, where path parameters are a real injection
        surface a query-string target does not have.
    """
    if not path_meta or not (path_meta.get("values")):
        return []

    only = set(split_params(args.param) or [])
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
        if args.oob_host:
            findings += run_oob_on_points(app_ctx, args, points)

        findings += _fuzz_points(app_ctx, args, points, "Path-parameter", wl_sqli, wl_xss)
    finally:
        session.close()
    return app_ctx.util.collapse_duplicates(findings)
