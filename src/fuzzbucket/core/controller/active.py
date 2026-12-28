"""
    Active checks (cmdi, SSTI, open redirect, CRLF) and out-of-band payloads
    over a set of injection points, plus the crawler-mode wiring.
"""
from __future__ import annotations

import logging
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urljoin, urlparse

import requests

from ...runtime import engine, runstate, session_guard, sessions, throttle
from ...runtime.context import AppContext
from ...runtime.private import open_private
from ..run_options import Options
from .options import split_params

if TYPE_CHECKING:
    from ...core.reporting import Finding
    from ...fuzzers.active_checks import InjectionPoint

log = logging.getLogger(__name__)

def active_selected(args: Options) -> set[str]:
    """
        Which active checks (cmdi/ssti/redirect/crlf) are on, honouring --checks
        all. Returns a set of the detector tokens.
    """
    sel = set()
    all_on = args.all
    if args.fuzz_cmdi or all_on:
        sel.add("cmdi")
    if args.fuzz_ssti or all_on:
        sel.add("ssti")
    if args.fuzz_redirect or all_on:
        sel.add("redirect")
    if args.fuzz_crlf or all_on:
        sel.add("crlf")
    return sel


def open_session(app_ctx: AppContext, args: Options, url: str) -> requests.Session | None:
    """
        A throttled session for one target (JSON body, header/cookie, active,
        OOB and path-parameter checks), logged in on the target's own host when
        the run uses --auth. Returns None when it cannot be logged in: the run
        is then marked dead (exit 2), because checking logged-out pages would
        read as a clean scan.
    """
    # The login already failed for good: do not keep trying the same password
    if session_guard.is_dead():
        return None

    session = sessions.build_session()
    username, password = args.username, args.password
    if not (args.auth and username and password):
        return session

    if app_ctx.auth.http_login(session, url, username, password, args.login_path):
        return session

    session.close()
    session_guard.mark_dead(app_ctx.util, "the targeted checks could not log in")
    return None


def guard_points(app_ctx: AppContext, session: requests.Session,
                 points: list[InjectionPoint]) -> list[InjectionPoint]:
    """
        Give every injection point the same session-drop handling the fuzzers
        have: a logged-out response is never analysed. The session is logged
        back in and the payload resent once, or the run stops. A point that is
        still refused after that was not tested, so the run is not clean.
    """
    def guarded(point: InjectionPoint) -> Callable[..., Any]:
        send, answered = point.send, []

        def guarded_send(value: str, **options: Any) -> requests.Response | None:
            if session_guard.is_dead():
                return None
            resp = send(value, **options)
            if not (session_guard.enabled() and session_guard.looks_logged_out(resp)):
                answered.append(resp is not None)
                return resp
            if not session_guard.recover(session, app_ctx):
                return None
            resp = send(value, **options)
            if not session_guard.looks_logged_out(resp):
                answered.append(resp is not None)
                return resp
            if not any(answered):
                runstate.problem(f"{point.method} {point.url.split('?', 1)[0]} still looked logged out "
                                 "after logging in, so the active checks could not test it")
            return None
        return guarded_send

    for point in points:
        point.send = guarded(point)
    return points


def run_active_on_points(app_ctx: AppContext, selected: set[str], points: list[InjectionPoint]) -> list[Finding]:
    """Run the selected active detectors over a list of injection points."""
    from ...fuzzers.active_checks import run_point, still_to_do
    active_cfg = app_ctx.cfg.get("active", {}) or {}
    cmdi_time = bool(active_cfg.get("cmdi_timing_enabled", False))
    cmdi_delay = int(active_cfg.get("cmdi_timing_delay", 5) or 5)
    findings = []
    for point in points:
        todo = still_to_do(point, selected)
        if not todo:
            continue
        base_text = ""
        if "cmdi" in todo or "ssti" in todo:
            base = point.send("1")
            base_text = (getattr(base, "text", "") or "") if base is not None else ""
        hits = run_point(point, todo, baseline_text=base_text,
                         cmdi_time=cmdi_time, cmdi_delay=cmdi_delay)
        runstate.add_findings(hits)
        findings.extend(hits)
    return findings


def run_oob_on_points(app_ctx: AppContext, args: Options, points: list[InjectionPoint]) -> list[Finding]:
    """Fire OOB callbacks over a list of injection points and correlate hits."""
    from ...fuzzers import oob
    classes = split_params(args.oob_classes)
    poll_url = args.oob_poll
    client = oob.HTTPOOBClient(poll_url, sessions.build_session(for_target=False)) if poll_url else oob.NullOOBClient()
    host = args.oob_host or ""
    app_ctx.util.status(f"[+] OOB checks on {len(points)} parameter(s), callbacks to *.{host}"
                       + (f" (polling {poll_url})" if poll_url else " (no poll endpoint; check your collaborator)"))
    findings, correlation = oob.run_oob(points, host, client=client, classes=classes)
    runstate.add_findings(findings)
    engine.current().oob_correlation += correlation
    if not findings:
        app_ctx.util.status(f"[*] OOB: sent {len(correlation)} callback payload(s); "
                           "no confirmed hits (check your collaborator for the tokens).")
    return findings


def run_active_oob_crawl(app_ctx: AppContext, args: Options, endpoints: list[dict[str, Any]], base: str,
                         forms: list[dict[str, Any]] | None = None) -> list[Finding]:
    """
        Crawler-mode counterpart: run the active checks and/or OOB over the
        query parameters of every in-scope discovered GET endpoint, and over
        the body fields of every in-scope discovered POST form.
    """
    selected = active_selected(args)
    oob_host = args.oob_host
    if not selected and not oob_host:
        return []

    scope = app_ctx.scope
    eps = [e for e in endpoints
           if scope.fuzz_allows_endpoint(urljoin(base, e.get("url", "")), e.get("params"))]
    # POST forms obey the same gate the fuzzers use: --safe, the password/
    # delete/logout denylist on field names, and --scope all apply here too,
    # so the active checks never submit a state-changing form the fuzzers skip.
    post_forms = [f for f in (forms or [])
                  if (f.get("method") or "GET").upper() == "POST"
                  and scope.fuzz_allows_form(f)]

    if not eps and not post_forms:
        return []
    session = open_session(app_ctx, args, base)
    if session is None:
        return []
    out = []
    try:
        points = _crawl_injection_points(app_ctx, eps, session, base)
        points += _form_injection_points(app_ctx, post_forms, session, base)
        if not points:
            return []
        guard_points(app_ctx, session, points)
        if selected:
            app_ctx.util.status(f"[+] Active checks ({', '.join(sorted(selected))}) on "
                               f"{len(points)} crawled injection point(s)")
            out += run_active_on_points(app_ctx, selected, points)
        if oob_host:
            out += run_oob_on_points(app_ctx, args, points)
    finally:
        session.close()
    return app_ctx.util.collapse_duplicates(out)


def _crawl_injection_points(app_ctx: AppContext, endpoints: list[dict[str, Any]], session: requests.Session,
                            base: str = "") -> list[InjectionPoint]:
    """
        Build an InjectionPoint per query parameter of each crawled GET endpoint,
        all sharing one session. Other params keep their captured (or '1') value.
    """
    from ...fuzzers.active_checks import InjectionPoint
    cfg = app_ctx.cfg
    points = []
    seen = set()

    def make_send(send_url: str, method: str, base_vals: dict[str, str], field: str) -> Callable[..., Any]:
        def send(value: str, allow_redirects: bool = True, timeout: float | None = None) -> requests.Response | None:
            params = dict(base_vals)
            params[field] = value
            return throttle.answer(lambda: session.request(method, send_url, params=params,
                                                           timeout=timeout or cfg["http"]["timeout_get_seconds"],
                                                           allow_redirects=allow_redirects), method, send_url)
        return send

    for ep in endpoints:
        url = ep.get("url")
        params = ep.get("params") or []
        method = (ep.get("method") or "GET").upper()
        if not url or not params or method != "GET":
            continue
        url = urljoin(base, url)  # crawled URLs may be site-relative
        parsed = urlparse(url)
        base_vals = {k: v[0] for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
        base_vals.update(ep.get("values") or {})
        for p in params:
            base_vals.setdefault(p, "1")
        send_url = parsed._replace(query="", fragment="").geturl()
        for field in params:
            # ?page=a and ?page=b can be two pages, so the other values count
            key = (send_url, field, repr(sorted((k, v) for k, v in base_vals.items() if k != field)))
            if key in seen:
                continue
            seen.add(key)
            points.append(InjectionPoint(send=make_send(send_url, method, base_vals, field),
                                         param=field, method=method, url=url))
    return points


def _form_injection_points(app_ctx: AppContext, forms: list[dict[str, Any]], session: requests.Session,
                           base: str = "") -> list[InjectionPoint]:
    """
        Build an InjectionPoint per fuzzable field of each crawled POST form, so
        the active checks (cmdi/SSTI/redirect/CRLF) and OOB reach form bodies as
        well as query parameters. Submit buttons and non-fuzzable fields keep
        their captured value; only one field at a time carries the payload.
    """
    from ...fuzzers.active_checks import InjectionPoint
    cfg = app_ctx.cfg
    points = []
    seen = set()

    def make_send(send_url: str, base_data: dict[str, str], field: str) -> Callable[..., Any]:
        def send(value: str, allow_redirects: bool = True, timeout: float | None = None) -> requests.Response | None:
            data = dict(base_data)
            data[field] = value
            skip: dict[str, Any] = {"csrf_skip": [field]}
            return throttle.answer(lambda: session.post(send_url, data=data,
                                                        timeout=timeout or cfg["http"]["timeout_post_seconds"],
                                                        allow_redirects=allow_redirects, **skip),
                                   "POST", send_url)
        return send

    for form in forms:
        url = form.get("url")
        fields = form.get("form_fields") or []
        if not url or not fields:
            continue
        url = urljoin(base, url)
        submit = set(form.get("submit_fields") or [])
        values = form.get("values") or {}
        # Other fields keep their captured value (or '1'); submit buttons keep
        # their own name so the form still validates.
        base_data = {f: values.get(f, (f if f in submit else "1")) for f in fields}
        targets = [f for f in fields if f not in submit and app_ctx.util.is_fuzzable_field(f)]
        for field in targets:
            key = (url, field)
            if key in seen:
                continue
            seen.add(key)
            points.append(InjectionPoint(send=make_send(url, base_data, field),
                                         param=field, method="POST", url=url))
    return points


def write_oob_correlation(out_folder: Path) -> None:
    """
        Write the OOB token->injection-point map to the report folder so the
        operator can match collaborator hits to the exact payload by hand.
    """
    corr = engine.current().oob_correlation
    if not corr:
        return
    import json
    path = out_folder / "oob_correlation.jsonl"
    with open_private(path) as f:
        for rec in corr:
            f.write(json.dumps(rec) + "\n")
