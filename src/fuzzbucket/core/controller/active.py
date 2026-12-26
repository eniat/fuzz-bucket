"""
    Active checks (cmdi, SSTI, open redirect, CRLF) and out-of-band payloads
    over a set of injection points, plus the crawler-mode wiring.
"""
import logging
from urllib.parse import parse_qs, urljoin, urlparse

from ...runtime import engine, runstate, session_guard, throttle
from .options import split_params

log = logging.getLogger(__name__)

def active_selected(args):
    """
        Which active checks (cmdi/ssti/redirect/crlf) are on, honouring --checks
        all. Returns a set of the detector tokens.
    """
    sel = set()
    all_on = getattr(args, "all", False)
    if getattr(args, "fuzz_cmdi", False) or all_on:
        sel.add("cmdi")
    if getattr(args, "fuzz_ssti", False) or all_on:
        sel.add("ssti")
    if getattr(args, "fuzz_redirect", False) or all_on:
        sel.add("redirect")
    if getattr(args, "fuzz_crlf", False) or all_on:
        sel.add("crlf")
    return sel


def open_session(app_ctx, args, url):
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

    session = throttle.build_session()
    username, password = getattr(args, "username", None), getattr(args, "password", None)
    if not (getattr(args, "auth", False) and username and password):
        return session

    ok = False
    try:
        ok = app_ctx.auth.http_login(session, url, username, password,
                                     getattr(args, "login_path", None))
    except Exception:
        log.debug("active check login raised", exc_info=True)
    if ok:
        return session

    session.close()
    session_guard.mark_dead(app_ctx, "the targeted checks could not log in")
    return None


def guard_points(app_ctx, session, points):
    """
        Give every injection point the same session-drop handling the fuzzers
        have: a logged-out response is never analysed. The session is logged
        back in and the payload resent once, or the run stops. A point that is
        still refused after that was not tested, so the run is not clean.
    """
    def guarded(point):
        send, answered = point.send, []

        def guarded_send(value, allow_redirects=True):
            if session_guard.is_dead():
                return None
            resp = send(value, allow_redirects=allow_redirects)
            if not (session_guard.enabled() and session_guard.looks_logged_out(resp)):
                answered.append(resp is not None)
                return resp
            if not session_guard.recover(session, app_ctx):
                return None
            resp = send(value, allow_redirects=allow_redirects)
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


def run_active_on_points(app_ctx, selected, points):
    """Run the selected active detectors over a list of injection points."""
    from ...fuzzers.active_checks import run_point
    active_cfg = app_ctx.cfg.get("active", {}) or {}
    cmdi_time = bool(active_cfg.get("cmdi_timing_enabled", False))
    cmdi_delay = int(active_cfg.get("cmdi_timing_delay", 5) or 5)
    findings = []
    for point in points:
        base_text = ""
        if "cmdi" in selected or "ssti" in selected:
            base = point.send("1")
            base_text = (getattr(base, "text", "") or "") if base is not None else ""
        hits = run_point(point, selected, baseline_text=base_text,
                         cmdi_time=cmdi_time, cmdi_delay=cmdi_delay)
        runstate.add_findings(hits)
        findings.extend(hits)
    return findings


def run_oob_on_points(app_ctx, args, points):
    """Fire OOB callbacks over a list of injection points and correlate hits."""
    from ...fuzzers import oob
    classes = split_params(getattr(args, "oob_classes", None))
    poll_url = getattr(args, "oob_poll", None)
    client = oob.HTTPOOBClient(poll_url, throttle.build_session(for_target=False)) if poll_url else oob.NullOOBClient()
    host = args.oob_host
    app_ctx.util.status(f"[+] OOB checks on {len(points)} parameter(s), callbacks to *.{host}"
                       + (f" (polling {poll_url})" if poll_url else " (no poll endpoint; check your collaborator)"))
    findings, correlation = oob.run_oob(points, host, client=client, classes=classes)
    runstate.add_findings(findings)
    engine.current().oob_correlation += correlation
    if not findings:
        app_ctx.util.status(f"[*] OOB: sent {len(correlation)} callback payload(s); "
                           "no confirmed hits (check your collaborator for the tokens).")
    return findings


def run_active_oob_crawl(app_ctx, args, endpoints, base, forms=None):
    """
        Crawler-mode counterpart: run the active checks and/or OOB over the
        query parameters of every in-scope discovered GET endpoint, and over
        the body fields of every in-scope discovered POST form.
    """
    selected = active_selected(args)
    oob_host = getattr(args, "oob_host", None)
    if not selected and not oob_host:
        return []

    scope = getattr(app_ctx, "scope", None)
    eps = [e for e in endpoints
           if (scope is None or scope.fuzz_allows_endpoint(urljoin(base, e.get("url", "")), e.get("params")))]
    # POST forms obey the same gate the fuzzers use: --safe, the password/
    # delete/logout denylist on field names, and --scope all apply here too,
    # so the active checks never submit a state-changing form the fuzzers skip.
    post_forms = [f for f in (forms or [])
                  if (f.get("method") or "GET").upper() == "POST"
                  and (scope is None or scope.fuzz_allows_form(f))]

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
        try:
            session.close()
        except Exception:
            pass
    return app_ctx.util.collapse_duplicates(out)


def _crawl_injection_points(app_ctx, endpoints, session, base=""):
    """
        Build an InjectionPoint per query parameter of each crawled GET endpoint,
        all sharing one session. Other params keep their captured (or '1') value.
    """
    from ...fuzzers.active_checks import InjectionPoint
    cfg = app_ctx.cfg
    points = []
    seen = set()

    def make_send(send_url, method, base_vals, field):
        def send(value, allow_redirects=True):
            params = dict(base_vals)
            params[field] = value
            try:
                return session.request(method, send_url, params=params,
                                       timeout=cfg["http"]["timeout_get_seconds"],
                                       allow_redirects=allow_redirects)
            except Exception:
                log.debug("crawl active send failed for %s", send_url, exc_info=True)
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
        base_vals = {k: v[0] for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
        base_vals.update(ep.get("values") or {})
        for p in params:
            base_vals.setdefault(p, "1")
        send_url = parsed._replace(query="", fragment="").geturl()
        for field in params:
            key = (send_url, field)
            if key in seen:
                continue
            seen.add(key)
            points.append(InjectionPoint(send=make_send(send_url, method, base_vals, field),
                                         param=field, method=method, url=url))
    return points


def _form_injection_points(app_ctx, forms, session, base=""):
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

    def make_send(send_url, base_data, field):
        def send(value, allow_redirects=True):
            data = dict(base_data)
            data[field] = value
            try:
                return session.post(send_url, data=data,
                                    timeout=cfg["http"]["timeout_post_seconds"],
                                    allow_redirects=allow_redirects)
            except Exception:
                log.debug("crawl active form send failed for %s", send_url, exc_info=True)
                return None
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


def write_oob_correlation(out_folder):
    """
        Write the OOB token->injection-point map to the report folder so the
        operator can match collaborator hits to the exact payload by hand.
    """
    corr = engine.current().oob_correlation
    if not corr:
        return
    import json
    from pathlib import Path
    path = Path(out_folder) / "oob_correlation.jsonl"
    with open(path, "w", encoding="utf-8") as f:
        for rec in corr:
            f.write(json.dumps(rec) + "\n")
