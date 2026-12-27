"""
    Run orchestration: build the context, crawl, run the fuzzing phases and
    the extra checks, then report. run() is the single entry point.
"""
import copy
import logging
import time
from urllib.parse import urlparse

from ... import __version__
from ...auth.service import AuthService
from ...crawler import registry as crawlers
from ...fuzzers import detection
from ...fuzzers import registry as fuzzers
from ...runtime import console, engine, resume, runstate, session_guard, throttle
from ...runtime.context import AppContext
from ...runtime.interrupt import stop_on_interrupt
from ...runtime.logging_setup import setup_logging
from .. import baseline, probes, report, targeting, utility
from ..reporting import crawler_print
from ..scope import Scope
from ..utility import get_cfg, reset_cfg
from .active import run_active_oob_crawl, write_oob_correlation
from .discovery import run_mining
from .gates import confirm_authorisation, confirm_hosts, fields_allowed, target_allowed
from .marker import run_marker
from .options import (
    apply_checks,
    apply_overrides,
    check_limits,
    check_login,
    check_names,
    check_request_host,
    check_target,
    hosts_needing_authorisation,
    is_local_host,
    login_from_url,
    parse_cookies,
    parse_duration,
    parse_headers,
    preflight_proxy,
    prompt_password,
    split_params,
    wordlist_defaults,
)
from .phase_runner import run_phases
from .plan import crawler_mode, dry_run, fuzzing, write_notices
from .targeted import (
    fuzz_query_points,
    run_active_checks,
    run_inject_points,
    run_json_target,
    run_oob_checks,
    run_path_param_checks,
)

log = logging.getLogger(__name__)


def build_ctx(args) -> AppContext:
    return AppContext(auth=AuthService(), util=utility, dete=detection, base=baseline, prob=probes,
                      fuzz=fuzzers, craw=crawlers, cfg=get_cfg(), args=args)


def print_summary(app_ctx, start_time):
    """
        One line run summary so the pacing and request volume are visible
    """
    elapsed = max(0.0, time.monotonic() - start_time)
    snap = throttle.stats().snapshot()
    rps = (snap["requests"] / elapsed) if elapsed > 0 else 0.0

    app_ctx.util.status(
        console.colorize(
            "\n[+] Run summary: %d requests in %.1fs (%.1f req/s), "
            "%d retries, %d throttled (429/503), %d network errors (%d timeouts)"
            % (snap["requests"], elapsed, rps, snap["retries"], snap["throttled"], snap["errors"],
               snap.get("timeouts", 0)),
            "green", "bold")
    )


def _report_crawl(app_ctx, args, endpoints, forms):
    """
        One-line crawl summary by default; the full endpoint/form dump only
        under -v so the console is not drowned in it.
    """
    if getattr(args, "verbose", False):
        crawler_print(endpoints, forms)
    else:
        app_ctx.util.status(f"[+] Crawled {len(endpoints or [])} endpoint(s) and {len(forms or [])} form(s) "
                           "(use -v for the full list)")


def run(args):
    """
        Entry point. Each scan runs on its own Engine (runtime/engine.py), so
        the config, rate limiter, counters, audit log and run state belong to
        this run alone and are gone when it ends, leaving nothing for the next
        run in the same process to inherit. The caller's args are left alone.
    """
    with engine.activate():
        try:
            return _run(copy.copy(args))
        finally:
            throttle.set_audit_log(None)


def _run(args):
    """
        One run: read the options, pass the gates, scan, judge, report. A
        ValueError before the scan starts means it cannot start as asked.
    """
    # Fresh config per run: overrides from an earlier run in the same process
    # (benchmark harness, tests, embedding) must not leak into this one.
    reset_cfg()
    app_ctx = build_ctx(args)
    runstate.reset()
    try:
        _read_options(app_ctx, args)
        if engine.current().dry_run:
            _show_plan(app_ctx, args)
            return 0
        if not confirm_authorisation(app_ctx, args):
            return 2
        out_folder = _prepare_output(app_ctx, args)
        app_ctx.util.status("Starting run")
        if not preflight_proxy(app_ctx, args):
            return 2
        write_notices(app_ctx, args)
        _load_resume(app_ctx, args)
    except ValueError as e:
        ending = "The scan would not start" if engine.current().dry_run else "Not starting the scan"
        app_ctx.util.status(f"[!] {e}. {ending}.")
        return 2

    findings, interrupted = _scan(app_ctx, args)
    _judge_traffic(interrupted)
    problems = runstate.problems()
    for why in problems:
        app_ctx.util.status(f"[!] Scan incomplete: {why}")
    status = 130 if interrupted else 2 if problems else 0
    return _report(app_ctx, args, findings, out_folder, status, problems)


def _read_options(app_ctx, args):
    """
        Turn the options into the run's config, scope, limits and target.
        Sends nothing. A typo must not quietly drop a check, a header or a
        cookie, so anything wrong is a ValueError.
    """
    apply_checks(args)
    # It used to crawl instead, and a crawl submits forms
    if not (fuzzing(args) or args.use_crawler):
        raise ValueError("Nothing to do: name the checks with --checks, or add --use-crawler to only crawl")
    headers = parse_headers(getattr(args, "header", None))
    cookies = parse_cookies(getattr(args, "cookie", None))
    prompt_password(args)
    wordlist_defaults(args)

    # A bad pattern must stop the run before any traffic: dropping it would
    # silently widen (--scope) or loosen (--exclude) what gets touched.
    app_ctx.scope = Scope(
        scope=getattr(args, "scope", None),
        exclude=getattr(args, "exclude", None),
        allow=getattr(args, "allow", None),
        safe=getattr(args, "safe", False),
    )

    # CLI overrides and the shared request throttle must be set before any
    # session is created by a crawler or fuzzer.
    apply_overrides(app_ctx.cfg, args)

    if getattr(args, "request", None):
        headers, cookies = _read_request_file(app_ctx, args, headers, cookies)

    check_target(args)
    check_names(args)
    check_limits(args)
    max_seconds = parse_duration(getattr(args, "max_time", None))
    headers = login_from_url(args, headers)

    # --openapi has no single start URL; label the report after the base URL
    # or the spec, so the report folder and headings still have a target.
    if not args.start_url and getattr(args, "openapi", None):
        args.start_url = getattr(args, "base_url", None) or args.openapi
    app_ctx.scope.target_host = (urlparse(args.start_url or "").hostname or "").lower()

    # The password only goes to the target, or to a host the operator named
    check_login(args, app_ctx.scope)

    throttle.configure(app_ctx.cfg, headers=headers, cookies=cookies)
    # Hard ceilings on traffic: once either is hit, no more requests leave and
    # the run exits 2 (it did not finish as asked)
    throttle.set_budget(max_requests=getattr(args, "max_requests", None) or 0,
                        max_seconds=max_seconds or 0.0)
    # Every session follows redirects only while they stay on the same host
    # and inside --scope/--exclude/the denylist
    throttle.set_redirect_guard(throttle.scope_redirect_guard(app_ctx.scope))
    report.set_redaction(not getattr(args, "no_redact", False))
    # Detect and recover a dropped authenticated session during fuzzing
    session_guard.configure(args)
    # The flag is a safety net: a stray request in a dry run is refused rather
    # than leaked (see throttle.send)
    engine.current().dry_run = bool(getattr(args, "dry_run", False))


def _read_request_file(app_ctx, args, headers, cookies):
    """
        A raw request file (-r) seeds the target plus its headers and cookies.
        CLI --header/--cookie win over the file's values.
    """
    try:
        # Strict: a byte that was dropped here made it another request
        with open(args.request, encoding="utf-8-sig") as f:
            spec = targeting.parse_raw_request(
                f.read(), default_scheme=("https" if getattr(args, "ssl", False) else "http"))
        # A targeted run sends the file's request, so its URL is the target for
        # the authorisation prompt, --scope, the login and the report. A URL
        # given next to it is only used by the crawler or as a marker.
        if not args.start_url:
            args.start_url = spec.url
        elif not (getattr(args, "use_crawler", False) or getattr(args, "openapi", None) or "FUZZ" in args.start_url):
            if args.start_url != spec.url:
                app_ctx.util.status(f"[*] -r sets the target: {spec.url} (not {args.start_url})")
            args.start_url = spec.url
        check_request_host(args, spec.url)
    except (OSError, ValueError) as e:
        raise ValueError(f"Cannot use request file {args.request}: {e}") from e
    engine.current().request_spec = spec
    return {**spec.headers, **headers}, {**spec.cookies, **cookies}


def _show_plan(app_ctx, args):
    """--dry-run: list the plan. Writes nothing and sends nothing."""
    console.configure(color=False if getattr(args, "no_color", False) else None,
                      progress=False, banner=not getattr(args, "no_banner", False),
                      verbose=getattr(args, "verbose", False))
    console.print_banner(__version__)
    dry_run(app_ctx, args)


def _prepare_output(app_ctx, args):
    """
        The console, the report folder (or None) with its request log, and the
        --log file. Before any traffic: a scan whose report cannot be kept is
        wasted.
    """
    console.configure(
        color=False if getattr(args, "no_color", False) else None,
        progress=False if getattr(args, "no_progress", False) else None,
        banner=not getattr(args, "no_banner", False),
        verbose=getattr(args, "verbose", False),
    )
    console.print_banner(__version__)

    out_folder = None
    if getattr(args, "out", None):
        try:
            out_folder = report.output_dir(args.out, args.start_url)
            throttle.set_audit_log(str(out_folder / "requests.jsonl"))
        except OSError as e:
            raise ValueError(f"Could not create report folder under {args.out}: {e}") from e
        app_ctx.util.status(f"[*] Writing report to {out_folder}")

    if args.log:
        setup_logging(
            level=args.log_level,
            log_file=args.log_file,
            to_console=args.log_console,
            json_mode=args.log_json,
            max_bytes=6_500_000,
            back_up_count=3)
    return out_folder


def _load_resume(app_ctx, args):
    """
        --resume: skip requests already completed in an earlier run with this
        state file, so an interrupted scan does not resend everything.
    """
    if not getattr(args, "resume", None):
        return
    try:
        # Names, not values: a session cookie is a new one after every login
        who = [getattr(args, "username", None) if getattr(args, "auth", False) else None,
               sorted(throttle.target_cookies()), sorted(name.lower() for name in throttle.target_headers())]
        state = resume.Resume(args.resume, who if any(who) else None)
    except (OSError, ValueError) as e:
        raise ValueError(f"Cannot use the --resume file {args.resume}: {e}") from e
    engine.current().resume = state
    if state.loaded:
        app_ctx.util.status(f"[*] Resuming from {args.resume}: {state.loaded} already-sent request(s) will be skipped")


def _scan(app_ctx, args):
    """
        Run what was asked for. Returns (findings, interrupted). Findings are
        None for a crawl on its own. A run that stops half way still hands
        back what it had found.
    """
    start_time = time.monotonic()
    try:
        with stop_on_interrupt():
            return _dispatch(args, app_ctx), False
    except KeyboardInterrupt:
        engine.current().stop.set()
        app_ctx.util.status("\n[!] Interrupted by user, stopping and summarising partial results...")
        return runstate.findings(), True
    except FileNotFoundError as e:
        log.debug("Run failed", exc_info=True)
        app_ctx.util.status(f"[!] {e}")
        runstate.problem(str(e))
        return runstate.findings() or None, False
    except Exception as e:
        # The last line of defence: report what was found, exit 2
        log.debug("Run failed", exc_info=True)
        app_ctx.util.status(f"[!] Run failed with an unexpected error: {e.__class__.__name__}: {e} "
                           "(use --log for the traceback)")
        runstate.problem(f"unexpected error ({e.__class__.__name__})")
        return runstate.findings() or None, False
    finally:
        print_summary(app_ctx, start_time)
        throttle.set_audit_log(None)
        if engine.current().resume is not None:
            engine.current().resume.close()


def _judge_traffic(interrupted):
    """
        A scan that never got an answer, sent nothing or lost its login is not
        a clean scan.
    """
    snap = throttle.stats().snapshot()
    if not interrupted and snap["requests"] == 0 and snap["errors"] > 0:
        runstate.problem("no response was received from the target (unreachable, DNS failure, "
                         "timeouts or a broken proxy)")
    elif not interrupted and snap["requests"] == 0 and not runstate.problems():
        runstate.problem("no request was sent, so nothing was tested (check the target's parameters, "
                         "-p and --checks)")
    elif snap["errors"] >= 5 and snap["errors"] > snap["requests"]:
        runstate.problem(f"most requests failed ({snap['errors']} network errors, {snap['requests']} answered)")
    if snap["refused"]:
        runstate.problem(f"{snap['refused']} request(s) were still refused by the target (429/503) after "
                         "the retries, so they tested nothing (slow down with --max-rps)")
    if session_guard.is_dead():
        runstate.problem("the authenticated session was lost and could not be restored")


def _report(app_ctx, args, findings, out_folder, status, problems):
    """
        Print the findings, write the report folder, and return the exit code.
    """
    if findings is None:
        if out_folder is not None and engine.current().crawled is not None:
            report.write_crawl(out_folder, args.start_url, *engine.current().crawled, problems=problems)
            app_ctx.util.status(f"[+] Crawl written to {out_folder}")
        return status

    findings = app_ctx.util.collapse_duplicates(findings)
    report.print_findings_table(findings, show_tentative=getattr(args, "report_all", False))
    if out_folder is not None:
        stats = throttle.stats().snapshot()
        if status == 130:
            stats["interrupted"] = True
        if problems:
            stats["incomplete"] = problems
        try:
            report.write_reports(out_folder, args.start_url, findings, stats=stats)
            write_oob_correlation(out_folder)
            app_ctx.util.status(f"[+] Report written to {out_folder}")
        except Exception as e:
            # The scan is over and its findings are on screen: whatever went
            # wrong, say so and exit 2 rather than end on a traceback
            log.debug("Report writing failed", exc_info=True)
            app_ctx.util.status(f"[!] Failed to write report: {e}")
            status = status or 2
    return status or report.exit_code(findings)


def run_targeted_spec(app_ctx, args, spec, only_params, wordlists, announce_empty=False,
                      path_values=None):
    """
        Run every targeted check against one RequestSpec: header/cookie
        injection, the active checks, OOB, then either a JSON-body target or
        the query/form phases. Shared by single-URL mode and the --openapi
        loop. path_values (OpenAPI path parameters) are added as injection
        points for the active checks and a SQLi/XSS pass.
    """
    wl_paths_params, wl_xss, wl_sqli = wordlists

    # One gate for every targeted check: nothing is sent to a target that
    # --scope excludes, or that the safety denylist or --safe blocks.
    if not target_allowed(app_ctx, spec.url) or not fields_allowed(app_ctx, spec):
        return []

    # The login already failed for good (an earlier --openapi operation)
    if session_guard.is_dead():
        return []

    extra = run_inject_points(app_ctx, args, spec, wl_sqli, wl_xss)
    active = run_active_checks(app_ctx, args, spec, only_params)
    oob = run_oob_checks(app_ctx, args, spec, only_params)
    path_hits = run_path_param_checks(app_ctx, args, spec, path_values, wl_sqli, wl_xss)

    query_hits = fuzz_query_points(app_ctx, args, spec, only_params, wordlists)

    extras = extra + active + oob + path_hits + query_hits

    # The session is lost: the rest would only fuzz logged-out pages
    if session_guard.is_dead():
        return extras

    if spec.json_body is not None:
        main = run_json_target(app_ctx, args, spec, only_params, wl_sqli, wl_xss)
        return (main or []) + extras

    endpoints, forms, base = targeting.build_targets(spec, only_params=only_params)
    if not endpoints and not forms:
        if extras:
            return extras
        if announce_empty:
            app_ctx.util.status("[-] No parameters to target. Provide a URL with a query string, "
                               "--data, or -r a request file (or put FUZZ in the URL for a single marker).")
        return []

    app_ctx.util.status(f"[+] Targeting {spec.method} {spec.url}\n")
    main = run_phases(app_ctx, args, endpoints, forms, base,
                      (wl_paths_params, wl_xss, wl_sqli))
    return (main or []) + extras


def run_openapi(app_ctx, args, wordlists):
    """
        Import an OpenAPI 3 / Swagger 2 spec and fuzz every operation whose
        method is allowed (GET and HEAD by default). Each operation becomes a
        RequestSpec run through run_targeted_spec.
    """
    from .. import openapi

    methods = [m.strip().upper() for m in (args.openapi_methods or "GET,HEAD").split(",") if m.strip()]
    base_url = getattr(args, "base_url", None)
    # -H/--cookie are for the target. The spec's own host is only known to be
    # that when --base-url or a --scope says so.
    if base_url:
        same_host = throttle.origin(base_url) == throttle.origin(args.openapi)
    else:
        same_host = app_ctx.scope.names_host(args.openapi)
    try:
        spec = openapi.load_spec(args.openapi, session=throttle.build_session(for_target=same_host))
        targets = openapi.specs_from_openapi(spec, base_url=base_url, methods=methods, source=args.openapi)
    except openapi.OpenAPIError as e:
        app_ctx.util.status(f"[!] OpenAPI import failed: {e}")
        if not same_host and (throttle.target_headers() or throttle.target_cookies()):
            app_ctx.util.status("[!] -H/--cookie were not sent to the spec's host. If it is the target, "
                               "name it with --base-url or --scope.")
        runstate.problem(f"OpenAPI import failed: {e}")
        return []

    risky = [m for m in methods if m not in ("GET", "HEAD")]
    note = (f" including state-changing methods ({', '.join(risky)})" if risky else "")
    app_ctx.util.status(f"[+] OpenAPI: {len(targets)} operation(s) to test "
                       f"({', '.join(methods)}){note}\n")

    only_params = split_params(getattr(args, "param", None))
    _report_unknown_params(only_params, {
        name for s, meta in targets
        for name in [*s.query_values, *s.body_values, *meta["values"], *(f"path:{v}" for v in meta["values"])]})

    def expected(url):
        return openapi.host_is_expected(url, args.openapi, base_url, app_ctx.scope.names_host(url))

    # The servers are only known now, so a public one the first prompt did not
    # show is confirmed before anything is sent to it
    asked = hosts_needing_authorisation(args)
    servers = {(urlparse(s.url).hostname or "").lower() for s, _meta in targets if expected(s.url)}
    if not confirm_hosts(app_ctx, args, sorted(h for h in servers if not is_local_host(h) and h not in asked)):
        return []

    all_findings = []
    before = throttle.stats().snapshot()
    for spec_obj, path_meta in targets:
        if not expected(spec_obj.url):
            host = urlparse(spec_obj.url).netloc
            if runstate.once(f"openapi-host:{host}"):
                app_ctx.util.status(f"[!] The spec sends requests to {host}, which you did not name. Nothing was "
                                   f"sent there. If it is your target, add --base-url or --scope \"{host}\".")
                runstate.problem(f"the spec's server {host} was not named with --base-url or --scope, "
                                 "so its operations were not tested")
            continue
        try:
            targeting.check_method(spec_obj)
        except ValueError as e:
            app_ctx.util.status(f"[!] Skipping {spec_obj.method} {spec_obj.url}: {e}")
            # HEAD is in the default methods and has no body to look at anyway
            if spec_obj.method != "HEAD":
                runstate.problem(f"{spec_obj.method} operations without a JSON body are not supported, "
                                 "so they were not tested")
            continue
        if path_meta["unsupported_body"]:
            app_ctx.util.status(f"[!] {spec_obj.method} {spec_obj.url}: its {path_meta['unsupported_body']} body is "
                               "not supported, so only its other parameters are tested")
            runstate.problem(f"{path_meta['unsupported_body']} request bodies in the spec are not supported, "
                             "so they were not tested")
        # The headers and cookies the operation declares go with every check
        throttle.set_operation(spec_obj.headers, spec_obj.cookies)
        # The start URL can be the spec file: re-login where the operation lives
        session_guard.login_at(spec_obj.url)
        all_findings += run_targeted_spec(app_ctx, args, spec_obj, only_params, wordlists,
                                          path_values=path_meta) or []
    throttle.set_operation()
    after = throttle.stats().snapshot()
    if targets and (before["requests"], before["errors"]) == (after["requests"], after["errors"]):
        runstate.problem("no operation had a parameter the selected checks can test, so nothing was sent")
    return all_findings


def _report_unknown_params(only_params, known):
    """
        A -p name the target does not have tests nothing: never a clean scan.
    """
    missing = sorted(set(only_params or []) - set(known))
    if missing:
        runstate.problem(f"-p {', '.join(missing)}: the target has no such parameter")


def _dispatch(args, app_ctx):
    """
        Pick the mode: an OpenAPI import, a crawl, a FUZZ marker or one target
    """
    # One list for every check, or a specific one each
    wordlist = app_ctx.util.sort_wordlist(args.wordlist) if args.wordlist else None
    wordlists = tuple((app_ctx.util.sort_wordlist(name) if name else None) or wordlist
                      for name in (args.pwordlist, args.xwordlist, args.swordlist))

    if getattr(args, "openapi", None):
        return run_openapi(app_ctx, args, wordlists)

    if args.use_crawler:
        return _run_crawl(app_ctx, args, wordlists)

    if getattr(args, "mine", False):
        app_ctx.util.status("[!] --mine needs --use-crawler to have pages to mine; ignoring --mine")

    if args.start_url and "FUZZ" in args.start_url:
        return run_marker(app_ctx, args, wordlists[0], wordlists[1])

    try:
        spec = engine.current().request_spec or targeting.spec_from_args(args)
        targeting.check_method(spec)
    except ValueError as e:
        app_ctx.util.status(f"[!] {e}. Not starting the scan.")
        runstate.problem(str(e))
        return []
    only_params = split_params(getattr(args, "param", None))
    _report_unknown_params(only_params, [*spec.query_values, *spec.body_values])
    return run_targeted_spec(app_ctx, args, spec, only_params, wordlists, announce_empty=True)


def _run_crawl(app_ctx, args, wordlists):
    """
        Crawl from the start URL, then fuzz what was found. None when only the
        crawl was asked for.
    """
    # The start page is requested too, so it has to be in scope itself
    if not target_allowed(app_ctx, args.start_url):
        return []

    if fuzzing(args):
        app_ctx.util.status("\n[+] Using crawler to discover endpoints and forms...")
    crawler = app_ctx.craw.create(
        kind=crawler_mode(app_ctx, args),
        max_pages=args.max_pages,
        rate_limit=args.rate_limit,
        headless=not args.no_headless,
        auth=args.auth,
        login_username=args.username,
        login_password=args.password,
        login_path=args.login_path,
        ctx=app_ctx
    )
    endpoints, forms = crawler.run(args.start_url)
    _report_crawl(app_ctx, args, endpoints, forms)
    if not fuzzing(args):
        engine.current().crawled = (endpoints, forms)
        return None

    # Derive base url for relative links
    parsed = urlparse(args.start_url)
    base = f"{parsed.scheme}://{parsed.netloc}"

    mined = []
    if getattr(args, "mine", False):
        endpoints, mined = run_mining(app_ctx, args, endpoints, base)

    app_ctx.util.status("[+] Beginning fuzzing... \n")
    main = run_phases(app_ctx, args, endpoints, forms, base, wordlists)
    # Active checks and OOB over the crawled endpoints (targeted mode runs
    # these on the single target; here they cover the whole crawl).
    active_oob = run_active_oob_crawl(app_ctx, args, endpoints, base, forms)
    return (main or []) + mined + active_oob
