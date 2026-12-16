"""
    Run orchestration: build the context, crawl, run the fuzzing phases and
    the extra checks, then report. run() is the single entry point.
"""
import logging
import time
from urllib.parse import urljoin, urlparse

from ... import __version__
from ...adapters.auth_default import DefaultAuth
from ...adapters.base_default import DefaultBase
from ...adapters.craw_default import DefaultCraw
from ...adapters.dete_default import DefaultDete
from ...adapters.fuzz_default import DefaultFuzz
from ...adapters.prob_default import DefaultProb
from ...adapters.repo_default import DefaultRepo
from ...adapters.util_default import DefaultUtil
from ...phases.dom import DomXSSPhase
from ...phases.endpoints import EndpointsPhase
from ...phases.forms import FormsPhase
from ...phases.fuzzer_phases import PhaseContext
from ...runtime import console, runstate, session_guard, throttle
from ...runtime.context import AppContext
from ...runtime.logging_setup import setup_logging
from .. import report, targeting
from ..scope import Scope, ScopeError
from ..utility import get_cfg, reset_cfg
from .active import run_active_oob_crawl, write_oob_correlation
from .discovery import run_mining
from .options import (
    apply_checks,
    apply_overrides,
    parse_cookies,
    parse_headers,
    preflight_proxy,
    prompt_password,
    split_params,
    wordlist_defaults,
)
from .targeted import (
    run_active_checks,
    run_inject_points,
    run_json_target,
    run_oob_checks,
    run_path_param_checks,
)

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


def print_summary(app_ctx, start_time):
    """
        One line run summary so the pacing and request volume are visible
    """
    elapsed = max(0.0, time.monotonic() - start_time)
    snap = throttle.STATS.snapshot()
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
        app_ctx.repo.crawler_print(endpoints, forms)
    else:
        app_ctx.util.status(f"[+] Crawled {len(endpoints or [])} endpoint(s) and {len(forms or [])} form(s) "
                           "(use -v for the full list)")


def _build_phases(args, wl_paths_params, wl_xss, wl_sqli):
    """
        The ordered phase list for a run (shared by crawl and targeted modes)
    """
    phases = []

    if getattr(args, "all", False):
        phases.append(FormsPhase(run_xss_forms=False, run_xss_stored=False, run_sqli=False, run_sqli_b=True, wordlist_xss=wl_xss, wordlist_sqli=wl_sqli))
        phases.append(FormsPhase(run_xss_forms=False, run_xss_stored=False, run_sqli=True, run_sqli_b=False, wordlist_xss=wl_xss, wordlist_sqli=wl_sqli))
        # Blind SQLi on crawled GET endpoints (targeted mode covers these via a
        # synthetic form, so only wire it when crawling to avoid double probes).
        phases.append(EndpointsPhase(run_paths=False, run_params=False, run_xss_params=False, run_sqli=True,
                                     run_sqli_b=getattr(args, "use_crawler", False),
                                     wordlist_paths_params=wl_paths_params, wordlist_xss=wl_xss, wordlist_sqli=wl_sqli))
        phases.append(EndpointsPhase(run_paths=False, run_params=False, run_xss_params=True, wordlist_paths_params=wl_paths_params, wordlist_xss=wl_xss))
        phases.append(FormsPhase(run_xss_forms=True, run_xss_stored=False, run_sqli=False, run_sqli_b=False, wordlist_xss=wl_xss, wordlist_sqli=wl_sqli))
        phases.append(DomXSSPhase())
        phases.append(FormsPhase(run_xss_forms=False, run_xss_stored=True, run_sqli=False, run_sqli_b=False, wordlist_xss=wl_xss, wordlist_sqli=wl_sqli))
        phases.append(EndpointsPhase(run_paths=True, run_params=False, run_xss_params=False, wordlist_paths_params=wl_paths_params, wordlist_xss=wl_xss))
        phases.append(EndpointsPhase(run_paths=False, run_params=True, run_xss_params=False, wordlist_paths_params=wl_paths_params, wordlist_xss=wl_xss))
        return phases

    # Blind SQLi on GET URL params is only needed when crawling: targeted mode
    # already builds a synthetic form from the query string, which the Forms
    # phase fuzzes blind, so wiring it here too would double the (slow) timing
    # probes. In crawl mode the GET endpoints never reach the blind fuzzer
    # otherwise, so this is the only path that time-tests them.
    endpoint_blind = args.fuzz_sqli_b and getattr(args, "use_crawler", False)

    if args.fuzz_paths or args.fuzz_params or args.xss_params or args.fuzz_sqli or endpoint_blind:
        phases.append(EndpointsPhase(
            run_paths=args.fuzz_paths, run_params=args.fuzz_params, run_xss_params=args.xss_params,
            run_sqli=args.fuzz_sqli, run_sqli_b=endpoint_blind,
            wordlist_paths_params=wl_paths_params, wordlist_xss=wl_xss, wordlist_sqli=wl_sqli))

    if args.xss_forms or args.xss_stored or args.fuzz_sqli or args.fuzz_sqli_b:
        phases.append(FormsPhase(
            run_xss_forms=args.xss_forms, run_xss_stored=args.xss_stored,
            run_sqli=args.fuzz_sqli, run_sqli_b=args.fuzz_sqli_b,
            wordlist_xss=wl_xss, wordlist_sqli=wl_sqli))

    if args.xss_dom:
        phases.append(DomXSSPhase())

    return phases


def run_phases(app_ctx, args, endpoints, forms, raw_forms, base, wordlists):
    """
        Filter forms, build the phase context and run the selected phases.
        Shared by the crawler path and the no-crawl targeted path so both get
        the same fuzzers, dedup, progress bar, proxy and throttle.
    """
    wl_paths_params, wl_xss, wl_sqli = wordlists

    scope = getattr(app_ctx, "scope", None)
    if scope is not None:
        n_e, n_f = len(endpoints), len(forms)
        endpoints = [e for e in endpoints if scope.fuzz_allows_endpoint(urljoin(base, e.get("url", "")), e.get("params"))]
        forms = [f for f in forms if scope.fuzz_allows_form(f)]
        if len(endpoints) != n_e or len(forms) != n_f:
            app_ctx.util.status(
                f"[*] Scope: fuzzing {len(endpoints)}/{n_e} endpoint(s) and {len(forms)}/{n_f} form(s); "
                "the rest are out of scope or on the safety denylist (logout/delete/reset/password/...). "
                "Use --allow to re-permit, --scope to narrow.")

    # Submit buttons are sent with their own value, never fuzzed (fuzzing a
    # button only produces noise and false positives)
    for f in forms:
        subs = set(f.get("submit_fields") or [])
        if subs and not f.get("fuzz_only"):
            keep = [x for x in f.get("form_fields", []) if x not in subs and app_ctx.util.is_fuzzable_field(x)]
            if keep:
                f["fuzz_only"] = keep

    filtered_forms = [
        f for f in forms
        if any(app_ctx.util.is_fuzzable_field(field) for field in f.get("form_fields", []))
    ]

    # Warn when a selected check has nothing to test, instead of a silent clean result
    endpoint_checks = args.fuzz_paths or args.fuzz_params or args.xss_params or args.fuzz_sqli or getattr(args, "all", False)
    form_checks = args.xss_forms or args.xss_stored or args.fuzz_sqli or args.fuzz_sqli_b or getattr(args, "all", False)
    if endpoint_checks and not endpoints:
        app_ctx.util.status("[!] Endpoint checks selected but no in-scope URL parameters were found to test.")
    if form_checks and not filtered_forms:
        app_ctx.util.status("[!] Form checks selected but no in-scope, fuzzable forms were found to test.")

    if not endpoints and not forms:
        app_ctx.util.status("[-] No endpoints or forms to fuzz.")
        if not (args.xss_forms or args.xss_stored or args.xss_dom or args.fuzz_sqli or getattr(args, "all", False)):
            return []

    phase_ctx = PhaseContext(
        args=args, cfg=app_ctx.cfg, endpoints=endpoints, forms=filtered_forms,
        raw_forms=raw_forms, base_url=base, shared={}, log=log, runtime=app_ctx,
    )

    phases = _build_phases(args, wl_paths_params, wl_xss, wl_sqli)
    if not phases:
        app_ctx.util.status("[-] No phases selected to run")
        return []

    all_vulnerabilities = []
    for phase in phases:
        try:
            phase.prepare(phase_ctx)
            out = phase.run(phase_ctx) or []
        except Exception as e:
            app_ctx.util.status(f"[!] Phase '{getattr(phase, 'name', '?')}' crashed: "
                               f"{e.__class__.__name__}: {e} (run with --log for the traceback)")
            runstate.problem(f"phase '{getattr(phase, 'name', '?')}' crashed ({e.__class__.__name__})")
            log.debug("Phase failed", exc_info=True)
            out = []
        finally:
            try:
                phase.teardown(phase_ctx)
            except Exception:
                log.debug("Phase teardown failed", exc_info=True)
        if out:
            all_vulnerabilities.extend(out)

    return app_ctx.util.collapse_duplicates(all_vulnerabilities)


def run(args):
    # Fresh config per run: overrides from an earlier run in the same process
    # (benchmark harness, tests, embedding) must not leak into this one.
    reset_cfg()
    app_ctx = build_ctx(args)
    cfg = app_ctx.cfg
    runstate.reset()

    apply_checks(args)
    prompt_password(args)
    wordlist_defaults(args)

    # A bad pattern must stop the run before any traffic: dropping it would
    # silently widen (--scope) or loosen (--exclude) what gets touched.
    try:
        app_ctx.scope = Scope(
            scope=getattr(args, "scope", None),
            exclude=getattr(args, "exclude", None),
            allow=getattr(args, "allow", None),
            safe=getattr(args, "safe", False),
        )
    except ScopeError as e:
        app_ctx.util.status(f"[!] {e}. Not starting the scan.")
        return 2

    # CLI overrides and the shared request throttle must be set before any
    # session is created by a crawler or fuzzer.
    apply_overrides(cfg, args)

    # A raw request file (-r) seeds the target plus its headers and cookies.
    # CLI --header/--cookie win over the file's values.
    headers = parse_headers(getattr(args, "header", None))
    cookies = parse_cookies(getattr(args, "cookie", None))
    args._reqspec = None
    if getattr(args, "request", None):
        try:
            with open(args.request, encoding="utf-8", errors="ignore") as f:
                args._reqspec = targeting.parse_raw_request(
                    f.read(), default_scheme=("https" if getattr(args, "ssl", False) else "http"))
            headers = {**args._reqspec.headers, **headers}
            cookies = {**args._reqspec.cookies, **cookies}
            if not args.start_url:
                args.start_url = args._reqspec.url
        except Exception as e:
            app_ctx.util.status(f"[!] Failed to read request file {args.request}: {e}")
            return 2

    # --openapi has no single start URL; label the report after the base URL
    # or the spec, so the report folder and headings still have a target.
    if not args.start_url and getattr(args, "openapi", None):
        args.start_url = getattr(args, "base_url", None) or args.openapi

    throttle.configure(cfg, headers=headers, cookies=cookies)
    # Every session follows redirects only while they stay on the same host
    # and inside --scope/--exclude/the denylist
    throttle.set_redirect_guard(throttle.scope_redirect_guard(app_ctx.scope))
    report.set_redaction(not getattr(args, "no_redact", False))

    console.configure(
        color=False if getattr(args, "no_color", False) else None,
        progress=False if getattr(args, "no_progress", False) else None,
        banner=not getattr(args, "no_banner", False),
        verbose=getattr(args, "verbose", False),
    )
    console.print_banner(__version__)

    # Detect and recover a dropped authenticated session during fuzzing
    session_guard.configure(args)

    # Report folder + per-request audit log
    out_folder = None
    if getattr(args, "out", None):
        try:
            out_folder = report.output_dir(args.out, args.start_url)
            throttle.set_audit_log(str(out_folder / "requests.jsonl"))
            app_ctx.util.status(f"[*] Writing report to {out_folder}")
        except Exception as e:
            app_ctx.util.status(f"[!] Could not create report folder under {args.out}: {e}")
            out_folder = None

    if args.log:
        setup_logging(
            level=args.log_level,
            log_file=args.log_file,
            to_console=args.log_console,
            json_mode=args.log_json,
            max_bytes=6_500_000,
            back_up_count=3)

    app_ctx.util.status("Starting run")
    if not preflight_proxy(app_ctx, args):
        throttle.set_audit_log(None)
        return 2

    _write_notices(app_ctx, args)

    mut = cfg.get("mutate")
    if mut:
        bits = []
        if mut.get("expand"):
            bits.append("expand")
        if mut.get("tamper"):
            bits.append("tamper=" + ",".join(mut["tamper"]))
        app_ctx.util.status(f"[*] Payload mutation on ({'; '.join(bits)}), "
                           f"capped at {mut.get('cap')} per wordlist")

    start_time = time.monotonic()
    findings = None
    status = 0
    interrupted = False
    try:
        findings = _dispatch(args, app_ctx)
    except KeyboardInterrupt:
        interrupted = True
        status = 130
        app_ctx.util.status("\n[!] Interrupted by user, stopping and summarising partial results...")
        findings = app_ctx.util.collapse_duplicates(runstate.findings())
    except FileNotFoundError as e:
        log.debug("Run failed", exc_info=True)
        app_ctx.util.status(f"[!] {e}")
        runstate.problem(str(e))
        findings = app_ctx.util.collapse_duplicates(runstate.findings()) or None
    except Exception as e:
        log.debug("Run failed", exc_info=True)
        app_ctx.util.status(f"[!] Run failed with an unexpected error: {e.__class__.__name__}: {e} "
                           "(use --log for the traceback)")
        runstate.problem(f"unexpected error ({e.__class__.__name__})")
        findings = app_ctx.util.collapse_duplicates(runstate.findings()) or None
    finally:
        print_summary(app_ctx, start_time)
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
        app_ctx.util.status(f"[!] Scan incomplete: {why}")
    if problems and status == 0:
        status = 2

    # Central reporting for any fuzzing run (findings is None for crawler-only)
    if findings is not None:
        findings = app_ctx.util.collapse_duplicates(findings)
        report.print_findings_table(findings, show_tentative=getattr(args, "report_all", False))
        if out_folder is not None:
            try:
                stats = throttle.STATS.snapshot()
                if interrupted:
                    stats["interrupted"] = True
                if problems:
                    stats["incomplete"] = problems
                report.write_reports(out_folder, args.start_url, findings, stats=stats)
                write_oob_correlation(args, out_folder)
                app_ctx.util.status(f"[+] Report written to {out_folder}")
            except Exception as e:
                app_ctx.util.status(f"[!] Failed to write report: {e}")
        if status == 0:
            status = report.exit_code(findings)

    return status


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
    # --scope excludes or the safety denylist blocks.
    if not _target_allowed(app_ctx, spec.url):
        return []

    extra = run_inject_points(app_ctx, args, spec, wl_sqli, wl_xss)
    active = run_active_checks(app_ctx, args, spec, only_params)
    oob = run_oob_checks(app_ctx, args, spec, only_params)
    path_hits = run_path_param_checks(app_ctx, args, spec, path_values, wl_sqli, wl_xss)

    extras = extra + active + oob + path_hits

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
    main = run_phases(app_ctx, args, endpoints, forms, forms[:], base,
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
    try:
        spec = openapi.load_spec(args.openapi, session=throttle.build_session())
        targets = openapi.specs_from_openapi(spec, base_url=getattr(args, "base_url", None), methods=methods)
    except openapi.OpenAPIError as e:
        app_ctx.util.status(f"[!] OpenAPI import failed: {e}")
        runstate.problem(f"OpenAPI import failed: {e}")
        return []

    risky = [m for m in methods if m not in ("GET", "HEAD")]
    note = (f" including state-changing methods ({', '.join(risky)})" if risky else "")
    app_ctx.util.status(f"[+] OpenAPI: {len(targets)} operation(s) to test "
                       f"({', '.join(methods)}){note}\n")

    only_params = split_params(getattr(args, "param", None))
    all_findings = []
    for spec_obj, path_meta in targets:
        try:
            targeting.check_method(spec_obj)
        except ValueError as e:
            app_ctx.util.status(f"[!] Skipping {spec_obj.method} {spec_obj.url}: {e}")
            continue
        all_findings += run_targeted_spec(app_ctx, args, spec_obj, only_params, wordlists,
                                          path_values=path_meta) or []
    return all_findings


def _target_allowed(app_ctx, url):
    scope = getattr(app_ctx, "scope", None)
    if scope is None or scope.allows_url(url):
        return True
    app_ctx.util.status(f"[!] Target {url} is out of --scope or on the safety denylist "
                       "(logout/delete/reset/password/...); nothing was sent. "
                       "Use --allow to re-permit it if it is in scope for this engagement.")
    runstate.problem("the target is out of --scope or on the safety denylist, so nothing was tested")
    return False


def _write_notices(app_ctx, args):
    """
        One-off notices about checks that change target state, so an operator
        never mistakes a run for read-only.
    """
    if getattr(args, "xss_stored", False) or getattr(args, "all", False):
        app_ctx.util.status("[*] Note: stored-XSS testing (xss-stored, part of 'all') submits payloads "
                           "that persist in the target (comments, profiles...). Leave it out of "
                           "--checks for a read-only scan.")
    if getattr(args, "use_crawler", False) and not getattr(args, "safe", False):
        app_ctx.util.status("[*] Note: the crawler submits same-site POST forms (never ones with password "
                           "fields or denylisted names) to find pages behind them. Use --safe to stop that.")


def _dispatch(args, app_ctx):

    if args.wordlist:
        args.wordlist = app_ctx.util.sort_wordlist(args.wordlist)

    # Specific wordlists
    p_wordlist = app_ctx.util.sort_wordlist(args.pwordlist) if args.pwordlist else None
    x_wordlist = app_ctx.util.sort_wordlist(args.xwordlist) if args.xwordlist else None
    s_wordlist = app_ctx.util.sort_wordlist(args.swordlist) if args.swordlist else None

    # Checks if wordlist given or falls back to base
    wordlist_paths_params = p_wordlist or args.wordlist
    wordlist_xss = x_wordlist or args.wordlist
    wordlist_sqli = s_wordlist or args.wordlist

    # --openapi imports its own targets, so it never falls through to the
    # crawler-only or single-URL branches below.
    if getattr(args, "openapi", None):
        return run_openapi(app_ctx, args, (wordlist_paths_params, wordlist_xss, wordlist_sqli))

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

        crawler = app_ctx.craw.create(
            kind=args.crawler_mode,
            max_pages=args.max_pages,
            rate_limit=args.rate_limit,
            headless= not args.no_headless,
            auth= args.auth,
            login_username = args.username,
            login_password = args.password,
            login_path = args.login_path,
            ctx=app_ctx
        )


        endpoints, forms = crawler.run(args.start_url)
        _report_crawl(app_ctx, args, endpoints, forms)
        return None

    if args.use_crawler:

        app_ctx.util.status("\n[+] Using crawler to discover endpoints and forms...")

        crawler = app_ctx.craw.create(
            kind= args.crawler_mode,
            max_pages= args.max_pages,
            rate_limit= args.rate_limit,
            headless=not args.no_headless,
            auth=args.auth,
            login_username=args.username,
            login_password=args.password,
            login_path=args.login_path,
            ctx=app_ctx
        )
        endpoints, forms = crawler.run(args.start_url)
        _report_crawl(app_ctx, args, endpoints, forms)

        # Derive base url for relative links
        parsed = urlparse(args.start_url)
        base = f"{parsed.scheme}://{parsed.netloc}"

        mine_findings = []
        if getattr(args, "mine", False):
            endpoints, mine_findings = run_mining(app_ctx, args, endpoints, base)

        app_ctx.util.status("[+] Beginning fuzzing... \n")

        main = run_phases(app_ctx, args, endpoints, forms, forms[:], base,
                          (wordlist_paths_params, wordlist_xss, wordlist_sqli))

        # Active checks and OOB over the crawled endpoints (targeted mode runs
        # these on the single target; here they cover the whole crawl).
        active_oob = run_active_oob_crawl(app_ctx, args, endpoints, base, forms)

        return (main or []) + mine_findings + active_oob

    # No crawler. If the URL carries an explicit FUZZ marker, use the legacy
    # single-point mode below; otherwise aim at the target's own params/body.
    if getattr(args, "mine", False):
        app_ctx.util.status("[!] --mine needs --use-crawler to have pages to mine; ignoring --mine")

    has_fuzz = bool(args.start_url) and "FUZZ" in args.start_url

    if not has_fuzz:
        spec = getattr(args, "_reqspec", None) or targeting.spec_from_args(args)
        only_params = split_params(getattr(args, "param", None))

        try:
            targeting.check_method(spec)
        except ValueError as e:
            app_ctx.util.status(f"[!] {e}. Not starting the scan.")
            runstate.problem(str(e))
            return []

        return run_targeted_spec(app_ctx, args, spec, only_params,
                                 (wordlist_paths_params, wordlist_xss, wordlist_sqli),
                                 announce_empty=True)

    # Legacy single-URL FUZZ marker mode
    if not _target_allowed(app_ctx, args.start_url.replace("FUZZ", "")):
        return []
    unsupported = [name for name, on in (
        ("--fuzz-sqli", args.fuzz_sqli), ("--fuzz-sqli-b", args.fuzz_sqli_b),
        ("--xss-forms", args.xss_forms), ("--xss-stored", args.xss_stored), ("--xss-dom", args.xss_dom),
    ) if on]
    if unsupported:
        app_ctx.util.status(
            f"[!] {', '.join(unsupported)} do not work with a FUZZ marker in the URL. "
            "Drop FUZZ to aim at the params/body directly, or add --use-crawler.")

    if args.xss_params:

        fuzzer = app_ctx.fuzz.create(
            "xss_param",
            base_url=args.start_url,
            wordlist_path=wordlist_xss,
            session=None,
            auth=args.auth,
            login_username=args.username,
            login_password=args.password,
            login_path=args.login_path,
            ctx=app_ctx
        )

        results = fuzzer.run()
        return app_ctx.util.collapse_duplicates(results)

    results = []

    if args.fuzz_paths:
        fuzzer = app_ctx.fuzz.create(
            "path",
            base_url=args.start_url,
            wordlist_path=wordlist_paths_params,
            session=None,
            login_username=args.username,
            login_password=args.password,
            login_path=args.login_path,
            auth=args.auth,
            ctx = app_ctx
        )

        for p in app_ctx.util.get_parents(urlparse(args.start_url).path):
            res = fuzzer.run(path=p) or []
            results.extend(res)

        interesting200 = getattr(fuzzer, "interesting200", None)
        if interesting200:
            results.extend(interesting200)
        interesting = getattr(fuzzer, "interesting", None)
        if interesting:
            results.extend(interesting)

    if args.fuzz_params:
        fuzzer = app_ctx.fuzz.create(
            "param",
            base_url=args.start_url,
            wordlist_path=wordlist_paths_params,
            session=None,
            auth=args.auth,
            login_username=args.username,
            login_password=args.password,
            login_path=args.login_path,
            ctx=app_ctx
        )
        res = fuzzer.run() or []
        results.extend(res)

    return app_ctx.util.collapse_duplicates(results)
