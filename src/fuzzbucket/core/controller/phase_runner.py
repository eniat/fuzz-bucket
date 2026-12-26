"""
    The fuzzing phases (endpoints, forms, DOM): which ones a run needs, and
    running them over a set of endpoints and forms.
"""
import logging
from urllib.parse import urljoin

from ...phases.dom import DomXSSPhase
from ...phases.endpoints import EndpointsPhase
from ...phases.forms import FormsPhase
from ...phases.fuzzer_phases import PhaseContext
from ...runtime import runstate, session_guard

log = logging.getLogger(__name__)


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
        # The login failed or the session is lost for good: already reported
        if session_guard.is_dead():
            break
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
