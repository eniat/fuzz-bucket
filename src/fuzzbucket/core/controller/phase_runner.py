"""
    The fuzzing phases (endpoints, forms, DOM): which ones a run needs, and
    running them over a set of endpoints and forms.
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin

from ...phases.dom import DomXSSPhase
from ...phases.endpoints import EndpointsPhase
from ...phases.forms import FormsPhase
from ...phases.fuzzer_phases import FuzzerPhase, PhaseContext
from ...runtime import runstate, session_guard
from ...runtime.context import AppContext, Wordlists
from ..run_options import Options

if TYPE_CHECKING:
    from ...core.reporting import Finding

log = logging.getLogger(__name__)


def _build_phases(args: Options, wl_paths_params: Path | None, wl_xss: Path | None,
                  wl_sqli: Path | None) -> list[FuzzerPhase]:
    """
        The ordered phase list for a run (shared by crawl and targeted modes)
    """
    phases: list[FuzzerPhase] = []

    # SQLi on GET URL parameters is only needed when crawling: targeted mode
    # already builds a synthetic form from the query string, which the Forms
    # phase fuzzes, so wiring it here too would send every probe twice.
    crawl = bool(args.use_crawler)

    if args.all:
        phases.append(FormsPhase(run_xss_forms=False, run_xss_stored=False, run_sqli=False, run_sqli_b=True, wordlist_xss=wl_xss, wordlist_sqli=wl_sqli))
        phases.append(FormsPhase(run_xss_forms=False, run_xss_stored=False, run_sqli=True, run_sqli_b=False, wordlist_xss=wl_xss, wordlist_sqli=wl_sqli))
        if crawl:
            phases.append(EndpointsPhase(run_paths=False, run_params=False, run_xss_params=False,
                                         run_sqli=True, run_sqli_b=True,
                                         wordlist_paths_params=wl_paths_params, wordlist_xss=wl_xss, wordlist_sqli=wl_sqli))
        phases.append(EndpointsPhase(run_paths=False, run_params=False, run_xss_params=True, wordlist_paths_params=wl_paths_params, wordlist_xss=wl_xss))
        phases.append(FormsPhase(run_xss_forms=True, run_xss_stored=False, run_sqli=False, run_sqli_b=False, wordlist_xss=wl_xss, wordlist_sqli=wl_sqli))
        phases.append(DomXSSPhase())
        phases.append(FormsPhase(run_xss_forms=False, run_xss_stored=True, run_sqli=False, run_sqli_b=False, wordlist_xss=wl_xss, wordlist_sqli=wl_sqli))
        phases.append(EndpointsPhase(run_paths=True, run_params=False, run_xss_params=False, wordlist_paths_params=wl_paths_params, wordlist_xss=wl_xss))
        phases.append(EndpointsPhase(run_paths=False, run_params=True, run_xss_params=False, wordlist_paths_params=wl_paths_params, wordlist_xss=wl_xss))
        return phases

    endpoint_sqli = args.fuzz_sqli and crawl
    endpoint_blind = args.fuzz_sqli_b and crawl

    if args.fuzz_paths or args.fuzz_params or args.xss_params or endpoint_sqli or endpoint_blind:
        phases.append(EndpointsPhase(
            run_paths=args.fuzz_paths, run_params=args.fuzz_params, run_xss_params=args.xss_params,
            run_sqli=endpoint_sqli, run_sqli_b=endpoint_blind,
            wordlist_paths_params=wl_paths_params, wordlist_xss=wl_xss, wordlist_sqli=wl_sqli))

    if args.xss_forms or args.xss_stored or args.fuzz_sqli or args.fuzz_sqli_b:
        phases.append(FormsPhase(
            run_xss_forms=args.xss_forms, run_xss_stored=args.xss_stored,
            run_sqli=args.fuzz_sqli, run_sqli_b=args.fuzz_sqli_b,
            wordlist_xss=wl_xss, wordlist_sqli=wl_sqli))

    if args.xss_dom:
        phases.append(DomXSSPhase())

    return phases


def _in_scope(app_ctx: AppContext, endpoints: list[dict[str, Any]], forms: list[dict[str, Any]],
              base: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """
        The endpoints and forms the scope and the denylist let through
    """
    scope = app_ctx.scope
    n_e, n_f = len(endpoints), len(forms)
    endpoints = [e for e in endpoints if scope.fuzz_allows_endpoint(urljoin(base, e.get("url", "")), e.get("params"))]
    forms = [f for f in forms if scope.fuzz_allows_form(f)]
    if len(endpoints) != n_e or len(forms) != n_f:
        app_ctx.util.status(
            f"[*] Scope: fuzzing {len(endpoints)}/{n_e} endpoint(s) and {len(forms)}/{n_f} form(s); "
            "the rest are out of scope or on the safety denylist (logout/delete/reset/password/...). "
            "Use --allow to re-permit, --scope to narrow.")
    return endpoints, forms


def _spare_buttons(app_ctx: AppContext, forms: list[dict[str, Any]]) -> None:
    """
        Submit buttons are sent with their own value, never fuzzed (fuzzing a
        button only produces noise and false positives)
    """
    for f in forms:
        subs = set(f.get("submit_fields") or [])
        if subs and not f.get("fuzz_only"):
            keep = [x for x in f.get("form_fields", []) if x not in subs and app_ctx.util.is_fuzzable_field(x)]
            if keep:
                f["fuzz_only"] = keep


def _nothing_to_test(app_ctx: AppContext, args: Options, endpoints: list[dict[str, Any]], forms: list[dict[str, Any]],
                     fuzzable_forms: list[dict[str, Any]]) -> bool:
    """
        Warn when a selected check has nothing to test, instead of a silent
        clean result. True when no check has anything.
    """
    endpoint_checks = (args.fuzz_paths or args.fuzz_params or args.xss_params or args.all
                       or (args.fuzz_sqli and args.use_crawler))
    form_checks = args.xss_forms or args.xss_stored or args.fuzz_sqli or args.fuzz_sqli_b or args.all
    if endpoint_checks and not endpoints:
        app_ctx.util.status("[!] Endpoint checks selected but no in-scope URL parameters were found to test.")
    if form_checks and not fuzzable_forms:
        app_ctx.util.status("[!] Form checks selected but no in-scope, fuzzable forms were found to test.")

    if endpoints or forms:
        return False
    app_ctx.util.status("[-] No endpoints or forms to fuzz.")
    return not (args.xss_forms or args.xss_stored or args.xss_dom or args.fuzz_sqli or args.all)


def _run_phase(app_ctx: AppContext, phase: FuzzerPhase, phase_ctx: PhaseContext) -> list[Finding]:
    try:
        phase.prepare(phase_ctx)
        return phase.run(phase_ctx) or []
    except Exception as e:
        # One broken phase must not cost the findings of the others
        app_ctx.util.status(f"[!] Phase '{phase.name}' crashed: "
                           f"{e.__class__.__name__}: {e} (run with --log for the traceback)")
        runstate.problem(f"phase '{phase.name}' crashed ({e.__class__.__name__})")
        log.debug("Phase failed", exc_info=True)
        return []
    finally:
        phase.teardown(phase_ctx)


def run_phases(app_ctx: AppContext, args: Options, endpoints: list[dict[str, Any]], forms: list[dict[str, Any]],
               base: str, wordlists: Wordlists) -> list[Finding]:
    """
        Filter forms, build the phase context and run the selected phases.
        Shared by the crawler path and the no-crawl targeted path so both get
        the same fuzzers, dedup, progress bar, proxy and throttle.
    """
    endpoints, forms = _in_scope(app_ctx, endpoints, forms, base)
    _spare_buttons(app_ctx, forms)
    fuzzable_forms = [
        f for f in forms
        if any(app_ctx.util.is_fuzzable_field(field) for field in f.get("form_fields", []))
    ]
    if _nothing_to_test(app_ctx, args, endpoints, forms, fuzzable_forms):
        return []

    phases = _build_phases(args, *wordlists)
    if not phases:
        app_ctx.util.status("[-] No phases selected to run")
        return []

    phase_ctx = PhaseContext(
        args=args, cfg=app_ctx.cfg, endpoints=endpoints, forms=fuzzable_forms,
        base_url=base, shared={}, log=log, runtime=app_ctx,
    )
    all_vulnerabilities: list = []
    for phase in phases:
        # The login failed or the session is lost for good: already reported
        if session_guard.is_dead():
            break
        all_vulnerabilities.extend(_run_phase(app_ctx, phase, phase_ctx))

    return app_ctx.util.collapse_duplicates(all_vulnerabilities)
