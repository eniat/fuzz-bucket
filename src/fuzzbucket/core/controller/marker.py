"""
    FUZZ marker mode: one point in the URL, chosen by hand.
"""
from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from ...runtime import runstate, session_guard
from ...runtime.context import AppContext
from ..run_options import Options
from .gates import target_allowed

if TYPE_CHECKING:
    from ...core.reporting import Finding


def _warn_unsupported(app_ctx: AppContext, args: Options, in_query: bool) -> None:
    """
        Name the selected checks that cannot work with the marker where it is
    """
    unsupported = [name for name, on in (
        ("sqli", args.fuzz_sqli), ("sqli-blind", args.fuzz_sqli_b),
        ("xss-stored", args.xss_stored), ("xss-dom", args.xss_dom),
        ("cmdi", args.fuzz_cmdi), ("ssti", args.fuzz_ssti),
        ("redirect", args.fuzz_redirect), ("crlf", args.fuzz_crlf),
        ("--oob-host", args.oob_host),
        ("--inject-header", args.inject_header),
        ("--inject-cookie", args.inject_cookie),
    ) if on]
    if unsupported or args.all:
        app_ctx.util.status(
            "[!] A FUZZ marker in the URL only works with xss, traversal and traversal-params. "
            "Drop FUZZ to run the other checks on the params/body, or add --use-crawler.")
    if unsupported:
        runstate.problem(f"{', '.join(unsupported)} did not run: not supported with a FUZZ marker in the URL")
    if (args.xss_params or args.fuzz_params) and not in_query:
        runstate.problem("xss and traversal-params need FUZZ in the query string (?name=FUZZ), so they did not run")


def run_marker(app_ctx: AppContext, args: Options, wordlist_paths_params: Path | None,
               wordlist_xss: Path | None) -> list[Finding]:
    """
        A single point marked with FUZZ in the URL: xss and traversal-params in
        the query string, traversal in the path.
    """
    if not target_allowed(app_ctx, args.start_url.replace("FUZZ", "")):
        return []

    # Where the marker is decides what it can test
    parsed = urlparse(args.start_url)
    in_query = "FUZZ" in parsed.query
    _warn_unsupported(app_ctx, args, in_query)

    def fuzz(kind: str, wordlist: Path | None, runs: Iterable[dict[str, Any]] = ({},)) -> Any:
        fuzzer = app_ctx.fuzz.create(
            kind,
            base_url=args.start_url,
            wordlist_path=wordlist,
            session=None,
            auth=args.auth,
            login_username=args.username,
            login_password=args.password,
            login_path=args.login_path,
            ctx=app_ctx
        )
        for run in runs:
            if session_guard.is_dead():     # the login failed, already reported
                break
            results.extend(fuzzer.run(**run) or [])
        return fuzzer

    results: list = []
    if in_query and (args.xss_params or args.all):
        fuzz("xss_param", wordlist_xss)

    if args.fuzz_paths or args.all:
        fuzzer = fuzz("path", wordlist_paths_params, [{"path": p} for p in app_ctx.util.get_parents(parsed.path)])
        results += [*fuzzer.interesting200, *fuzzer.interesting]

    if in_query and (args.fuzz_params or args.all):
        fuzz("param", wordlist_paths_params)

    return app_ctx.util.collapse_duplicates(results)
