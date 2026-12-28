"""
    What the endpoint and the form phase share: a pool of logged-in sessions,
    one thread per target, and the way a fuzzer is built and run.
"""
import logging
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from uuid import uuid4

import requests

from ..core.reporting import Finding
from ..runtime import console, runstate, session_guard
from .fuzzer_phases import PhaseContext

log = logging.getLogger(__name__)


def new_token() -> str:
    """
        A canary of its own for each target, so a hit names what caused it
    """
    return f"XSSCanary-{uuid4().hex[:8]}"


def build_fuzzer(ctx: PhaseContext, kind: str, url: str, wordlist: str | Path | None, sess: requests.Session | None,
                 **extra: Any) -> Any:
    """
        A fuzzer for one target on a session that is logged in already
    """
    bail = threading.Event() if ctx.args.bail_on_hit else None
    return ctx.runtime.fuzz.create(kind, base_url=url, wordlist_path=wordlist, session=sess, auth=False,
                                   bail_event=bail, ctx=ctx.runtime, **extra)


def fuzz_targets(ctx: PhaseContext, targets: list[dict[str, Any]], fuzz_one: Callable[..., list[Finding]], what: str,
                 checks: list[str]) -> list[Finding]:
    """
        Run fuzz_one(target, session) for every target in parallel and return
        all findings. what is "endpoint" or "form", checks are the short names
        for the progress bar.
    """
    label = f"{what.capitalize()}s" + (f" [{','.join(checks)}]" if checks else "")
    args, limits = ctx.args, ctx.cfg["concurrency"]
    sessions = ctx.runtime.auth.build_sessions(args.auth, args.username, args.password, args.start_url, args.login_path,
                                               desired_tasks=len(targets),
                                               threads_per_sess=limits["threads_per_session"],
                                               max_sess=limits.get("max_sessions_cap", None),
                                               pool_headroom=0.25)

    # No login, already reported: fuzzing logged-out pages proves nothing
    if session_guard.is_dead():
        return []

    findings: list[Finding] = []
    try:
        with ThreadPoolExecutor(max_workers=min(len(targets), limits["max_workers"])) as executor:
            futures = [executor.submit(fuzz_one, target, sessions[i % len(sessions)] if sessions else None)
                       for i, target in enumerate(targets)]

            with console.progress(len(futures), label=label) as bar:
                for future in as_completed(futures):
                    try:
                        findings.extend(future.result() or [])
                    except Exception:
                        # One broken target must not cost the others
                        log.debug("%s future failed", what.capitalize(), exc_info=True)
                        runstate.problem(f"a check crashed on one {what} (see --log), so it was not fully tested")
                    bar.update()
    finally:
        for sess in sessions or ():
            sess.close()

    return findings
