from __future__ import annotations

import logging
import threading
from collections.abc import Sequence
from typing import TYPE_CHECKING
from uuid import uuid4

from ..phases.fuzzer_phases import FuzzerPhase, PhaseContext
from ..runtime import session_guard

if TYPE_CHECKING:
    from ..core.reporting import Finding

log = logging.getLogger(__name__)

class DomXSSPhase(FuzzerPhase):
    """
        Runs the dom fuzzer with the given args
    """


    @property
    def name(self) -> str:
        return "XSS dom"


    def run(self, ctx: PhaseContext) -> list[Finding]:
        """
            For the running of the Dom Phase
        """

        args = ctx.args
        run_token = f"XSSCanary-{uuid4().hex[:8]}"

        forms = ctx.forms or []
        endpoints = ctx.endpoints or []
        if not forms and not endpoints:
            return []

        ctx.runtime.util.status("\n[+] Running Dom XSS on discovered forms/endpoints...\n")
        dom_sess_pool: Sequence = ctx.runtime.auth.build_sessions(
            args.auth, args.username, args.password, args.start_url, args.login_path,
            desired_tasks=1,
            threads_per_sess=1,
            max_sess=1,
            pool_headroom=0
        )
        dom_sess = dom_sess_pool[0] if dom_sess_pool else None

        # No login, already reported: fuzzing logged-out pages proves nothing
        if session_guard.is_dead():
            return []

        try:
            bail = threading.Event() if args.bail_on_hit else None
            xss_dom_fuzzer = ctx.runtime.fuzz.create(
                "xss_dom",
                base_url=args.start_url,
                headless=ctx.cfg["crawler"]["headless_default"],
                session=dom_sess,
                auth=args.auth,
                login_username=args.username,
                login_password=args.password,
                login_path=args.login_path,
                token=run_token,
                bail_event=bail,
                ctx=ctx.runtime
            )

            findings = xss_dom_fuzzer.run(ctx) or []
            return findings

        finally:
            if dom_sess_pool:
                for sess in dom_sess_pool:
                    sess.close()
