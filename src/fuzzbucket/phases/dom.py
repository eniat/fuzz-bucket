import logging
import threading
from uuid import uuid4

from ..phases.fuzzer_phases import FuzzerPhase, PhaseContext

log = logging.getLogger(__name__)

class DomXSSPhase(FuzzerPhase):
    """
        Runs the dom fuzzer with the given args
    """


    @property
    def name(self):
        return "XSS dom"


    def run(self, ctx: PhaseContext):
        """
            For the running of the Dom Phase
        """

        args = ctx.args
        run_token = f"XSSCanary-{uuid4().hex[:8]}"

        forms = ctx.raw_forms or []
        endpoints = ctx.endpoints or []
        if not forms and not endpoints:
            return []

        # Check for endpoints and Forms if not set False
        if not forms and not endpoints:
            return []

        ctx.runtime.util.status("\n[+] Running Dom XSS on discovered forms/endpoints...\n")
        dom_sess_pool = []
        dom_sess = None
        try:
            dom_sess_pool = ctx.runtime.auth.build_sessions(args.auth, args.username, args.password, args.start_url, args.login_path,
                                        desired_tasks=1,
                                        threads_per_sess=1,
                                        max_sess=1,
                                        pool_headroom=0
                                        )
            dom_sess = dom_sess_pool[0] if dom_sess_pool else None
        except Exception:
            log.debug("Session pool build failed", exc_info=True)

        try:
            bail = threading.Event() if args.bail_on_hit else None
            xss_dom_fuzzer = ctx.runtime.fuzz.create(
                "xss_dom",
                base_url=args.start_url,
                headless=not args.no_headless,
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

        except Exception:
            log.debug("DOM phase failed", exc_info=True)
            return []

        finally:
            if dom_sess_pool:
                for sess in dom_sess_pool:
                    try:
                        sess.close()
                    except Exception:
                        log.debug("Session close failed (dom)", exc_info=True)
