import logging
import threading
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin
from uuid import uuid4

from ..phases.fuzzer_phases import FuzzerPhase, PhaseContext
from ..runtime import console, runstate, session_guard

log = logging.getLogger(__name__)

class FormsPhase (FuzzerPhase):
    """
        Runs the forms fuzzer/s depending on args
    """

    def __init__(self, run_xss_forms, run_xss_stored, run_sqli, run_sqli_b, wordlist_xss, wordlist_sqli):
        self.run_xss_forms = run_xss_forms
        self.run_xss_stored = run_xss_stored
        self.run_sqli = run_sqli
        self.run_sqli_b = run_sqli_b
        self.wordlist_xss = wordlist_xss
        self.wordlist_sqli = wordlist_sqli

    @property
    def name(self):
        return "Forms"


    def run(self, ctx:PhaseContext):
        """
            Dor the running of the Forms Phase
        """
        args = ctx.args
        cfg = ctx.cfg
        base = ctx.base_url
        forms = ctx.forms or []
        all_vulns= []

        # Check for wordlists and Forms if not set False
        if (self.run_xss_forms or self.run_xss_stored) and not self.wordlist_xss:
            return []
        if self.run_sqli and not self.wordlist_sqli:
            return []
        if not forms:
            return []

        def fuzz_form(form, sess):
            """
                To allow for parallel calls
            """

            results = []

            full_url = form.get("url")

            if not full_url:
                log.debug("Form missing URL: %s", form.get("name") or "<no-name>")
                return []

            if  not full_url.startswith("http"):
                full_url = urljoin(base, full_url)

            if self.run_xss_forms:
                run_token = f"XSSCanary-{uuid4().hex[:8]}"

                console.verbose(f"[Thread] XSS Form Fuzzing: {full_url}")
                bail = threading.Event() if args.bail_on_hit else None

                xss_form_fuzzer = ctx.runtime.fuzz.create(
                    "xss_form",
                    base_url=full_url,
                    wordlist_path=self.wordlist_xss,
                    session=sess,
                    auth=False,
                    token=run_token,
                    bail_event=bail,
                    ctx=ctx.runtime
                )

                res = xss_form_fuzzer.run({"forms": [form]})

                if res:
                    results.extend(res)

            if self.run_xss_stored:
                run_token = f"XSSCanary-{uuid4().hex[:8]}"

                console.verbose(f"[Thread] XSS Stored Fuzzing: {full_url}")
                bail = threading.Event() if args.bail_on_hit else None

                xss_stored_fuzzer = ctx.runtime.fuzz.create(
                    "xss_stored",
                    base_url=full_url,
                    wordlist_path=self.wordlist_xss,
                    session=sess,
                    auth=False,
                    token=run_token,
                    bail_event=bail,
                    ctx=ctx.runtime
                )

                res = xss_stored_fuzzer.run({"forms": [form]})

                if res:
                    results.extend(res)

            if self.run_sqli:

                console.verbose(f"[Thread] SQLi Form Fuzzing: {full_url}")
                bail = threading.Event() if args.bail_on_hit else None

                sqli_form_fuzzer = ctx.runtime.fuzz.create(
                    "sqli",
                    base_url=full_url,
                    wordlist_path=self.wordlist_sqli,
                    session=sess,
                    auth=False,
                    bail_event=bail,
                    ctx=ctx.runtime
                )

                res = sqli_form_fuzzer.run({"forms": [form]})

                if res:
                    results.extend(res)

            if self.run_sqli_b:

                console.verbose(f"[Thread] SQLi Blind Form Fuzzing: {full_url}")
                bail = threading.Event() if args.bail_on_hit else None

                sqli_blind_fuzzer = ctx.runtime.fuzz.create(
                    "sqli_blind",
                    base_url=full_url,
                    wordlist_path=self.wordlist_sqli,
                    session=sess,
                    auth=False,
                    bail_event=bail,
                    ctx=ctx.runtime
                )

                res = sqli_blind_fuzzer.run({"forms": [form]})

                if res:
                    results.extend(res)

            return results

        modes = [m for m, on in (("xss-forms", self.run_xss_forms), ("xss-stored", self.run_xss_stored), ("sqli", self.run_sqli), ("sqli-blind", self.run_sqli_b)) if on]
        label = "Forms [" + ",".join(modes) + "]" if modes else "Forms"

        ctx.runtime.util.status("\n[+] Starting threaded fuzzing on discovered Forms... \n")
        sess_pool: Sequence = []
        try:
            sess_pool = ctx.runtime.auth.build_sessions(args.auth, args.username, args.password, args.start_url, args.login_path,
                                     desired_tasks=len(forms),
                                     threads_per_sess=cfg["concurrency"]["threads_per_session"],
                                     max_sess=cfg["concurrency"].get("max_sessions_cap", None),
                                     pool_headroom=0.25
                                     )
            log.debug("Session pool size=%d (phase=forms)", len(sess_pool))
        except Exception:
            log.debug("Session pool build failed", exc_info=True)

        # No login, already reported: fuzzing logged-out pages proves nothing
        if session_guard.is_dead():
            return []

        try:
            with ThreadPoolExecutor(max_workers=min(len(forms), cfg["concurrency"]["max_workers"])) as executor:
                # Run fuzzer using threads across all forms assigning a session from the session pool
                futures = []
                for i, form in enumerate(forms):
                    sess = sess_pool[i % len(sess_pool)] if sess_pool else None
                    futures.append(executor.submit(fuzz_form, form, sess))

                with console.progress(len(futures), label=label) as bar:
                    for future in as_completed(futures):
                        try:
                            res = future.result()
                        except Exception:
                            log.debug("Form future failed", exc_info=True)
                            runstate.problem("a check crashed on one form (see --log), so it was not fully tested")
                            bar.update()
                            continue
                        if res:
                            all_vulns.extend(res)
                        bar.update()
        # Close sessions and delete the pool
        finally:
            if sess_pool:
                for sess in sess_pool:
                    try:
                        sess.close()
                    except Exception:
                        log.debug("Session close failed", exc_info=True)
                del sess_pool

        return all_vulns
