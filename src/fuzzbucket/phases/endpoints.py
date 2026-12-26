import logging
import threading
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import PurePosixPath
from urllib.parse import urljoin, urlparse
from uuid import uuid4

from ..core.utility import query_string
from ..phases.fuzzer_phases import FuzzerPhase, PhaseContext
from ..runtime import console, runstate, session_guard

log = logging.getLogger(__name__)


def _per_param_urls(full_url, params, endpo, util):
    """
        One URL per fuzzable param, with FUZZ in that param only and every other
        param kept at its captured value (or '1'). Honours -p (fuzz_only) and
        the field skip list, so a param the operator excluded is never touched.
    """
    fuzz_only = endpo.get("fuzz_only")
    vals = endpo.get("values") or {}
    if fuzz_only:
        targets = [p for p in params if p in fuzz_only]
    else:
        targets = [p for p in params if util.is_fuzzable_field(p)]
    out = []
    for target in targets:
        query = query_string({p: ("FUZZ" if p == target else vals.get(p, "1")) for p in params},
                             quote_keys=True)
        out.append((target, f"{full_url}?{query}" if "?" not in full_url else f"{full_url}&{query}"))
    return out

class EndpointsPhase (FuzzerPhase):
    """
        Runs the endpoint fuzzer/s depending on args
    """

    def __init__(self, run_paths, run_params, run_xss_params, wordlist_paths_params, wordlist_xss,
                 run_sqli=False, wordlist_sqli=None, run_sqli_b=False):
        self.run_paths = run_paths
        self.run_params = run_params
        self.run_xss_params = run_xss_params
        self.run_sqli = run_sqli
        self.run_sqli_b = run_sqli_b
        self.wordlist_paths_params = wordlist_paths_params
        self.wordlist_xss = wordlist_xss
        self.wordlist_sqli = wordlist_sqli
        self.path_endpoints = set()     # ids of the endpoints path fuzzing takes

    @property
    def name(self):
        return "Endpoints"


    def prepare(self, ctx: PhaseContext) :
        """
            Pick the endpoints for path fuzzing: one per directory, since it
            fuzzes the directory. Every other check looks at the parameters, so
            it gets every endpoint.
        """
        ctx.shared["phase_endpoints"] = ctx.endpoints
        unique_url = {}
        if self.run_paths:
            for enp in ctx.endpoints:
                parsed_pat = urlparse(enp["url"]).path or "/"
                base_dire = str(PurePosixPath(ctx.runtime.util.get_directories(parsed_pat))).rstrip("/")

                if base_dire not in unique_url:
                    unique_url[base_dire] = enp

        self.path_endpoints = {id(enp) for enp in unique_url.values()}

        ctx.shared.setdefault("global_visited_paths", set())
        ctx.shared.setdefault("global_visited_fuzz_paths", set())
        ctx.shared.setdefault("global_visited_lock", threading.Lock())

        # The directories themselves are not payloads
        for epoi in unique_url.values():
            pa = urlparse(epoi["url"]).path or "/"
            di = urljoin(urljoin(ctx.base_url, epoi["url"]), ctx.runtime.util.get_directories(pa))
            ctx.shared["global_visited_paths"].update((di, di.rstrip("/") + "/"))


    def run(self, ctx:PhaseContext):
        """
            For the running of the Endpoints Phase
        """
        # Check for wordlists if not set False
        if (self.run_paths or self.run_params) and not self.wordlist_paths_params:
            return []
        if self.run_xss_params and not self.wordlist_xss:
            return []
        if (self.run_sqli or self.run_sqli_b) and not self.wordlist_sqli:
            ctx.runtime.util.status("[!] SQLi on URL params needs a wordlist (--swordlist). Skipping.")
            return []

        endpoints = ctx.shared["phase_endpoints"]

        if not endpoints:
            return []

        args = ctx.args
        cfg = ctx.cfg
        base = ctx.base_url
        all_vulns = []

        def fuzz_endpoint(endpo, sess):
            """
                To allow for parallel calls
            """

            results = []

            raw_url = endpo.get("url")

            if not raw_url:
                log.debug("Endpoint missing URL, skipping: %s", endpo)
                return []

            params = endpo.get("params", [])
            full_url = raw_url if raw_url.startswith("http") else urljoin(base, raw_url)

            if self.run_paths and id(endpo) in self.path_endpoints:

                # Path traversal fuzzing
                console.verbose(f"[Thread] Path Fuzzing: {full_url}")
                bail = threading.Event() if args.bail_on_hit else None

                path_fuzzer = ctx.runtime.fuzz.create(
                    "path",
                    base_url=full_url,
                    wordlist_path= self.wordlist_paths_params,
                    session=sess,
                    auth=False,
                    bail_event=bail,
                    ctx=ctx.runtime
                )
                path_fuzzer.visited_paths = ctx.shared["global_visited_paths"]
                path_fuzzer.visited_fuzz_paths = ctx.shared["global_visited_fuzz_paths"]
                path_fuzzer.lock = ctx.shared["global_visited_lock"]

                for path in ctx.runtime.util.get_parents(urlparse(full_url).path):
                    path_fuzzer.run(path=path)

                vulnerable_paths = getattr(path_fuzzer, "vulnerable_paths", {})
                if vulnerable_paths:
                    results.extend(list(vulnerable_paths.values()))
                # Collected as tentative findings; the reporter hides them from
                # the console by default but keeps them in the JSON/report.
                interesting200 = getattr(path_fuzzer, "interesting200", None)
                if interesting200:
                    results.extend(interesting200)
                interesting = getattr(path_fuzzer, "interesting", None)
                if interesting:
                    results.extend(interesting)

            per_param = _per_param_urls(full_url, params, endpo, ctx.runtime.util) if params else []

            if self.run_params and per_param:

                # Param traversal fuzzing, one param at a time
                for target, fuzzed_url in per_param:
                    console.verbose(f"[Thread] Param Fuzzing: {fuzzed_url}")
                    bail = threading.Event() if args.bail_on_hit else None

                    param_fuzzer = ctx.runtime.fuzz.create(
                        "param",
                        base_url=fuzzed_url,
                        wordlist_path=self.wordlist_paths_params,
                        session=sess,
                        auth=False,
                        bail_event=bail,
                        param=target,
                        ctx=ctx.runtime
                    )

                    res = param_fuzzer.run()
                    if res:
                        results.extend(res)

            if self.run_xss_params and per_param:

                # XSS fuzzing, one param at a time
                for target, fuzzed_url in per_param:
                    run_token = f"XSSCanary-{uuid4().hex[:8]}"
                    console.verbose(f"[Thread] XSS Param Fuzzing: {fuzzed_url}")
                    bail = threading.Event() if args.bail_on_hit else None

                    xss_param_fuzzer = ctx.runtime.fuzz.create(
                        "xss_param",
                        base_url=fuzzed_url,
                        wordlist_path=self.wordlist_xss,
                        session=sess,
                        auth=False,
                        token=run_token,
                        bail_event=bail,
                        param=target,
                        ctx=ctx.runtime
                    )

                    res = xss_param_fuzzer.run()

                    if res:
                        results.extend(res)

            if self.run_sqli and params:

                # SQLi fuzzing of URL query params (per-param attribution)
                console.verbose(f"[Thread] SQLi Param Fuzzing: {full_url}")
                bail = threading.Event() if args.bail_on_hit else None

                sqli_param_fuzzer = ctx.runtime.fuzz.create(
                    "sqli_param",
                    base_url=full_url,
                    wordlist_path=self.wordlist_sqli,
                    session=sess,
                    auth=False,
                    bail_event=bail,
                    ctx=ctx.runtime
                )

                sqli_ep = {"url": full_url, "method": "GET", "params": params}
                if endpo.get("fuzz_only"):
                    sqli_ep["fuzz_only"] = endpo.get("fuzz_only")
                if endpo.get("values"):
                    sqli_ep["values"] = endpo.get("values")
                res = sqli_param_fuzzer.run({"endpoints": [sqli_ep]})

                if res:
                    results.extend(res)

            if self.run_sqli_b and params:

                # Blind SQLi (boolean + timing) on GET query params. A crawled
                # GET endpoint is otherwise only seen by the error/content
                # fuzzer; time-based bugs with no content difference (and the
                # blind fuzzer is ungated, so it never needed the reactivity
                # gate) are only reached by giving the params form-shaped input,
                # exactly as targeted mode does.
                console.verbose(f"[Thread] SQLi Blind Param Fuzzing: {full_url}")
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

                blind_form = {"url": full_url, "method": "GET", "form_fields": params}
                if endpo.get("fuzz_only"):
                    blind_form["fuzz_only"] = endpo.get("fuzz_only")
                if endpo.get("values"):
                    blind_form["values"] = endpo.get("values")
                res = sqli_blind_fuzzer.run({"forms": [blind_form]})

                if res:
                    results.extend(res)

            return results

        modes = [m for m, on in (("paths", self.run_paths), ("params", self.run_params), ("xss-params", self.run_xss_params), ("sqli-params", self.run_sqli)) if on]
        label = "Endpoints [" + ",".join(modes) + "]" if modes else "Endpoints"

        ctx.runtime.util.status("\n[+] Starting threaded fuzzing on discovered endpoints... \n")
        sess_pool: Sequence = []
        try:
            sess_pool = ctx.runtime.auth.build_sessions(args.auth, args.username, args.password, args.start_url, args.login_path,
                                     desired_tasks=len(endpoints),
                                     threads_per_sess=cfg["concurrency"]["threads_per_session"],
                                     max_sess=cfg["concurrency"].get("max_sessions_cap", None),
                                     pool_headroom=0.25
                                     )
            log.debug("Session pool size=%d (phase=endpoints)", len(sess_pool))
        except Exception:
            log.debug("Session pool build failed", exc_info=True)

        # No login, already reported: fuzzing logged-out pages proves nothing
        if session_guard.is_dead():
            return []

        try:
            with ThreadPoolExecutor(max_workers=min(len(endpoints), cfg["concurrency"]["max_workers"])) as executor:
                # Run fuzzer using threads across all endpoints assigning a session from the session pool
                futures = []
                for i, epo in enumerate(endpoints):
                    sess = sess_pool[i % len(sess_pool)] if sess_pool else None
                    futures.append(executor.submit(fuzz_endpoint, epo, sess))

                with console.progress(len(futures), label=label) as bar:
                    for future in as_completed(futures):
                        try:
                            resu = future.result()
                        except Exception:
                            log.debug("Endpoint future failed", exc_info=True)
                            runstate.problem("a check crashed on one endpoint (see --log), so it was not fully tested")
                            bar.update()
                            continue
                        if resu:
                            all_vulns.extend(resu)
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
