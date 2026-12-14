import threading
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, urljoin, quote
from pathlib import PurePosixPath
from uuid import uuid4

from ..phases.fuzzer_phases import FuzzerPhase, PhaseContext
from ..runtime import console

log = logging.getLogger(__name__)


def _per_param_urls(fullUrl, params, endpo, util):
    """
        One URL per fuzzable param, with FUZZ in that param only and every other
        param kept at its captured value (or '1'). Honours -p (fuzz_only) and
        the field skip list, so a param the operator excluded is never touched.
    """
    fuzzOnly = endpo.get("fuzz_only")
    vals = endpo.get("values") or {}
    if fuzzOnly:
        targets = [p for p in params if p in fuzzOnly]
    else:
        targets = [p for p in params if util.is_fuzzable_field(p)]
    out = []
    for target in targets:
        query = "&".join(
            f"{quote(str(p), safe='')}=" + ("FUZZ" if p == target else quote(str(vals.get(p, "1")), safe=""))
            for p in params)
        out.append((target, f"{fullUrl}?{query}" if "?" not in fullUrl else f"{fullUrl}&{query}"))
    return out

class EndpointsPhase (FuzzerPhase):
    """
        Runs the endpoint fuzzer/s depending on args
    """

    def __init__(self, run_paths, run_params, run_xss_params, wordlistPathsParams, wordlistXss,
                 run_sqli=False, wordlistSqli=None, run_sqli_b=False):
        self.run_paths = run_paths
        self.run_params = run_params
        self.run_xss_params = run_xss_params
        self.run_sqli = run_sqli
        self.run_sqli_b = run_sqli_b
        self.wordlistPathsParams = wordlistPathsParams
        self.wordlistXss = wordlistXss
        self.wordlistSqli = wordlistSqli

    @property
    def name(self):
        return "Endpoints"


    def prepare(self, ctx: PhaseContext) :
        """
            If path fuzzing then filter for unique endpoints from crawler
        """
        # Build the endpoint list
        if self.run_paths:
            uniqueUrl = {}
            for enp in ctx.endpoints:
                parsedPat = urlparse(enp["url"]).path or "/"
                baseDire = str(PurePosixPath(ctx.runtime.util.get_directories(parsedPat))).rstrip("/")

                if baseDire not in uniqueUrl:
                    uniqueUrl[baseDire] = enp

            ctx.shared["phaseEndpoints"] = list(uniqueUrl.values())
        else:
            ctx.shared["phaseEndpoints"] = ctx.endpoints

        ctx.shared.setdefault("globalVisitedPaths", set())
        ctx.shared.setdefault("globalVisitedFuzzPaths", set())
        ctx.shared.setdefault("globalVisitedLock", threading.Lock())

        # Update visited
        for epoi in ctx.shared["phaseEndpoints"]:
            pa = urlparse(epoi["url"]).path or "/"
            di = ctx.runtime.util.get_directories(pa)
            ctx.shared["globalVisitedPaths"].add(di)


    def run(self, ctx:PhaseContext):
        """
            For the running of the Endpoints Phase
        """
        # Check for wordlists if not set False
        if (self.run_paths or self.run_params) and not self.wordlistPathsParams:
            return []
        if self.run_xss_params and not self.wordlistXss:
            return []
        if (self.run_sqli or self.run_sqli_b) and not self.wordlistSqli:
            ctx.runtime.util.status("[!] SQLi on URL params needs a wordlist (--swordlist). Skipping.")
            return []

        endpoints = ctx.shared["phaseEndpoints"]

        if not endpoints:
            return []

        args = ctx.args
        cfg = ctx.cfg
        base = ctx.baseUrl
        allVulns = []

        def fuzzEndpoint(endpo, sess):
            """
                To allow for parallel calls
            """

            results = []

            rawUrl = endpo.get("url")

            if not rawUrl:
                log.debug("Endpoint missing URL, skipping: %s", endpo)
                return []

            params = endpo.get("params", [])
            fullUrl = rawUrl if rawUrl.startswith("http") else urljoin(base, rawUrl)

            if self.run_paths:

                # Path traversal fuzzing
                console.verbose(f"[Thread] Path Fuzzing: {fullUrl}")
                bail = threading.Event() if args.bail_on_hit else None

                path_fuzzer = ctx.runtime.fuzz.create(
                    "path",
                    baseUrl=fullUrl,
                    wordlistPath= self.wordlistPathsParams,
                    session=sess,
                    auth=False,
                    bailEvent=bail,
                    ctx=ctx.runtime
                )
                setattr(path_fuzzer, "visitedPaths", ctx.shared["globalVisitedPaths"])
                setattr(path_fuzzer, "visitedFuzzPaths", ctx.shared["globalVisitedFuzzPaths"])
                setattr(path_fuzzer, "lock", ctx.shared["globalVisitedLock"])

                for path in ctx.runtime.util.get_parents(urlparse(fullUrl).path):
                    path_fuzzer.run(path=path)

                vulnerablePaths = getattr(path_fuzzer, "vulnerablePaths", {})
                if vulnerablePaths:
                    results.extend(list(vulnerablePaths.values()))
                # Collected as tentative findings; the reporter hides them from
                # the console by default but keeps them in the JSON/report.
                interesting200 = getattr(path_fuzzer, "interesting200", None)
                if interesting200: results.extend(interesting200)
                interesting = getattr(path_fuzzer, "interesting", None)
                if interesting: results.extend(interesting)

            perParam = _per_param_urls(fullUrl, params, endpo, ctx.runtime.util) if params else []

            if self.run_params and perParam:

                # Param traversal fuzzing, one param at a time
                for target, fuzzedUrl in perParam:
                    console.verbose(f"[Thread] Param Fuzzing: {fuzzedUrl}")
                    bail = threading.Event() if args.bail_on_hit else None

                    param_fuzzer = ctx.runtime.fuzz.create(
                        "param",
                        baseUrl=fuzzedUrl,
                        wordlistPath=self.wordlistPathsParams,
                        session=sess,
                        auth=False,
                        bailEvent=bail,
                        param=target,
                        ctx=ctx.runtime
                    )

                    res = param_fuzzer.run()
                    if res:
                        results.extend(res)

            if self.run_xss_params and perParam:

                # XSS fuzzing, one param at a time
                for target, fuzzedUrl in perParam:
                    runToken = f"XSSCanary-{uuid4().hex[:8]}"
                    console.verbose(f"[Thread] XSS Param Fuzzing: {fuzzedUrl}")
                    bail = threading.Event() if args.bail_on_hit else None

                    xss_param_fuzzer = ctx.runtime.fuzz.create(
                        "xss_param",
                        baseUrl=fuzzedUrl,
                        wordlistPath=self.wordlistXss,
                        session=sess,
                        auth=False,
                        token=runToken,
                        bailEvent=bail,
                        param=target,
                        ctx=ctx.runtime
                    )

                    res = xss_param_fuzzer.run()

                    if res:
                        results.extend(res)

            if self.run_sqli and params:

                # SQLi fuzzing of URL query params (per-param attribution)
                console.verbose(f"[Thread] SQLi Param Fuzzing: {fullUrl}")
                bail = threading.Event() if args.bail_on_hit else None

                sqli_param_fuzzer = ctx.runtime.fuzz.create(
                    "sqli_param",
                    baseUrl=fullUrl,
                    wordlistPath=self.wordlistSqli,
                    session=sess,
                    auth=False,
                    bailEvent=bail,
                    ctx=ctx.runtime
                )

                sqliEp = {"url": fullUrl, "method": "GET", "params": params}
                if endpo.get("fuzz_only"):
                    sqliEp["fuzz_only"] = endpo.get("fuzz_only")
                if endpo.get("values"):
                    sqliEp["values"] = endpo.get("values")
                res = sqli_param_fuzzer.run({"endpoints": [sqliEp]})

                if res:
                    results.extend(res)

            if self.run_sqli_b and params:

                # Blind SQLi (boolean + timing) on GET query params. A crawled
                # GET endpoint is otherwise only seen by the error/content
                # fuzzer; time-based bugs with no content difference (and the
                # blind fuzzer is ungated, so it never needed the reactivity
                # gate) are only reached by giving the params form-shaped input,
                # exactly as targeted mode does.
                console.verbose(f"[Thread] SQLi Blind Param Fuzzing: {fullUrl}")
                bail = threading.Event() if args.bail_on_hit else None

                sqli_blind_fuzzer = ctx.runtime.fuzz.create(
                    "sqli_blind",
                    baseUrl=fullUrl,
                    wordlistPath=self.wordlistSqli,
                    session=sess,
                    auth=False,
                    bailEvent=bail,
                    ctx=ctx.runtime
                )

                blindForm = {"url": fullUrl, "method": "GET", "formFields": params}
                if endpo.get("fuzz_only"):
                    blindForm["fuzz_only"] = endpo.get("fuzz_only")
                if endpo.get("values"):
                    blindForm["values"] = endpo.get("values")
                res = sqli_blind_fuzzer.run({"forms": [blindForm]})

                if res:
                    results.extend(res)

            return results

        modes = [m for m, on in (("paths", self.run_paths), ("params", self.run_params), ("xss-params", self.run_xss_params), ("sqli-params", self.run_sqli)) if on]
        label = "Endpoints [" + ",".join(modes) + "]" if modes else "Endpoints"

        ctx.runtime.util.status(f"\n[+] Starting threaded fuzzing on discovered endpoints... \n")
        sessPool = []
        try:
            sessPool = ctx.runtime.auth.build_sessions(args.auth, args.username, args.password, args.start_url, args.login_path,
                                     desired_tasks=len(endpoints),
                                     threads_per_sess=cfg["concurrency"]["threads_per_session"],
                                     max_sess=cfg["concurrency"].get("max_sessions_cap", None),
                                     pool_headroom=0.25
                                     )
            log.debug("Session pool size=%d (phase=endpoints)", len(sessPool))
        except Exception:
            log.debug("Session pool build failed", exc_info=True)

        try:
            with ThreadPoolExecutor(max_workers=min(len(endpoints), cfg["concurrency"]["max_workers"])) as executor:
                # Run fuzzer using threads across all endpoints assigning a session from the session pool
                futures = []
                for i, epo in enumerate(endpoints):
                    sess = sessPool[i % len(sessPool)] if sessPool else None
                    futures.append(executor.submit(fuzzEndpoint, epo, sess))

                with console.progress(len(futures), label=label) as bar:
                    for future in as_completed(futures):
                        try:
                            resu = future.result()
                        except Exception:
                            log.debug("Endpoint future failed", exc_info=True)
                            bar.update()
                            continue
                        if resu:
                            allVulns.extend(resu)
                        bar.update()
        # Close sessions and delete the pool
        finally:
            if sessPool:
                for sess in sessPool:
                    try:
                        sess.close()
                    except Exception:
                        log.debug("Session close failed", exc_info=True)
                del sessPool

        return allVulns