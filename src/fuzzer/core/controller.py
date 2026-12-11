import time
import logging

from urllib.parse import urlparse

from .. import __version__
from ..core.utility import get_cfg
from ..runtime import throttle
from ..runtime import console
from ..adapters.auth_default import DefaultAuth
from ..adapters.util_default import DefaultUtil
from ..adapters.base_default import DefaultBase
from ..adapters.dete_default import DefaultDete
from ..adapters.prob_default import DefaultProb
from ..adapters.repo_default import DefaultRepo
from ..adapters.fuzz_default import DefaultFuzz
from ..adapters.craw_default import DefaultCraw
from ..adapters.llm_default import DefaultLLM
from ..runtime.context import AppContext
from ..phases.fuzzer_phases import PhaseContext
from ..phases.endpoints import EndpointsPhase
from ..phases.forms import FormsPhase
from ..phases.dom import DomXSSPhase
from ..runtime.logging_setup import setupLogging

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
                      llm=DefaultLLM(),
                      cfg= get_cfg(),args=args)

def applyOverrides(cfg, args):
    """
        Fold CLI overrides into the shared config before any session is built.
        Mutates cfg in place so every module that already holds a reference sees it.
    """
    rate = cfg.setdefault("rate", {})

    if getattr(args, "rate_limit", None) is not None:
        rate["min_interval_seconds"] = args.rate_limit
    if getattr(args, "max_rps", None) is not None:
        rate["max_rps"] = args.max_rps
    if getattr(args, "retries", None) is not None:
        rate["retries"] = args.retries
    if getattr(args, "retry_backoff", None) is not None:
        rate["retry_backoff_seconds"] = args.retry_backoff

    if getattr(args, "max_workers", None):
        cfg["concurrency"]["max_workers"] = int(args.max_workers)
    if getattr(args, "timeout", None) is not None:
        cfg["http"]["timeout_get_seconds"] = args.timeout
        cfg["http"]["timeout_post_seconds"] = args.timeout
    if getattr(args, "user_agent", None):
        cfg["http"]["user_agent"] = args.user_agent
    if getattr(args, "proxy", None):
        cfg["http"]["proxy"] = args.proxy
    if getattr(args, "insecure", False):
        cfg["http"]["verify_tls"] = False

    if getattr(args, "fuzz_all_fields", False):
        cfg["fuzz"]["fuzz_all_fields"] = True

    # Login field overrides, honoured by both HTTP and Selenium login
    selOver = {}
    if getattr(args, "login_field", None):
        selOver["username_field"] = args.login_field
    if getattr(args, "password_field", None):
        selOver["password_field"] = args.password_field
    if getattr(args, "submit_name", None):
        selOver["submit_name"] = args.submit_name
    if selOver:
        cfg.setdefault("auth", {}).setdefault("selectors_override", {}).update(selOver)


def parseHeaders(items):
    """
        Parse repeated --header "Key: Value" into a dict
    """
    out = {}
    for raw in (items or []):
        if ":" not in raw:
            log.warning("Ignoring malformed --header (expected 'Key: Value'): %s", raw)
            continue
        key, _, val = raw.partition(":")
        key = key.strip()
        if key:
            out[key] = val.strip()
    return out


def parseCookies(items):
    """
        Parse repeated --cookie "name=value" into a dict
    """
    out = {}
    for raw in (items or []):
        if "=" not in raw:
            log.warning("Ignoring malformed --cookie (expected 'name=value'): %s", raw)
            continue
        key, _, val = raw.partition("=")
        key = key.strip()
        if key:
            out[key] = val.strip()
    return out


def preflightProxy(appCtx, args):
    """
        Quick reachability check for the proxy so misconfiguration fails loudly
        and early rather than as a wall of per-request errors.
    """
    proxy = appCtx.cfg["http"].get("proxy")
    if not proxy:
        return

    verify = appCtx.cfg["http"].get("verify_tls", True)
    appCtx.util.status(f"[*] Routing all requests through proxy {proxy}"
                       + ("" if verify else " (TLS verification disabled)"))

    sess = throttle.buildSession()
    try:
        sess.get(args.start_url, timeout=appCtx.cfg["http"]["timeout_get_seconds"])
    except Exception as e:
        appCtx.util.status(f"[!] Proxy pre-flight to {args.start_url} failed: {e.__class__.__name__}. "
                           "Check the proxy is running and the address is correct"
                           + ("" if not verify else ", or pass --insecure for HTTPS through Burp") + ".")
        log.debug("Proxy preflight failed", exc_info=True)
    finally:
        try:
            sess.close()
        except Exception:
            pass


def printSummary(appCtx, startTime):
    """
        One line run summary so the pacing and request volume are visible
    """
    elapsed = max(0.0, time.monotonic() - startTime)
    snap = throttle.STATS.snapshot()
    rps = (snap["requests"] / elapsed) if elapsed > 0 else 0.0

    appCtx.util.status(
        console.colorize(
            "\n[+] Run summary: %d requests in %.1fs (%.1f req/s), "
            "%d retries, %d throttled (429/503), %d network errors"
            % (snap["requests"], elapsed, rps, snap["retries"], snap["throttled"], snap["errors"]),
            "green", "bold")
    )


def run(args):
    appCtx = build_ctx(args)
    cfg = appCtx.cfg

    # CLI overrides and the shared request throttle must be set before any
    # session is created by a crawler or fuzzer.
    applyOverrides(cfg, args)
    throttle.configure(
        cfg,
        headers=parseHeaders(getattr(args, "header", None)),
        cookies=parseCookies(getattr(args, "cookie", None)),
    )

    console.configure(
        color=False if getattr(args, "no_color", False) else None,
        progress=False if getattr(args, "no_progress", False) else None,
        banner=not getattr(args, "no_banner", False),
    )
    console.printBanner(__version__)

    if args.log:
        setupLogging(
            level=args.log_level,
            logFile=args.log_file,
            toConsole=args.log_console,
            jsonMode=args.log_json,
            maxBytes=6_500_000,
            backUpCount=3)

    appCtx.util.status("Starting run")
    preflightProxy(appCtx, args)

    startTime = time.monotonic()
    try:
        _dispatch(args, appCtx)
    except KeyboardInterrupt:
        appCtx.util.status("\n[!] Interrupted by user, stopping and summarising partial results...")
    finally:
        printSummary(appCtx, startTime)


def _dispatch(args, appCtx):

    if args.wordlist:
        args.wordlist = appCtx.util.sort_wordlist(args.wordlist)

    # Specific wordlists
    pWordlist = appCtx.util.sort_wordlist(args.pwordlist) if args.pwordlist else None
    xWordlist = appCtx.util.sort_wordlist(args.xwordlist) if args.xwordlist else None
    sWordlist = appCtx.util.sort_wordlist(args.swordlist) if args.swordlist else None

    # Checks if wordlist given or falls back to base
    wordlistPathsParams = pWordlist or args.wordlist
    wordlistXss = xWordlist or args.wordlist
    wordlistSqli = sWordlist or args.wordlist

    # if --llm is used wordlist needs to be provided
    if args.llm and not args.wordlist:
        appCtx.util.status("[-] You must provide --wordlist when using --llm.")
        return

    # If using the llm takes the wordlist and filters it based on the prompt
    if args.llm:
        try:
            appCtx.util.status(f"[+]Filtering wordlist using LLM prompt:'{args.llm}'")
            filtered = appCtx.llm.filter_ml(args.wordlist, args.llm, util=appCtx.util)

            if not filtered:
                appCtx.util.status("[-] No payloads matched the LLM prompt")
                return

            args.wordlist = filtered

            if not pWordlist:
                wordlistPathsParams = args.wordlist
            if not xWordlist:
                wordlistXss = args.wordlist
            if not sWordlist:
                wordlistSqli = args.wordlist

            appCtx.util.status(f"[+] {len(filtered)} payloads remain after filtering.\n")

        except Exception:
            appCtx.util.status("[!] Failed to apply LLM filtering")
            log.debug("Failed to apply LLM filtering", exc_info=True)
            return

    # If no fuzzer selected run crawler on its own
    if (not args.fuzz_paths
            and not args.fuzz_params
            and not args.xss_params
            and not args.xss_forms
            and not args.xss_stored
            and not args.xss_dom
            and not args.fuzz_sqli
            and not args.fuzz_sqli_b
            and not getattr(args, "all", False)):

        crawler = appCtx.craw.create(
            kind=args.crawler_mode,
            maxPages=args.max_pages,
            rateLimit=args.rate_limit,
            headless= not args.no_headless,
            auth= args.auth,
            loginUsername = args.username,
            loginPassword = args.password,
            loginPath = args.login_path,
            ctx=appCtx
        )


        endpoints, forms = crawler.run(args.start_url)

        appCtx.repo.crawler_print(endpoints, forms, output_to_file=args.output_to_file)
        if args.output_to_json:
            appCtx.repo.crawler_json(endpoints, forms, output_to_json=True)
        return

    if args.use_crawler:

        allVulnerabilities = []

        appCtx.util.status("\n[+] Using crawler to discover endpoints and forms...")

        crawler = appCtx.craw.create(
            kind= args.crawler_mode,
            maxPages= args.max_pages,
            rateLimit= args.rate_limit,
            headless=not args.no_headless,
            auth=args.auth,
            loginUsername=args.username,
            loginPassword=args.password,
            loginPath=args.login_path,
            ctx=appCtx
        )
        endpoints, forms = crawler.run(args.start_url)

        appCtx.repo.crawler_print(endpoints, forms, output_to_file=args.output_to_file)
        if args.output_to_json:
            appCtx.repo.crawler_json(endpoints, forms, output_to_json=True)

        rawForms = forms[:]

        filteredForms  = [
            f for f in forms
            if any(appCtx.util.is_fuzzable_field(field) for field in f.get("formFields", []))
        ]

        if not endpoints and not forms:

            appCtx.util.status("[-] No endpoints or forms found by crawler.")
            if not (args.xss_forms or args.xss_stored or args.xss_dom or args.fuzz_sqli or getattr(args, "all", False)):
                return

        # Derive base url for relative links
        parsed = urlparse(args.start_url)
        base = f"{parsed.scheme}://{parsed.netloc}"

        appCtx.util.status(f"[+] Beginning fuzzing... \n")

        # Build shared context
        shared = {}
        phaseCtx = PhaseContext(
            args=args,
            cfg=appCtx.cfg,
            endpoints=endpoints,
            forms=filteredForms,
            rawForms=rawForms,
            baseUrl=base,
            shared=shared,
            log=log,
            runtime= appCtx
        )

        def seqPhases(arg):

            phases= []

            # Sequential run for --all
            if getattr(arg, "all", False):

                # SQLi blind
                phases.append(FormsPhase(run_xss_forms=False, run_xss_stored=False, run_sqli=False, run_sqli_b=True, wordlistXss=wordlistXss, wordlistSqli=wordlistSqli))
                # SQLi content
                phases.append(FormsPhase(run_xss_forms=False, run_xss_stored=False, run_sqli=True, run_sqli_b=False, wordlistXss=wordlistXss, wordlistSqli=wordlistSqli))
                # XSS params
                phases.append(EndpointsPhase(run_paths=False, run_params=False, run_xss_params=True, wordlistPathsParams=wordlistPathsParams, wordlistXss=wordlistXss))
                # XSS forms
                phases.append(FormsPhase(run_xss_forms=True, run_xss_stored=False, run_sqli=False, run_sqli_b=False, wordlistXss=wordlistXss, wordlistSqli=wordlistSqli))
                # XSS DOM
                phases.append(DomXSSPhase())
                # XSS Stored
                phases.append(FormsPhase(run_xss_forms=False, run_xss_stored=True, run_sqli=False, run_sqli_b=False, wordlistXss=wordlistXss, wordlistSqli=wordlistSqli))
                # Path traversal
                phases.append(EndpointsPhase(run_paths=True, run_params=False, run_xss_params=False,wordlistPathsParams=wordlistPathsParams, wordlistXss=wordlistXss))
                # Param fuzzing
                phases.append(EndpointsPhase(run_paths=False, run_params=True, run_xss_params=False, wordlistPathsParams=wordlistPathsParams, wordlistXss=wordlistXss))

                return phases

            # Or run only selected
            if arg.fuzz_paths or arg.fuzz_params or arg.xss_params:
                phases.append(EndpointsPhase(
                    run_paths=arg.fuzz_paths,
                    run_params=arg.fuzz_params,
                    run_xss_params=arg.xss_params,
                    wordlistPathsParams=wordlistPathsParams,
                    wordlistXss=wordlistXss
                ))

            if arg.xss_forms or arg.xss_stored or arg.fuzz_sqli or arg.fuzz_sqli_b:
                phases.append(FormsPhase(
                    run_xss_forms=arg.xss_forms,
                    run_xss_stored=arg.xss_stored,
                    run_sqli=arg.fuzz_sqli,
                    run_sqli_b=arg.fuzz_sqli_b,
                    wordlistXss=wordlistXss,
                    wordlistSqli=wordlistSqli
                ))

            if arg.xss_dom:
                phases.append(DomXSSPhase())

            return phases

        selected = seqPhases(args)

        if not selected:
            appCtx.util.status("[-] No phases selected to run")
            return

        out = []
        for phase in selected:

            try:
                phase.prepare(phaseCtx)
                out = phase.run(phaseCtx) or []

            except Exception:
                log.debug("Phase failed", exc_info=True)
                out = []

            finally:
                try:
                    phase.teardown(phaseCtx)
                except Exception:
                    log.debug("Phase teardown failed", exc_info=True)
            if out:
                allVulnerabilities.extend(out)

        allVulnerabilities = appCtx.util.collapse_duplicates(allVulnerabilities)
        appCtx.repo.fuzzer_print(allVulnerabilities, output_to_file=args.output_to_file)

        if args.output_to_json:
            appCtx.repo.fuzzer_json(allVulnerabilities, output_to_json=True)
        return

    # Fuzz a single target
    if args.xss_params:

        fuzzer = appCtx.fuzz.create(
            "xss_param",
            baseUrl=args.start_url,
            wordlistPath=wordlistXss,
            session=None,
            auth=args.auth,
            loginUsername=args.username,
            loginPassword=args.password,
            loginPath=args.login_path,
            ctx=appCtx
        )

        results = fuzzer.run()
        allVulnerabilities = appCtx.util.collapse_duplicates(results)
        appCtx.repo.fuzzer_print(allVulnerabilities, output_to_file=args.output_to_file)
        if args.output_to_json:
            appCtx.repo.fuzzer_json(allVulnerabilities, output_to_json=True)
        return

    results = []

    if args.fuzz_paths:
        fuzzer = appCtx.fuzz.create(
            "path",
            baseUrl=args.start_url,
            wordlistPath=wordlistPathsParams,
            session=None,
            loginUsername=args.username,
            loginPassword=args.password,
            loginPath=args.login_path,
            auth=args.auth,
            ctx = appCtx
        )

        for p in appCtx.util.get_parents(urlparse(args.start_url).path):
            res = fuzzer.run(path=p) or []
            results.extend(res)

        if args.report_all:
            interesting200 = getattr(fuzzer, "interesting200", None)
            if interesting200:
                results.extend(interesting200)
            interesting = getattr(fuzzer, "interesting", None)
            if interesting:
                results.extend(interesting)

    if args.fuzz_params:
        fuzzer = appCtx.fuzz.create(
            "param",
            baseUrl=args.start_url,
            wordlistPath=wordlistPathsParams,
            session=None,
            auth=args.auth,
            loginUsername=args.username,
            loginPassword=args.password,
            loginPath=args.login_path,
            ctx=appCtx
        )
        res = fuzzer.run() or []
        results.extend(res)

    allVulnerabilities = appCtx.util.collapse_duplicates(results)
    appCtx.repo.fuzzer_print(allVulnerabilities, output_to_file=args.output_to_file)
    if args.output_to_json:
        appCtx.repo.fuzzer_json(allVulnerabilities, output_to_json=True)
