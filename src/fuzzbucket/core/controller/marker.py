"""
    FUZZ marker mode: one point in the URL, chosen by hand.
"""
from urllib.parse import urlparse

from ...runtime import runstate, session_guard
from .gates import target_allowed


def run_marker(app_ctx, args, wordlist_paths_params, wordlist_xss):
    """
        A single point marked with FUZZ in the URL: xss and traversal-params in
        the query string, traversal in the path.
    """
    if not target_allowed(app_ctx, args.start_url.replace("FUZZ", "")):
        return []
    unsupported = [name for name, on in (
        ("sqli", args.fuzz_sqli), ("sqli-blind", args.fuzz_sqli_b),
        ("xss-stored", args.xss_stored), ("xss-dom", args.xss_dom),
        ("cmdi", args.fuzz_cmdi), ("ssti", args.fuzz_ssti),
        ("redirect", args.fuzz_redirect), ("crlf", args.fuzz_crlf),
        ("--oob-host", getattr(args, "oob_host", None)),
        ("--inject-header", getattr(args, "inject_header", None)),
        ("--inject-cookie", getattr(args, "inject_cookie", None)),
    ) if on]
    if unsupported or args.all:
        app_ctx.util.status(
            "[!] A FUZZ marker in the URL only works with xss, traversal and traversal-params. "
            "Drop FUZZ to run the other checks on the params/body, or add --use-crawler.")
    if unsupported:
        runstate.problem(f"{', '.join(unsupported)} did not run: not supported with a FUZZ marker in the URL")

    # Where the marker is decides what it can test
    in_query = "FUZZ" in urlparse(args.start_url).query
    fuzz_xss, fuzz_params = args.xss_params or args.all, args.fuzz_params or args.all
    if (args.xss_params or args.fuzz_params) and not in_query:
        runstate.problem("xss and traversal-params need FUZZ in the query string (?name=FUZZ), so they did not run")

    results = []

    if fuzz_xss and in_query:

        fuzzer = app_ctx.fuzz.create(
            "xss_param",
            base_url=args.start_url,
            wordlist_path=wordlist_xss,
            session=None,
            auth=args.auth,
            login_username=args.username,
            login_password=args.password,
            login_path=args.login_path,
            ctx=app_ctx
        )

        if not session_guard.is_dead():     # the login failed, already reported
            results.extend(fuzzer.run() or [])

    if args.fuzz_paths or args.all:
        fuzzer = app_ctx.fuzz.create(
            "path",
            base_url=args.start_url,
            wordlist_path=wordlist_paths_params,
            session=None,
            login_username=args.username,
            login_password=args.password,
            login_path=args.login_path,
            auth=args.auth,
            ctx = app_ctx
        )

        for p in app_ctx.util.get_parents(urlparse(args.start_url).path):
            res = [] if session_guard.is_dead() else (fuzzer.run(path=p) or [])
            results.extend(res)

        interesting200 = getattr(fuzzer, "interesting200", None)
        if interesting200:
            results.extend(interesting200)
        interesting = getattr(fuzzer, "interesting", None)
        if interesting:
            results.extend(interesting)

    if fuzz_params and in_query:
        fuzzer = app_ctx.fuzz.create(
            "param",
            base_url=args.start_url,
            wordlist_path=wordlist_paths_params,
            session=None,
            auth=args.auth,
            login_username=args.username,
            login_password=args.password,
            login_path=args.login_path,
            ctx=app_ctx
        )
        if not session_guard.is_dead():
            results.extend(fuzzer.run() or [])

    return app_ctx.util.collapse_duplicates(results)
