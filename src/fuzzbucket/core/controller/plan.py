"""
    What a run is about to do: which checks and crawler it uses, the notices
    before it starts, and the --dry-run listing.
"""
import importlib.util
from urllib.parse import urlparse

from ...runtime import engine
from .. import targeting
from .gates import fields_allowed, target_allowed
from .options import split_params


def crawler_mode(app_ctx, args):
    """
        --crawler-mode, or by default both crawlers when Selenium is there and
        the static one alone when it is not (the base install has no browser).
    """
    if args.crawler_mode:
        return args.crawler_mode
    if importlib.util.find_spec("selenium") is not None:
        return "both"
    app_ctx.util.status('[*] Selenium is not installed, so only the static crawler runs. Pages built by '
                       'JavaScript are not seen (pip install -e ".[browser]" adds the browser).')
    return "static"


def selected_checks(args):
    """The --checks tokens that are switched on, in a stable order."""
    pairs = [("sqli", args.fuzz_sqli), ("sqli-blind", args.fuzz_sqli_b),
             ("xss", args.xss_params), ("xss-forms", args.xss_forms),
             ("xss-stored", args.xss_stored), ("xss-dom", args.xss_dom),
             ("traversal", args.fuzz_paths), ("traversal-params", args.fuzz_params),
             ("cmdi", getattr(args, "fuzz_cmdi", False)), ("ssti", getattr(args, "fuzz_ssti", False)),
             ("redirect", getattr(args, "fuzz_redirect", False)), ("crlf", getattr(args, "fuzz_crlf", False))]
    return [name for name, on in pairs if on]


def fuzzing(args):
    """Whether any check is asked for, or only a crawl."""
    return bool(args.all or selected_checks(args) or any(
        getattr(args, name, None) for name in ("oob_host", "inject_header", "inject_cookie")))


def write_notices(app_ctx, args):
    """
        One-off notices about checks that change target state, so an operator
        never mistakes a run for read-only.
    """
    if getattr(args, "xss_stored", False) or getattr(args, "all", False):
        app_ctx.util.status("[*] Note: stored-XSS testing (xss-stored, part of 'all') submits payloads "
                           "that persist in the target (comments, profiles...). Leave it out of "
                           "--checks for a read-only scan.")
    if getattr(args, "use_crawler", False) and not getattr(args, "safe", False):
        app_ctx.util.status("[*] Note: the crawler submits same-site POST forms (never ones with password "
                           "fields or denylisted names) to find pages behind them. Use --safe to stop that.")
    mut = app_ctx.cfg.get("mutate")
    if mut:
        bits = ["expand"] if mut.get("expand") else []
        if mut.get("tamper"):
            bits.append("tamper=" + ",".join(mut["tamper"]))
        app_ctx.util.status(f"[*] Payload mutation on ({'; '.join(bits)}), "
                           f"capped at {mut.get('cap')} per wordlist")


def dry_run(app_ctx, args):
    """
        List what the scan would do and send nothing. Enumerates straight from
        the arguments (no crawl, no login, no network), so --dry-run is safe to
        point at anything before committing to real traffic.
    """
    say = app_ctx.util.status
    scope = app_ctx.scope
    checks = selected_checks(args) or (["all"] if args.all else [])
    say("[dry-run] No requests will be sent. This is the plan:\n")

    if getattr(args, "openapi", None):
        say(f"  Mode:    OpenAPI import from {args.openapi}")
        say(f"  Methods: {args.openapi_methods or 'GET,HEAD'}")
    elif args.use_crawler:
        then = "then fuzz what is found" if fuzzing(args) else "no fuzzing"
        say(f"  Mode:    crawl from {args.start_url} ({crawler_mode(app_ctx, args)}), {then}")
        say(f"  Limits:  up to {args.max_pages} pages")
        if not args.safe:
            say("  Forms:   POST forms on the site are submitted once each (--safe stops that)")
    else:
        say(f"  Mode:    targeted, {args.start_url}")
        for where, names in dry_run_points(args):
            if names:
                say(f"  {where}: {', '.join(names)}")

    say(f"  Checks:  {', '.join(checks) if checks else '(none selected)'}")
    if getattr(args, "max_requests", None):
        say(f"  Budget:  at most {args.max_requests} requests")
    if getattr(args, "max_time", None):
        say(f"  Budget:  at most {args.max_time} of wall-clock time")
    say(f"  Scope:   {scope_summary(scope, args)}")
    if not dry_run_allowed(app_ctx, args):
        raise ValueError("The target is not allowed")
    say("\n[dry-run] Nothing was sent. Drop --dry-run to run it.")
    return []


def dry_run_allowed(app_ctx, args):
    """
        The gates the real run applies before it sends anything. What an
        OpenAPI spec asks for is only known once it has been read.
    """
    if getattr(args, "openapi", None):
        return True
    if args.use_crawler or "FUZZ" in (args.start_url or ""):
        return target_allowed(app_ctx, args.start_url.replace("FUZZ", ""))
    spec = engine.current().request_spec or targeting.spec_from_args(args)
    targeting.check_method(spec)
    return target_allowed(app_ctx, spec.url) and fields_allowed(app_ctx, spec)


def dry_run_points(args):
    """(label, names) of the injection points a targeted run would fuzz."""
    if "FUZZ" in (args.start_url or ""):
        part = "query" if "FUZZ" in urlparse(args.start_url).query else "path"
        return [(f"FUZZ in the {part}", [args.start_url])]
    spec = engine.current().request_spec or targeting.spec_from_args(args)
    only = set(split_params(getattr(args, "param", None)) or [])
    def keep(names):
        return [n for n in names if not only or n in only]
    points = [("Query params", keep(list(spec.query_values)))]
    if spec.json_body is not None:
        leaves = targeting.json_leaf_paths(spec.json_body)
        points.append(("JSON leaves", keep([targeting.json_path_str(p) for p in leaves])))
    else:
        points.append(("Body fields", keep(list(spec.body_values))))
    points.append(("Headers", list(getattr(args, "inject_header", None) or [])))
    points.append(("Cookies", list(getattr(args, "inject_cookie", None) or [])))
    return points


def scope_summary(scope, args):
    bits = []
    if getattr(args, "scope", None):
        bits.append("only " + ", ".join(args.scope))
    if getattr(args, "exclude", None):
        bits.append("never " + ", ".join(args.exclude))
    bits.append("--safe (no state-changing forms)" if getattr(args, "safe", False)
                else "the built-in safety denylist")
    return "; ".join(bits)
