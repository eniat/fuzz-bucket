"""
    What a run is about to do: which checks and crawler it uses, the notices
    before it starts, and the --dry-run listing.
"""
from __future__ import annotations

import importlib.util
from collections.abc import Iterable
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from ...runtime import engine
from ...runtime.context import AppContext
from .. import targeting
from ..run_options import Options
from .gates import fields_allowed, target_allowed
from .options import split_params

if TYPE_CHECKING:
    from ...core.reporting import Finding
    from ...core.scope import Scope


def crawler_mode(app_ctx: AppContext, args: Options) -> str:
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


def selected_checks(args: Options) -> list[str]:
    """The --checks tokens that are switched on, in a stable order."""
    pairs = [("sqli", args.fuzz_sqli), ("sqli-blind", args.fuzz_sqli_b),
             ("xss", args.xss_params or args.xss_forms),
             ("xss-stored", args.xss_stored), ("xss-dom", args.xss_dom),
             ("traversal", args.fuzz_paths), ("traversal-params", args.fuzz_params),
             ("cmdi", args.fuzz_cmdi), ("ssti", args.fuzz_ssti),
             ("redirect", args.fuzz_redirect), ("crlf", args.fuzz_crlf)]
    return [name for name, on in pairs if on]


def fuzzing(args: Options) -> bool:
    """Whether any check is asked for, or only a crawl."""
    return bool(args.all or selected_checks(args) or any(
        getattr(args, name) for name in ("oob_host", "inject_header", "inject_cookie")))


def write_notices(app_ctx: AppContext, args: Options) -> None:
    """
        One-off notices about checks that change target state, so an operator
        never mistakes a run for read-only.
    """
    if args.xss_stored or args.all:
        app_ctx.util.status("[*] Note: stored-XSS testing (xss-stored, part of 'all') submits payloads "
                           "that persist in the target (comments, profiles...). Leave it out of "
                           "--checks for a read-only scan.")
    if args.use_crawler and not args.safe:
        app_ctx.util.status("[*] Note: the crawler submits same-site POST forms (never ones with password "
                           "fields or denylisted names) to find pages behind them. Use --safe to stop that.")
    mut = app_ctx.cfg.get("mutate")
    if mut:
        bits = ["expand"] if mut.get("expand") else []
        if mut.get("tamper"):
            bits.append("tamper=" + ",".join(mut["tamper"]))
        app_ctx.util.status(f"[*] Payload mutation on ({'; '.join(bits)}), "
                           f"capped at {mut.get('cap')} per wordlist")


def dry_run(app_ctx: AppContext, args: Options) -> list[Finding]:
    """
        List what the scan would do and send nothing. Enumerates straight from
        the arguments (no crawl, no login, no network), so --dry-run is safe to
        point at anything before committing to real traffic.
    """
    say = app_ctx.util.status
    scope = app_ctx.scope
    checks = selected_checks(args) or (["all"] if args.all else [])
    say("[dry-run] No requests will be sent. This is the plan:\n")

    if args.openapi:
        say(f"  Mode:    OpenAPI import from {args.openapi}")
        say(f"  Methods: {args.openapi_methods or 'GET,HEAD'}")
    elif args.use_crawler:
        then = "then fuzz what is found" if fuzzing(args) else "no fuzzing"
        say(f"  Mode:    crawl from {args.start_url} ({crawler_mode(app_ctx, args)}), {then}")
        say(f"  Limits:  up to {app_ctx.cfg['crawler']['max_pages_default']} pages")
        if not args.safe:
            say("  Forms:   POST forms on the site are submitted once each (--safe stops that)")
    else:
        say(f"  Mode:    targeted, {args.start_url}")
        for where, names in dry_run_points(args):
            if names:
                say(f"  {where}: {', '.join(names)}")

    say(f"  Checks:  {', '.join(checks) if checks else '(none selected)'}")
    if args.max_requests:
        say(f"  Budget:  at most {args.max_requests} requests")
    if args.max_time:
        say(f"  Budget:  at most {args.max_time} of wall-clock time")
    say(f"  Scope:   {scope_summary(scope, args)}")
    if not dry_run_allowed(app_ctx, args):
        raise ValueError("The target is not allowed")
    say("\n[dry-run] Nothing was sent. Drop --dry-run to run it.")
    return []


def dry_run_allowed(app_ctx: AppContext, args: Options) -> bool:
    """
        The gates the real run applies before it sends anything. What an
        OpenAPI spec asks for is only known once it has been read.
    """
    if args.openapi:
        return True
    if args.use_crawler or "FUZZ" in args.start_url:
        return target_allowed(app_ctx, args.start_url.replace("FUZZ", ""))
    spec = engine.current().request_spec or targeting.spec_from_args(args)
    targeting.check_method(spec)
    return target_allowed(app_ctx, spec.url) and fields_allowed(app_ctx, spec)


def dry_run_points(args: Options) -> list[tuple[str, list[str]]]:
    """(label, names) of the injection points a targeted run would fuzz."""
    if "FUZZ" in args.start_url:
        part = "query" if "FUZZ" in urlparse(args.start_url).query else "path"
        return [(f"FUZZ in the {part}", [args.start_url])]
    spec = engine.current().request_spec or targeting.spec_from_args(args)
    only = set(split_params(args.param) or [])
    def keep(names: Iterable[str]) -> list[str]:
        return [n for n in names if not only or n in only]
    points = [("Query params", keep(list(spec.query_values)))]
    if spec.json_body is not None:
        leaves = targeting.json_leaf_paths(spec.json_body)
        points.append(("JSON leaves", keep([targeting.json_path_str(p) for p in leaves])))
    else:
        points.append(("Body fields", keep(list(spec.body_values))))
    points.append(("Headers", list(args.inject_header or [])))
    points.append(("Cookies", list(args.inject_cookie or [])))
    return points


def scope_summary(scope: Scope, args: Options) -> str:
    bits = []
    if args.scope:
        bits.append("only " + ", ".join(args.scope))
    if args.exclude:
        bits.append("never " + ", ".join(args.exclude))
    bits.append("--safe (no state-changing forms)" if args.safe
                else "the built-in safety denylist")
    return "; ".join(bits)
