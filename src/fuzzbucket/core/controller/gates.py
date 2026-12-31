"""
    What has to be true before anything is sent: the target and its fields are
    in scope and off the denylist, and a public host is confirmed.
"""
from __future__ import annotations

import sys
from typing import TYPE_CHECKING

from ...runtime import budget, runstate
from ...runtime.context import AppContext
from .. import targeting
from ..run_options import Options
from .options import hosts_needing_authorisation

if TYPE_CHECKING:
    from ...core.targeting import RequestSpec


def target_allowed(app_ctx: AppContext, url: str) -> bool:
    scope = app_ctx.scope
    if scope.allows_url(url):
        return True
    app_ctx.util.status(f"[!] Target {url} is out of --scope or on the safety denylist "
                       "(logout/delete/reset/password/...); nothing was sent. "
                       "Use --allow to re-permit it if it is in scope for this engagement.")
    runstate.problem("the target is out of --scope or on the safety denylist, so nothing was tested")
    return False


def fields_allowed(app_ctx: AppContext, spec: RequestSpec) -> bool:
    """
        The form gate for a targeted request, query fields and JSON leaves
        included. It was named outright, so say when nothing is sent to it.
    """
    scope = app_ctx.scope
    body = ([targeting.json_path_str(p) for p in targeting.json_leaf_paths(spec.json_body)]
            if spec.json_body is not None else list(spec.body_values))
    form = {"url": spec.url, "method": spec.method, "form_fields": [*spec.query_values, *body]}
    if scope.fuzz_allows_form(form):
        return True
    why = "a field name is on the safety denylist" if scope.denies_fields(form) else "--safe is on"
    app_ctx.util.status(f"[!] {spec.method} {spec.url} is not fuzzed because {why}. Use --allow with its "
                       "path or the field name to re-permit it if it is in scope for this engagement.")
    runstate.problem(f"{spec.method} {spec.url.split('?', 1)[0]} was not fuzzed: {why}")
    return False


def confirm_authorisation(app_ctx: AppContext, args: Options) -> bool:
    """
        True if the run may proceed. Each public host needs one confirmation
        that it is in scope; --yes gives it up front. With no terminal to ask
        at and no --yes, the run is refused (exit 2) rather than left hanging.
    """
    return confirm_hosts(app_ctx, args, hosts_needing_authorisation(args))


def _typed(host: str) -> bool:
    """Whether the operator types this host name when asked to."""
    try:
        with budget.clock_stopped():
            answer = input(f"    Type the hostname to confirm authorisation ({host}), or anything else to abort: ")
    except (EOFError, KeyboardInterrupt):
        return False
    return answer.strip().lower() == host.lower()


def confirm_hosts(app_ctx: AppContext, args: Options, hosts: list[str]) -> bool:
    """The prompt itself, also used for a server that an OpenAPI spec names."""
    if not hosts or args.yes:
        return True

    line = ", ".join(hosts)
    app_ctx.util.status(
        f"[!] About to send live attack traffic to {line}. Only continue if you own it or have "
        "written authorisation to test it, and are inside the agreed scope.")
    if not sys.stdin.isatty():
        app_ctx.util.status("[!] No terminal to confirm at. Re-run with --yes once you have confirmed "
                           "you are authorised to test this target.")
        runstate.problem(f"authorisation for {line} was not confirmed (pass --yes for an unattended run)")
        return False
    if all(_typed(host) for host in hosts):
        return True
    app_ctx.util.status(f"[!] Not confirmed, aborting. No attack traffic was sent to {line}.")
    runstate.problem(f"authorisation for {line} was not confirmed")
    return False
