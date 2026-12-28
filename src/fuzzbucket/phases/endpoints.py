from __future__ import annotations

import logging
import threading
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlparse

import requests

from ..core.reporting import Finding
from ..core.utility import query_string
from ..phases.fuzzer_phases import FuzzerPhase, PhaseContext
from ..runtime import console
from .pool import build_fuzzer, fuzz_targets, new_token

if TYPE_CHECKING:
    from ..runtime.context import Utility

log = logging.getLogger(__name__)


def _per_param_urls(full_url: str, params: list[str], endpo: dict[str, Any], util: Utility) -> list[tuple[str, str]]:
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
    # After a fragment the query would never be sent
    full_url = full_url.split("#", 1)[0]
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

    def __init__(self, run_paths: bool, run_params: bool, run_xss_params: bool,
                 wordlist_paths_params: str | Path | None, wordlist_xss: str | Path | None, run_sqli: bool = False,
                 wordlist_sqli: str | Path | None = None, run_sqli_b: bool = False) -> None:
        self.run_paths = run_paths
        self.run_params = run_params
        self.run_xss_params = run_xss_params
        self.run_sqli = run_sqli
        self.run_sqli_b = run_sqli_b
        self.wordlist_paths_params = wordlist_paths_params
        self.wordlist_xss = wordlist_xss
        self.wordlist_sqli = wordlist_sqli
        self.path_endpoints: set[int] = set()     # ids of the endpoints path fuzzing takes

    @property
    def name(self) -> str:
        return "Endpoints"


    def prepare(self, ctx: PhaseContext) -> None:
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


    def _fuzz_path(self, ctx: PhaseContext, full_url: str, sess: requests.Session | None) -> list[Finding]:
        """
            Path traversal in the directory of the URL and each one above it
        """
        console.verbose(f"[Thread] Path Fuzzing: {full_url}")
        fuzzer = build_fuzzer(ctx, "path", full_url, self.wordlist_paths_params, sess)
        fuzzer.visited_paths = ctx.shared["global_visited_paths"]
        fuzzer.visited_fuzz_paths = ctx.shared["global_visited_fuzz_paths"]
        fuzzer.lock = ctx.shared["global_visited_lock"]

        for path in ctx.runtime.util.get_parents(urlparse(full_url).path):
            fuzzer.run(path=path)

        # The interesting ones are tentative: the reporter hides them from the
        # console by default but keeps them in the JSON/report.
        return [*fuzzer.vulnerable_paths.values(), *fuzzer.interesting200, *fuzzer.interesting]

    def _fuzz_marked(self, ctx: PhaseContext, full_url: str, params: list[str], endpo: dict[str, Any],
                     sess: requests.Session | None) -> list[Finding]:
        """
            The checks that take a URL with FUZZ in it, one param at a time
        """
        results: list[Finding] = []
        per_param = _per_param_urls(full_url, params, endpo, ctx.runtime.util)

        if self.run_params:
            for target, fuzzed_url in per_param:
                console.verbose(f"[Thread] Param Fuzzing: {fuzzed_url}")
                fuzzer = build_fuzzer(ctx, "param", fuzzed_url, self.wordlist_paths_params, sess, param=target)
                results.extend(fuzzer.run() or [])

        if self.run_xss_params:
            for target, fuzzed_url in per_param:
                console.verbose(f"[Thread] XSS Param Fuzzing: {fuzzed_url}")
                fuzzer = build_fuzzer(ctx, "xss_param", fuzzed_url, self.wordlist_xss, sess,
                                      token=new_token(), param=target)
                results.extend(fuzzer.run() or [])

        return results

    def _fuzz_sqli(self, ctx: PhaseContext, full_url: str, params: list[str], endpo: dict[str, Any],
                   sess: requests.Session | None) -> list[Finding]:
        """
            SQLi in the query params. The blind fuzzer takes form-shaped input,
            and without it a time-based bug with no content difference would be
            missed in a crawled GET endpoint.
        """
        results: list[Finding] = []
        kept = {k: endpo[k] for k in ("fuzz_only", "values") if endpo.get(k)}

        if self.run_sqli:
            console.verbose(f"[Thread] SQLi Param Fuzzing: {full_url}")
            fuzzer = build_fuzzer(ctx, "sqli_param", full_url, self.wordlist_sqli, sess)
            endpoint = {"url": full_url, "method": "GET", "params": params, **kept}
            results.extend(fuzzer.run({"endpoints": [endpoint]}) or [])

        if self.run_sqli_b:
            console.verbose(f"[Thread] SQLi Blind Param Fuzzing: {full_url}")
            fuzzer = build_fuzzer(ctx, "sqli_blind", full_url, self.wordlist_sqli, sess)
            form = {"url": full_url, "method": "GET", "form_fields": params, **kept}
            results.extend(fuzzer.run({"forms": [form]}) or [])

        return results

    def _fuzz_endpoint(self, ctx: PhaseContext, endpo: dict[str, Any],
                       sess: requests.Session | None) -> list[Finding]:
        """
            Every selected check on one endpoint
        """
        raw_url = endpo.get("url")
        if not raw_url:
            log.debug("Endpoint missing URL, skipping: %s", endpo)
            return []

        params = [] if endpo.get("with_body") else endpo.get("params", [])
        full_url = raw_url if raw_url.startswith("http") else urljoin(ctx.base_url, raw_url)

        results: list[Finding] = []
        if self.run_paths and id(endpo) in self.path_endpoints:
            results += self._fuzz_path(ctx, full_url, sess)
        if params:
            results += self._fuzz_marked(ctx, full_url, params, endpo, sess)
            results += self._fuzz_sqli(ctx, full_url, params, endpo, sess)
        return results

    def _has_wordlists(self, ctx: PhaseContext) -> bool:
        """
            Whether every selected check has a wordlist to work with
        """
        if (self.run_paths or self.run_params) and not self.wordlist_paths_params:
            return False
        if self.run_xss_params and not self.wordlist_xss:
            return False
        if (self.run_sqli or self.run_sqli_b) and not self.wordlist_sqli:
            ctx.runtime.util.status("[!] SQLi on URL params needs a wordlist (--swordlist). Skipping.")
            return False
        return True

    def run(self, ctx: PhaseContext) -> list[Finding]:
        """
            For the running of the Endpoints Phase
        """
        if not self._has_wordlists(ctx):
            return []
        endpoints = ctx.shared["phase_endpoints"]
        if not endpoints:
            return []

        checks = [name for name, on in (("paths", self.run_paths), ("params", self.run_params),
                                        ("xss-params", self.run_xss_params), ("sqli-params", self.run_sqli)) if on]
        ctx.runtime.util.status("\n[+] Starting threaded fuzzing on discovered endpoints... \n")
        return fuzz_targets(ctx, endpoints, lambda endpo, sess: self._fuzz_endpoint(ctx, endpo, sess), "endpoint", checks)
