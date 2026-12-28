import logging
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import requests

from ..core.reporting import Finding
from ..phases.fuzzer_phases import FuzzerPhase, PhaseContext
from ..runtime import console
from .pool import build_fuzzer, fuzz_targets, new_token

log = logging.getLogger(__name__)

class FormsPhase (FuzzerPhase):
    """
        Runs the forms fuzzer/s depending on args
    """

    def __init__(self, run_xss_forms: bool, run_xss_stored: bool, run_sqli: bool, run_sqli_b: bool,
                 wordlist_xss: str | Path | None, wordlist_sqli: str | Path | None) -> None:
        self.run_xss_forms = run_xss_forms
        self.run_xss_stored = run_xss_stored
        self.run_sqli = run_sqli
        self.run_sqli_b = run_sqli_b
        self.wordlist_xss = wordlist_xss
        self.wordlist_sqli = wordlist_sqli

    @property
    def name(self) -> str:
        return "Forms"

    def _checks(self) -> list[tuple[str, str, str, str | Path | None, bool]]:
        """
            (short name, fuzzer, what --verbose calls it, wordlist, needs a
            canary token) for every check that is on
        """
        every = (
            (self.run_xss_forms, ("xss", "xss_form", "XSS Form", self.wordlist_xss, True)),
            (self.run_xss_stored, ("xss-stored", "xss_stored", "XSS Stored", self.wordlist_xss, True)),
            (self.run_sqli, ("sqli", "sqli", "SQLi Form", self.wordlist_sqli, False)),
            (self.run_sqli_b, ("sqli-blind", "sqli_blind", "SQLi Blind Form", self.wordlist_sqli, False)),
        )
        return [check for on, check in every if on]

    def _fuzz_form(self, ctx: PhaseContext, form: dict[str, Any], sess: requests.Session | None) -> list[Finding]:
        """
            Every selected check on one form
        """
        full_url = form.get("url")
        if not full_url:
            log.debug("Form missing URL: %s", form.get("name") or "<no-name>")
            return []
        if not full_url.startswith("http"):
            full_url = urljoin(ctx.base_url, full_url)

        results: list[Finding] = []
        for _short, kind, title, wordlist, needs_token in self._checks():
            console.verbose(f"[Thread] {title} Fuzzing: {full_url}")
            extra = {"token": new_token()} if needs_token else {}
            fuzzer = build_fuzzer(ctx, kind, full_url, wordlist, sess, **extra)
            results.extend(fuzzer.run({"forms": [form]}) or [])
        return results

    def run(self, ctx: PhaseContext) -> list[Finding]:
        """
            For the running of the Forms Phase
        """
        forms = ctx.forms or []

        # Check for wordlists and Forms if not set False
        if (self.run_xss_forms or self.run_xss_stored) and not self.wordlist_xss:
            return []
        if self.run_sqli and not self.wordlist_sqli:
            return []
        if not forms:
            return []

        ctx.runtime.util.status("\n[+] Starting threaded fuzzing on discovered Forms... \n")
        return fuzz_targets(ctx, forms, lambda form, sess: self._fuzz_form(ctx, form, sess), "form",
                            [check[0] for check in self._checks()])
