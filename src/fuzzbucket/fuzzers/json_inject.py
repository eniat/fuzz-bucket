from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from copy import deepcopy
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4

import requests

from ..core.base_fuzzer import AbstractFuzzer, Found, Request
from ..core.baseline import no_baseline
from ..core.targeting import json_get, json_path_str, json_set
from ..runtime import session_guard
from ..runtime.context import AppContext, Config
from ..runtime.throttle import SEND_ERRORS, answer
from . import sqli_verify
from ._inject_common import analyze_injection
from .xss_context import context_payloads_via_probe

if TYPE_CHECKING:
    from ..core.reporting import Finding

log = logging.getLogger(__name__)


class JsonInjectFuzzer(AbstractFuzzer):
    """
        Fuzz a JSON request body: for each scalar leaf, send the body with that
        leaf replaced by a payload and the rest intact, then look for SQL
        errors / content changes (sqli) or a reflected canary (xss).
    """
    name: str = "json_inject"

    def __init__(self, base_url: str, method: str = "POST", template: Any = None, paths: list[tuple] | None = None,
                 checks: set[str] | None = None, sqli_wordlist: str | Path | None = None,
                 xss_wordlist: str | Path | None = None, token: str | None = None,
                 session: requests.Session | None = None, bail_event: threading.Event | None = None,
                 cfg: Config | None = None, auth: bool | None = False, login_username: str | None = None,
                 login_password: str | None = None, login_path: str | None = None,
                 headers: dict[str, str] | None = None, ctx: AppContext | None = None) -> None:
        super().__init__(base_url=base_url, session=session, headers=headers, bail_event=bail_event, cfg=cfg)
        if ctx is None:
            raise ValueError("JSON Inject Fuzzer requires an AppContext")
        self.ctx = ctx

        self.method = (method or "POST").upper()
        self.template = template if template is not None else {}
        self.paths = list(paths or [])
        self.checks = set(checks or [])
        self.token = token or f"XSSCanary-{uuid4().hex[:8]}"
        self.token_b = self.token.encode("utf-8", errors="ignore")

        self.sqli_payloads = self.ctx.util.load_wordlist(sqli_wordlist) if (sqli_wordlist and "sqli" in self.checks) else []
        self.xss_payloads = self.ctx.util.load_wordlist(xss_wordlist) if (xss_wordlist and "xss" in self.checks) else []

        self.use_login(auth, login_username, login_password, login_path, "JSON Inject Fuzzer")

        self.base_text = ""
        self.base_status = 0

    def send_request(self, method: str, url: str, **kwargs: Any) -> requests.Response | None:
        """
            Honour any HTTP method (APIs use PUT/PATCH) and send a JSON body.
        """
        if self.bailed():
            return None
        # A lost session stops all further sends
        if session_guard.is_dead():
            return None
        allow = kwargs.pop("allow_redirects", self.cfg["http"]["redirects"]["fuzz_post"])
        timeout = kwargs.pop("timeout", self.cfg["http"]["timeout_post_seconds"])
        kwargs.setdefault("headers", self.headers)
        return answer(lambda: self.session.request(method.upper(), url, timeout=timeout, allow_redirects=allow,
                                                   **kwargs), method, url)

    def analyze_response(self, response: requests.Response, meta: dict[str, Any]) -> Finding | None:
        meta = meta or {}
        f = analyze_injection(
            self.ctx, response,
            kind=meta["kind"], param=meta["path"], payload=meta["payload"],
            method=self.method, token=self.token, token_b=self.token_b,
            base_text=self.base_text, base_status=self.base_status, base_url=self.base_url)
        if f is not None and sqli_verify.pending(f):
            f.origin = meta.get("path_t")
        return f

    def _with_leaf(self, path: tuple, value: str) -> Any:
        """The body with only this leaf replaced"""
        body = deepcopy(self.template)
        json_set(body, path, value)
        return body

    def _send_leaf(self, path: tuple, value: str) -> requests.Response | None:
        try:
            return self.session.request(self.method, self.base_url, json=self._with_leaf(path, value),
                                        headers=self.headers, timeout=self.cfg["http"]["timeout_post_seconds"],
                                        allow_redirects=self.cfg["http"]["redirects"]["fuzz_post"])
        except SEND_ERRORS:
            log.debug("JSON request failed for %s", self.base_url, exc_info=True)
            return None

    def _verify_send(self, finding: Finding) -> tuple[Callable[..., Any], int, tuple, Any] | None:
        """send(value) with only this JSON leaf replaced. (send, base_status, key, own value)"""
        path = finding.origin
        if path is None:
            return None
        return (lambda value: self._send_leaf(path, value)), self.base_status, tuple(path), json_get(self.template, path)

    def _leaf_batch(self, path: tuple) -> list[Request]:
        """
            The SQLi and the XSS requests for one leaf. For XSS the leaf is
            probed once, and payloads that break out of where the value is
            reflected go before the wordlist.
        """
        dotted = json_path_str(path)
        batch: list = []

        def add(value: str, meta: dict[str, Any]) -> None:
            batch.append((self.method, self.base_url, {"json": self._with_leaf(path, value)}, {**meta, "path": dotted}))

        for raw in self.sqli_payloads:
            if self.bailed():
                return batch
            add(raw, {"kind": "sqli", "path_t": path, "payload": raw})

        if self.xss_payloads:
            tailored = context_payloads_via_probe(lambda value: self._send_leaf(path, value), self.token)
            marked_up = [(marked, marked) for marked in tailored]
            marked_up += [(raw, self.ctx.util.canary(raw, self.token)) for raw in self.xss_payloads]
            for raw, marked in marked_up:
                if self.bailed():
                    return batch
                add(marked, {"kind": "xss", "payload": raw, "marked": marked})
        return batch

    def run(self, ctx: Found = None) -> list[Finding]:
        if not self.paths or not (self.sqli_payloads or self.xss_payloads):
            return []

        # Baseline: the untouched body
        try:
            base_res = self.session.request(self.method, self.base_url, json=self.template,
                                           headers=self.headers,
                                           timeout=self.cfg["http"]["timeout_post_seconds"],
                                           allow_redirects=self.cfg["http"]["redirects"]["baseline_post"])
            self.base_text, self.base_status = (base_res.text or ""), base_res.status_code
        except SEND_ERRORS:
            log.debug("JSON baseline failed for %s", self.base_url, exc_info=True)
            if self.sqli_payloads:
                no_baseline(self.method, self.base_url)

        batch = []
        for path in self.paths:
            batch += self._leaf_batch(path)

        findings = self.run_batch(batch, concurrency=self.cfg["concurrency"]["max_workers"])
        # Anything but a SQL error is re-tested with a plain control value
        sqli_verify.verify_pending(findings, self._verify_send)
        return findings
