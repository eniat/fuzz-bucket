import logging
from copy import deepcopy
from uuid import uuid4

from ..core.base_fuzzer import AbstractFuzzer
from ..core.baseline import no_baseline
from ..core.targeting import json_path_str, json_set
from ..runtime import session_guard
from ..runtime.context import AppContext
from ..runtime.throttle import SEND_ERRORS
from . import sqli_verify
from ._inject_common import analyze_injection
from .xss_context import context_payloads_via_probe

log = logging.getLogger(__name__)


class JsonInjectFuzzer(AbstractFuzzer):
    """
        Fuzz a JSON request body: for each scalar leaf, send the body with that
        leaf replaced by a payload and the rest intact, then look for SQL
        errors / content changes (sqli) or a reflected canary (xss).
    """
    name: str = "json_inject"

    def __init__(self, base_url, method="POST", template=None, paths=None, checks=None,
                 sqli_wordlist=None, xss_wordlist=None, token=None,
                 session=None, bail_event=None, cfg=None, auth=False,
                 login_username=None, login_password=None, login_path=None,
                 headers=None, ctx: AppContext | None = None):
        super().__init__(base_url=base_url, session=session, headers=headers, bail_event=bail_event, cfg=cfg)
        self.ctx = ctx
        if self.ctx is None:
            raise ValueError("JSON Inject Fuzzer requires an AppContext")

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

    def send_request(self, method, url, **kwargs):
        """
            Honour any HTTP method (APIs use PUT/PATCH) and send a JSON body.
        """
        if self.bail_event and getattr(self.bail_event, "is_set", lambda: False)():
            return None
        # A lost session stops all further sends
        if session_guard.is_dead():
            return None
        try:
            allow = kwargs.pop("allow_redirects", self.cfg["http"]["redirects"]["fuzz_post"])
            timeout = kwargs.pop("timeout", self.cfg["http"]["timeout_post_seconds"])
            kwargs.setdefault("headers", self.headers)
            return self.session.request(method.upper(), url, timeout=timeout, allow_redirects=allow, **kwargs)
        except SEND_ERRORS:
            log.debug("JSON send_request failed: %s %s", method, url, exc_info=True)
            return None

    def analyze_response(self, response, meta):
        meta = meta or {}
        f = analyze_injection(
            self.ctx, response,
            kind=meta.get("kind"), param=meta.get("path"), payload=meta.get("payload"),
            method=self.method, token=self.token, token_b=self.token_b,
            base_text=self.base_text, base_status=self.base_status, base_url=self.base_url)
        if f is not None and sqli_verify.pending(f):
            f._json_path = meta.get("path_t")
        return f

    def _verify_send(self, finding):
        """send(value) with only this JSON leaf replaced. (send, base_status, key)"""
        path = getattr(finding, "_json_path", None)
        if path is None:
            return None

        def send(value):
            body = deepcopy(self.template)
            json_set(body, path, value)
            try:
                return self.session.request(self.method, self.base_url, json=body, headers=self.headers,
                                            timeout=self.cfg["http"]["timeout_post_seconds"],
                                            allow_redirects=self.cfg["http"]["redirects"]["fuzz_post"])
            except SEND_ERRORS:
                log.debug("JSON verify request failed for %s", self.base_url, exc_info=True)
                return None

        return send, self.base_status, tuple(path)

    def run(self, ctx=None):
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
            dotted = json_path_str(path)

            for raw in self.sqli_payloads:
                if self.bail_event and self.bail_event.is_set():
                    break
                body = deepcopy(self.template)
                json_set(body, path, raw)
                batch.append((self.method, self.base_url, {"json": body},
                              {"kind": "sqli", "path": dotted, "path_t": path, "payload": raw}))

            if self.xss_payloads:
                # Context-aware: probe this leaf once, prepend break-out
                # payloads tailored to where the value is reflected.
                def _send_probe(value, _p=path):
                    probe_body = deepcopy(self.template)
                    json_set(probe_body, _p, value)
                    try:
                        return self.session.request(
                            self.method, self.base_url, json=probe_body, headers=self.headers,
                            timeout=self.cfg["http"]["timeout_post_seconds"],
                            allow_redirects=self.cfg["http"]["redirects"]["fuzz_post"])
                    except SEND_ERRORS:
                        log.debug("JSON XSS probe failed", exc_info=True)
                        return None

                for marked in context_payloads_via_probe(_send_probe, self.token):
                    if self.bail_event and self.bail_event.is_set():
                        break
                    body = deepcopy(self.template)
                    json_set(body, path, marked)
                    batch.append((self.method, self.base_url, {"json": body},
                                  {"kind": "xss", "path": dotted, "payload": marked, "marked": marked}))

            for raw in self.xss_payloads:
                if self.bail_event and self.bail_event.is_set():
                    break
                marked = self.ctx.util.canary(raw, self.token)
                body = deepcopy(self.template)
                json_set(body, path, marked)
                batch.append((self.method, self.base_url, {"json": body},
                              {"kind": "xss", "path": dotted, "payload": raw, "marked": marked}))

        findings = self.run_batch(batch, concurrency=self.cfg["concurrency"]["max_workers"])
        # Anything but a SQL error is re-tested with a plain control value
        sqli_verify.verify_pending(findings, self._verify_send)
        return findings
