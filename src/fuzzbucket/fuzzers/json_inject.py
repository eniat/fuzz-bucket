import logging

from copy import deepcopy
from uuid import uuid4
from urllib.parse import urlparse

from ..runtime.context import AppContext
from ..core.base_fuzzer import AbstractFuzzer
from ..core.targeting import json_path_str, json_set
from ._inject_common import analyze_injection
from . import sqli_verify

log = logging.getLogger(__name__)


class JsonInjectFuzzer(AbstractFuzzer):
    """
        Fuzz a JSON request body: for each scalar leaf, send the body with that
        leaf replaced by a payload and the rest intact, then look for SQL
        errors / content changes (sqli) or a reflected canary (xss).
    """
    name: str = "json_inject"

    def __init__(self, baseUrl, method="POST", template=None, paths=None, checks=None,
                 sqliWordlist=None, xssWordlist=None, token=None,
                 session=None, bailEvent=None, cfg=None, auth=False,
                 loginUsername=None, loginPassword=None, loginPath=None,
                 headers=None, ctx: AppContext | None = None):
        super().__init__(baseUrl=baseUrl, session=session, headers=headers, bailEvent=bailEvent, cfg=cfg)
        self.ctx = ctx
        if self.ctx is None:
            raise ValueError("JSON Inject Fuzzer requires an AppContext")

        self.method = (method or "POST").upper()
        self.template = template if template is not None else {}
        self.paths = list(paths or [])
        self.checks = set(checks or [])
        self.token = token or f"XSSCanary-{uuid4().hex[:8]}"
        self.tokenB = self.token.encode("utf-8", errors="ignore")

        self.sqliPayloads = self.ctx.util.load_wordlist(sqliWordlist) if (sqliWordlist and "sqli" in self.checks) else []
        self.xssPayloads = self.ctx.util.load_wordlist(xssWordlist) if (xssWordlist and "xss" in self.checks) else []

        self.auth = auth
        if self.auth and loginUsername and loginPassword:
            ok = self.ctx.auth.http_login(self.session, self.baseUrl, loginUsername, loginPassword, loginPath)
            if not ok:
                self.ctx.util.status("[!] HTTP login in JSON Inject Fuzzer failed")

        self.baseText = ""
        self.baseStatus = 0

    def sendRequest(self, method, url, **kwargs):
        """
            Honour any HTTP method (APIs use PUT/PATCH) and send a JSON body.
        """
        if self.bailEvent and getattr(self.bailEvent, "is_set", lambda: False)():
            return None
        try:
            allow = kwargs.pop("allow_redirects", self.cfg["http"]["redirects"]["fuzz_post"])
            timeout = kwargs.pop("timeout", self.cfg["http"]["timeout_post_seconds"])
            kwargs.setdefault("headers", self.headers)
            return self.session.request(method.upper(), url, timeout=timeout, allow_redirects=allow, **kwargs)
        except Exception:
            log.debug("JSON sendRequest failed: %s %s", method, url, exc_info=True)
            return None

    def analyzeResponse(self, response, meta):
        meta = meta or {}
        f = analyze_injection(
            self.ctx, response,
            kind=meta.get("kind"), param=meta.get("path"), payload=meta.get("payload"),
            method=self.method, token=self.token, tokenB=self.tokenB,
            base_text=self.baseText, base_status=self.baseStatus, base_url=self.baseUrl)
        if f is not None and sqli_verify.pending(f):
            setattr(f, "_json_path", meta.get("path_t"))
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
                return self.session.request(self.method, self.baseUrl, json=body, headers=self.headers,
                                            timeout=self.cfg["http"]["timeout_post_seconds"],
                                            allow_redirects=self.cfg["http"]["redirects"]["fuzz_post"])
            except Exception:
                log.debug("JSON verify request failed for %s", self.baseUrl, exc_info=True)
                return None

        return send, self.baseStatus, tuple(path)

    def run(self, ctx=None):
        if not self.paths or not (self.sqliPayloads or self.xssPayloads):
            return []

        # Baseline: the untouched body
        try:
            baseRes = self.session.request(self.method, self.baseUrl, json=self.template,
                                           headers=self.headers,
                                           timeout=self.cfg["http"]["timeout_post_seconds"],
                                           allow_redirects=self.cfg["http"]["redirects"]["baseline_post"])
            self.baseText, self.baseStatus = (baseRes.text or ""), baseRes.status_code
        except Exception:
            log.debug("JSON baseline failed for %s", self.baseUrl, exc_info=True)

        batch = []
        for path in self.paths:
            dotted = json_path_str(path)

            for raw in self.sqliPayloads:
                if self.bailEvent and self.bailEvent.is_set():
                    break
                body = deepcopy(self.template)
                json_set(body, path, raw)
                batch.append((self.method, self.baseUrl, {"json": body},
                              {"kind": "sqli", "path": dotted, "path_t": path, "payload": raw}))

            for raw in self.xssPayloads:
                if self.bailEvent and self.bailEvent.is_set():
                    break
                marked = self.ctx.util.canary(raw, self.token)
                body = deepcopy(self.template)
                json_set(body, path, marked)
                batch.append((self.method, self.baseUrl, {"json": body},
                              {"kind": "xss", "path": dotted, "payload": raw, "marked": marked}))

        findings = self.runBatch(batch, concurrency=self.cfg["concurrency"]["max_workers"])
        # A bare 5xx or status change is re-tested with a plain control value
        sqli_verify.verify_pending(findings, self._verify_send)
        return findings
