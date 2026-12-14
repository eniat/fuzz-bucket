import logging

from uuid import uuid4
from urllib.parse import quote

from ..runtime.context import AppContext
from ..core.base_fuzzer import AbstractFuzzer
from ._inject_common import analyze_injection
from . import sqli_verify
from ..runtime import session_guard

log = logging.getLogger(__name__)


def _cookie_variants(value):
    safe = value.replace(";", ",").replace("\r", "").replace("\n", "")
    out = [safe]
    enc = quote(value, safe="")
    if enc != safe:
        out.append(enc)
    return out


class HeaderCookieInjectFuzzer(AbstractFuzzer):
    """
        Fuzz named headers and/or cookies as injection points. The rest of the
        request (query, body, other headers/cookies) is sent intact; only the
        chosen header or cookie carries the payload.
    """
    name: str = "hc_inject"

    def __init__(self, baseUrl, method="GET", params=None, data=None, jsonBody=None,
                 inject_headers=None, inject_cookies=None, base_cookies=None,
                 checks=None, sqliWordlist=None, xssWordlist=None, token=None,
                 session=None, bailEvent=None, cfg=None, headers=None, ctx: AppContext | None = None):
        super().__init__(baseUrl=baseUrl, session=session, headers=headers, bailEvent=bailEvent, cfg=cfg)
        self.ctx = ctx
        if self.ctx is None:
            raise ValueError("Header/Cookie Inject Fuzzer requires an AppContext")

        self.method = (method or "GET").upper()
        self.params = params or None            # query values
        self.data = data or None                # form body values
        self.jsonBody = jsonBody                # json body (dict) or None
        self.injectHeaders = list(inject_headers or [])
        self.injectCookies = list(inject_cookies or [])
        self.baseCookies = dict(base_cookies or {})
        self.checks = set(checks or [])
        self.token = token or f"XSSCanary-{uuid4().hex[:8]}"
        self.tokenB = self.token.encode("utf-8", errors="ignore")

        self.sqliPayloads = self.ctx.util.load_wordlist(sqliWordlist) if (sqliWordlist and "sqli" in self.checks) else []
        self.xssPayloads = self.ctx.util.load_wordlist(xssWordlist) if (xssWordlist and "xss" in self.checks) else []

        self.baseText = ""
        self.baseStatus = 0

    def _send(self, headers=None, cookies=None):
        kw = {
            "headers": headers or self.headers,
            "timeout": self.cfg["http"]["timeout_post_seconds"],
            "allow_redirects": self.cfg["http"]["redirects"]["fuzz_get"],
        }
        if self.params:
            kw["params"] = self.params
        if self.jsonBody is not None:
            kw["json"] = self.jsonBody
        elif self.data:
            kw["data"] = self.data
        if cookies:
            kw["cookies"] = cookies
        try:
            return self.session.request(self.method, self.baseUrl, **kw)
        except Exception:
            log.debug("hc_inject send failed for %s", self.baseUrl, exc_info=True)
            return None

    def analyzeResponse(self, response, meta):
        meta = meta or {}
        return analyze_injection(
            self.ctx, response,
            kind=meta.get("kind"), param=meta.get("param"), payload=meta.get("payload"),
            method=self.method, token=self.token, tokenB=self.tokenB,
            base_text=self.baseText, base_status=self.baseStatus, base_url=self.baseUrl)

    def _verify_send(self, finding):
        """send(value) with only this header/cookie replaced. (send, base_status, key)"""
        where, _, name = (finding.param or "").partition(":")
        if where not in ("header", "cookie") or not name:
            return None

        def send(value):
            if where == "header":
                headers = dict(self.headers)
                headers[name] = value
                return self._send(headers=headers, cookies=dict(self.baseCookies))
            cookies = dict(self.baseCookies)
            cookies[name] = value
            return self._send(cookies=cookies)

        return send, self.baseStatus, (where, name)

    def run(self, ctx=None):
        if not (self.injectHeaders or self.injectCookies):
            return []
        if not (self.sqliPayloads or self.xssPayloads):
            return []

        base = self._send()
        if base is not None:
            self.baseText, self.baseStatus = (base.text or ""), base.status_code

        batch = []

        def add(point_label, headers, cookies, kind, payload):
            # Each entry carries its own prepared request via closure in meta;
            # runBatch calls sendRequest(method, url, **kwargs), so pass kwargs.
            kw = {"headers": headers, "cookies": cookies,
                  "timeout": self.cfg["http"]["timeout_post_seconds"],
                  "allow_redirects": self.cfg["http"]["redirects"]["fuzz_get"]}
            if self.params:
                kw["params"] = self.params
            if self.jsonBody is not None:
                kw["json"] = self.jsonBody
            elif self.data:
                kw["data"] = self.data
            batch.append((self.method, self.baseUrl, kw,
                          {"kind": kind, "param": point_label, "payload": payload}))

        def points():
            for h in self.injectHeaders:
                yield ("header", h)
            for c in self.injectCookies:
                yield ("cookie", c)

        for kind_name, payloads in (("sqli", self.sqliPayloads), ("xss", self.xssPayloads)):
            for raw in payloads:
                if self.bailEvent and self.bailEvent.is_set():
                    break
                value = self.ctx.util.canary(raw, self.token) if kind_name == "xss" else raw
                for where, name in points():
                    if where == "header":
                        headers = dict(self.headers)
                        headers[name] = value.replace("\r", "").replace("\n", "")
                        add(f"{where}:{name}", headers, dict(self.baseCookies), kind_name, raw)
                        continue
                    # ';' ends a cookie value in every parser, so send a
                    # cookie-safe form (',' keeps the JS valid) and a
                    # percent-encoded form (for frameworks that decode cookies)
                    for variant in _cookie_variants(value):
                        cookies = dict(self.baseCookies)
                        cookies[name] = variant
                        add(f"{where}:{name}", dict(self.headers), cookies, kind_name, raw)

        findings = self.runBatch(batch, concurrency=self.cfg["concurrency"]["max_workers"])
        # A bare 5xx or status change is re-tested with a plain control value
        sqli_verify.verify_pending(findings, self._verify_send)
        return findings

    def sendRequest(self, method, url, **kwargs):
        if self.bailEvent and getattr(self.bailEvent, "is_set", lambda: False)():
            return None
        if session_guard.is_dead():
            return None
        try:
            kwargs.setdefault("headers", self.headers)
            return self.session.request(method.upper(), url, **kwargs)
        except Exception:
            log.debug("hc_inject sendRequest failed: %s %s", method, url, exc_info=True)
            return None
