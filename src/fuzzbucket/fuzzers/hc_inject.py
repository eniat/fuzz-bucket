import logging
from urllib.parse import quote
from uuid import uuid4

from ..core.base_fuzzer import AbstractFuzzer
from ..core.baseline import no_baseline
from ..runtime import session_guard
from ..runtime.context import AppContext
from ..runtime.throttle import SEND_ERRORS
from . import sqli_verify
from ._inject_common import analyze_injection
from .xss_context import context_payloads_via_probe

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

    def __init__(self, base_url, method="GET", params=None, data=None, json_body=None,
                 inject_headers=None, inject_cookies=None, base_cookies=None,
                 checks=None, sqli_wordlist=None, xss_wordlist=None, token=None,
                 session=None, bail_event=None, cfg=None, headers=None, ctx: AppContext | None = None):
        super().__init__(base_url=base_url, session=session, headers=headers, bail_event=bail_event, cfg=cfg)
        self.ctx = ctx
        if self.ctx is None:
            raise ValueError("Header/Cookie Inject Fuzzer requires an AppContext")

        self.method = (method or "GET").upper()
        self.params = params or None            # query values
        self.data = data or None                # form body values
        self.json_body = json_body                # json body (dict) or None
        self.inject_headers = list(inject_headers or [])
        self.inject_cookies = list(inject_cookies or [])
        self.base_cookies = dict(base_cookies or {})
        self.checks = set(checks or [])
        self.token = token or f"XSSCanary-{uuid4().hex[:8]}"
        self.token_b = self.token.encode("utf-8", errors="ignore")

        self.sqli_payloads = self.ctx.util.load_wordlist(sqli_wordlist) if (sqli_wordlist and "sqli" in self.checks) else []
        self.xss_payloads = self.ctx.util.load_wordlist(xss_wordlist) if (xss_wordlist and "xss" in self.checks) else []

        self.base_text = ""
        self.base_status = 0

    def _send(self, headers=None, cookies=None):
        kw = {
            "headers": headers or self.headers,
            "timeout": self.cfg["http"]["timeout_post_seconds"],
            "allow_redirects": self.cfg["http"]["redirects"]["fuzz_get"],
        }
        if self.params:
            kw["params"] = self.params
        if self.json_body is not None:
            kw["json"] = self.json_body
        elif self.data:
            kw["data"] = self.data
        if cookies:
            kw["cookies"] = cookies
        try:
            return self.session.request(self.method, self.base_url, **kw)
        except SEND_ERRORS:
            log.debug("hc_inject send failed for %s", self.base_url, exc_info=True)
            return None

    def analyze_response(self, response, meta):
        meta = meta or {}
        find = analyze_injection(
            self.ctx, response,
            kind=meta.get("kind"), param=meta.get("param"), payload=meta.get("payload"),
            method=self.method, token=self.token, token_b=self.token_b,
            base_text=self.base_text, base_status=self.base_status, base_url=self.base_url)
        if find is not None:
            find._variant = meta.get("variant", 0)
        return find

    def _verify_send(self, finding):
        """send(value) with only this header/cookie replaced. (send, base_status, key)"""
        where, _, name = (finding.param or "").partition(":")
        if where not in ("header", "cookie") or not name:
            return None

        variant = getattr(finding, "_variant", 0)

        def send(value):
            if where == "header":
                headers = dict(self.headers)
                headers[name] = value.replace("\r", "").replace("\n", "")
                return self._send(headers=headers, cookies=dict(self.base_cookies))
            # Written the way the hit was, or a ; would cut the value short
            variants = _cookie_variants(value)
            cookies = dict(self.base_cookies)
            cookies[name] = variants[min(variant, len(variants) - 1)]
            return self._send(cookies=cookies)

        return send, self.base_status, (where, name, variant)

    def run(self, ctx=None):
        if not (self.inject_headers or self.inject_cookies):
            return []
        if not (self.sqli_payloads or self.xss_payloads):
            return []

        base = self._send(cookies=dict(self.base_cookies))
        if base is not None:
            self.base_text, self.base_status = (base.text or ""), base.status_code
        elif self.sqli_payloads:
            no_baseline(self.method, self.base_url)

        batch = []

        def add(point_label, headers, cookies, kind, payload, variant=0):
            # Each entry carries its own prepared request via closure in meta;
            # run_batch calls send_request(method, url, **kwargs), so pass kwargs.
            kw = {"headers": headers, "cookies": cookies,
                  "timeout": self.cfg["http"]["timeout_post_seconds"],
                  "allow_redirects": self.cfg["http"]["redirects"]["fuzz_get"]}
            if self.params:
                kw["params"] = self.params
            if self.json_body is not None:
                kw["json"] = self.json_body
            elif self.data:
                kw["data"] = self.data
            batch.append((self.method, self.base_url, kw,
                          {"kind": kind, "param": point_label, "payload": payload, "variant": variant}))

        def points():
            for h in self.inject_headers:
                yield ("header", h)
            for c in self.inject_cookies:
                yield ("cookie", c)

        def add_point(where, name, value, kind_name, label):
            if where == "header":
                headers = dict(self.headers)
                headers[name] = value.replace("\r", "").replace("\n", "")
                add(f"{where}:{name}", headers, dict(self.base_cookies), kind_name, label)
                return
            # ';' ends a cookie value in every parser, so send a cookie-safe
            # form (',' keeps the JS valid) and a percent-encoded form (for
            # frameworks that decode cookies).
            for number, variant in enumerate(_cookie_variants(value)):
                cookies = dict(self.base_cookies)
                cookies[name] = variant
                add(f"{where}:{name}", dict(self.headers), cookies, kind_name, label, number)

        for kind_name, payloads in (("sqli", self.sqli_payloads), ("xss", self.xss_payloads)):
            for raw in payloads:
                if self.bail_event and self.bail_event.is_set():
                    break
                value = self.ctx.util.canary(raw, self.token) if kind_name == "xss" else raw
                for where, name in points():
                    add_point(where, name, value, kind_name, raw)

        # Context-aware XSS: probe each point once and add break-out payloads
        # tailored to where the value is reflected (attribute, script string,
        # ...), the same step the query/form path already does. Without this,
        # a header/cookie value reflected into those contexts is only tried
        # with the raw wordlist and can be missed.
        if self.xss_payloads:
            for where, name in points():
                def _send_probe(value, _w=where, _n=name):
                    if _w == "header":
                        headers = dict(self.headers)
                        headers[_n] = value.replace("\r", "").replace("\n", "")
                        return self._send(headers=headers, cookies=dict(self.base_cookies))
                    cookies = dict(self.base_cookies)
                    cookies[_n] = value
                    return self._send(cookies=cookies)

                for marked in context_payloads_via_probe(_send_probe, self.token):
                    if self.bail_event and self.bail_event.is_set():
                        break
                    add_point(where, name, marked, "xss", marked)

        findings = self.run_batch(batch, concurrency=self.cfg["concurrency"]["max_workers"])
        # Anything but a SQL error is re-tested with a plain control value
        sqli_verify.verify_pending(findings, self._verify_send)
        return findings

    def send_request(self, method, url, **kwargs):
        if self.bail_event and getattr(self.bail_event, "is_set", lambda: False)():
            return None
        if session_guard.is_dead():
            return None
        try:
            kwargs.setdefault("headers", self.headers)
            return self.session.request(method.upper(), url, **kwargs)
        except SEND_ERRORS:
            log.debug("hc_inject send_request failed: %s %s", method, url, exc_info=True)
            return None
