from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import quote
from uuid import uuid4

import requests

from ..core.base_fuzzer import AbstractFuzzer, Found, Request
from ..core.baseline import no_baseline
from ..runtime import session_guard
from ..runtime.context import AppContext, Config
from ..runtime.sessions import target_headers
from ..runtime.throttle import SEND_ERRORS, answer
from . import sqli_verify
from ._inject_common import analyze_injection
from .xss_context import context_payloads_via_probe

if TYPE_CHECKING:
    from ..core.reporting import Finding

log = logging.getLogger(__name__)


def _cookie_variants(value: str) -> list[str]:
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

    def __init__(self, base_url: str, method: str = "GET", params: dict[str, Any] | None = None,
                 data: dict[str, Any] | str | None = None, json_body: Any = None,
                 inject_headers: list[str] | None = None, inject_cookies: list[str] | None = None,
                 base_cookies: dict[str, str] | None = None, checks: set[str] | None = None,
                 sqli_wordlist: str | Path | None = None, xss_wordlist: str | Path | None = None,
                 token: str | None = None, session: requests.Session | None = None,
                 bail_event: threading.Event | None = None, cfg: Config | None = None,
                 headers: dict[str, str] | None = None, ctx: AppContext | None = None) -> None:
        super().__init__(base_url=base_url, session=session, headers=headers, bail_event=bail_event, cfg=cfg)
        if ctx is None:
            raise ValueError("Header/Cookie Inject Fuzzer requires an AppContext")
        self.ctx = ctx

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

    def _body(self) -> dict[str, Any]:
        """The query and the body, as every request of this fuzzer sends them"""
        sent: dict[str, Any] = {}
        if self.params:
            sent["params"] = self.params
        if self.json_body is not None:
            sent["json"] = self.json_body
        elif self.data:
            sent["data"] = self.data
        return sent

    def _placed(self, where: str, name: str, value: str) -> dict[str, dict[str, str]]:
        """The headers and cookies with this value in the one that is fuzzed"""
        headers, cookies = dict(self.headers), dict(self.base_cookies)
        if where == "header":
            headers[name] = value.replace("\r", "").replace("\n", "")
        else:
            cookies[name] = value
        return {"headers": headers, "cookies": cookies}

    def _request(self, headers: dict[str, str], cookies: dict[str, str]) -> dict[str, Any]:
        return {"headers": headers, "cookies": cookies, "timeout": self.cfg["http"]["timeout_post_seconds"],
                "allow_redirects": self.cfg["http"]["redirects"]["fuzz_get"], **self._body()}

    def _send(self, headers: dict[str, str], cookies: dict[str, str]) -> requests.Response | None:
        try:
            return self.session.request(self.method, self.base_url, **self._request(headers, cookies))
        except SEND_ERRORS:
            log.debug("hc_inject send failed for %s", self.base_url, exc_info=True)
            return None

    def analyze_response(self, response: requests.Response, meta: dict[str, Any]) -> Finding | None:
        meta = meta or {}
        find = analyze_injection(
            self.ctx, response,
            kind=meta["kind"], param=meta["param"], payload=meta["payload"],
            method=self.method, token=self.token, token_b=self.token_b,
            base_text=self.base_text, base_status=self.base_status, base_url=self.base_url)
        if find is not None:
            find.origin = meta.get("variant", 0)
        return find

    def _own_value(self, where: str, name: str) -> str | None:
        """What this header or cookie holds in the untouched request, or None"""
        if where == "header":
            sent: dict[str, Any] = {**self.session.headers, **self.headers, **target_headers()}
            return next((v for k, v in sent.items() if k.lower() == name.lower()), None)
        return {c.name: c.value for c in self.session.cookies if c.value is not None}.get(name, self.base_cookies.get(name))

    def _verify_send(self, finding: Finding) -> tuple[Callable[..., Any], int, tuple, Any] | None:
        """send(value) with only this header/cookie replaced. (send, base_status, key, own value)"""
        where, _, name = (finding.param or "").partition(":")
        if where not in ("header", "cookie") or not name:
            return None

        variant = finding.origin or 0

        def send(value: str) -> requests.Response | None:
            if where == "cookie":
                # Written the way the hit was, or a ; would cut the value short
                variants = _cookie_variants(value)
                value = variants[min(variant, len(variants) - 1)]
            return self._send(**self._placed(where, name, value))

        return send, self.base_status, (where, name, variant), self._own_value(where, name)

    def _points(self) -> list[tuple[str, str]]:
        return [("header", h) for h in self.inject_headers] + [("cookie", c) for c in self.inject_cookies]

    def _entries(self, where: str, name: str, value: str, kind: str, payload: str) -> list[Request]:
        """
            The batch entries that put one value in one header or cookie. ';'
            ends a cookie value in every parser, so a cookie gets a cookie-safe
            form (',' keeps the JS valid) and a percent-encoded form (for
            frameworks that decode cookies).
        """
        values = [value] if where == "header" else _cookie_variants(value)
        return [(self.method, self.base_url, self._request(**self._placed(where, name, text)),
                 {"kind": kind, "param": f"{where}:{name}", "payload": payload, "variant": number})
                for number, text in enumerate(values)]

    def _wordlist_batch(self) -> list[Request]:
        batch: list = []
        for kind, payloads in (("sqli", self.sqli_payloads), ("xss", self.xss_payloads)):
            for raw in payloads:
                if self.bailed():
                    return batch
                value = self.ctx.util.canary(raw, self.token) if kind == "xss" else raw
                for where, name in self._points():
                    batch += self._entries(where, name, value, kind, raw)
        return batch

    def _context_batch(self) -> list[Request]:
        """
            Context-aware XSS: probe each point once and add break-out payloads
            tailored to where the value is reflected (attribute, script string,
            ...), the same step the query/form path already does. Without this,
            a header/cookie value reflected into those contexts is only tried
            with the raw wordlist and can be missed.
        """
        batch: list = []
        for where, name in self._points() if self.xss_payloads else ():
            def probe(value: str, _w: str = where, _n: str = name) -> requests.Response | None:
                return self._send(**self._placed(_w, _n, value))

            for marked in context_payloads_via_probe(probe, self.token):
                if self.bailed():
                    return batch
                batch += self._entries(where, name, marked, "xss", marked)
        return batch

    def run(self, ctx: Found = None) -> list[Finding]:
        if not self._points() or not (self.sqli_payloads or self.xss_payloads):
            return []

        base = self._send(dict(self.headers), dict(self.base_cookies))
        if base is not None:
            self.base_text, self.base_status = (base.text or ""), base.status_code
        elif self.sqli_payloads:
            no_baseline(self.method, self.base_url)

        findings = self.run_batch(self._wordlist_batch() + self._context_batch(),
                                  concurrency=self.cfg["concurrency"]["max_workers"])
        # Anything but a SQL error is re-tested with a plain control value
        sqli_verify.verify_pending(findings, self._verify_send)
        return findings

    def send_request(self, method: str, url: str, **kwargs: Any) -> requests.Response | None:
        if self.bailed():
            return None
        if session_guard.is_dead():
            return None
        kwargs.setdefault("headers", self.headers)
        return answer(lambda: self.session.request(method.upper(), url, **kwargs), method, url)
