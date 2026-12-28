from __future__ import annotations

import logging
import threading
from html import unescape
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote_plus, urlparse
from uuid import uuid4

import requests

from ..core.base_fuzzer import AbstractFuzzer, Found
from ..core.reporting import Finding
from ..runtime import runstate
from ..runtime.context import AppContext, Config
from ..runtime.throttle import SEND_ERRORS
from .xss_context import prebuilt_context_payloads

log = logging.getLogger(__name__)

class ParamXSSFuzzer(AbstractFuzzer):
    """
        Fuzz query params for reflected XSS
    """
    name: str = "xss_param"

    def __init__(self, base_url: str, wordlist_path: str | Path | None = None,
                 session: requests.Session | None = None, bail_event: threading.Event | None = None,
                 cfg: Config | None = None, auth: bool | None = False, login_username: str | None = None,
                 login_password: str | None = None, login_path: str | None = None, token: str | None = None,
                 headers: dict[str, str] | None = None, param: str | None = None,
                 ctx: AppContext | None = None) -> None:
        super().__init__(base_url=base_url, session=session, headers=headers, wordlist_path=wordlist_path, bail_event=bail_event, cfg=cfg)
        if ctx is None:
            raise ValueError("XSS Param Fuzzer requires an AppContext")
        self.ctx = ctx
        self.param = param

        if self.cfg["http"]["add_referer"]:
            self.headers["Referer"] = self.base_url


        self.payloads = self.ctx.util.load_wordlist(self.wordlist_path) if self.wordlist_path is not None else []
        self.token = token or f"XSSCanary-{uuid4().hex[:8]}"
        self.token_b = self.token.encode("utf-8", errors="ignore")


        self.ready = False
        self.reflective = False
        self.base_no_query = ""
        self.original_query = ""
        self.prebuilt_payloads: list = []

        self.use_login(auth, login_username, login_password, login_path, "XSSFuzzer")

    def prepare(self, ctx: Found) -> None:
        """
            Check FUZZ in in query, build payloads and probe reflexivity
        """

        self.prebuilt_payloads = []
        self.ready = False
        self.reflective = False
        parsed = urlparse(self.base_url)

        # Only fuzz if fuzz in query
        if "FUZZ" not in parsed.query:
            self.ctx.util.status("[-] No 'FUZZ' keyword found")
            log.info("No 'FUZZ' keyword found in query for %s", self.base_url)
            self.ready= True
            return

        # Reconstruct base URL without query
        self.base_no_query = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        self.original_query = parsed.query

        seen = set()
        for raw in self.payloads:
            if raw in seen:
                continue

            seen.add(raw)
            marked = self.ctx.util.canary(raw, self.token)
            enc = quote(marked, safe="")
            self.prebuilt_payloads.append((raw, marked, enc))

        # Singular probe to check if reflective
        probe = f"xssprobe-{self.token}"
        probe_query = self.original_query.replace("FUZZ", quote(probe, safe=""))
        probe_url = f"{self.base_no_query}?{probe_query}"
        plow = probe.lower()

        self.ready = True
        res = None
        for _ in range(2):
            try:
                res = self.session.get(
                    probe_url,
                    headers=self.headers,
                    timeout=self.cfg["http"]["timeout_get_seconds"],
                    allow_redirects=False
                )
                break
            except SEND_ERRORS:
                log.debug("Probe request attempt failed for %s", probe_url, exc_info=True)
                res = None
        if res is None:
            # A dropped probe is not "not reflective": say the param was not tested
            runstate.problem(f"the reflection probe for {probe_url} failed (see --log), so the parameter was not fuzzed")
            self.reflective = False
            return

        body = res.text or ""
        body_low = body.lower()
        if (plow not in body_low) and (unescape(body).lower().find(plow) == -1):
            log.debug("Probe not reflected for %s", probe_url)
            self.reflective = False
            return
        self.reflective = True

        # Context-aware: prepend break-out payloads tailored to where the
        # probe was reflected (attribute, script string, href, ...).
        ctx_pays = prebuilt_context_payloads(body, probe, self.token)
        if ctx_pays:
            tailored = [(marked, marked, enc) for _label, marked, enc in ctx_pays]
            self.prebuilt_payloads = tailored + self.prebuilt_payloads
            log.debug("Prepended %d context-aware payload(s) for %s",
                      len(tailored), probe_url)


    def run(self, ctx: Found = None) -> list[Finding]:
        """
            Build batch and execute via run_batch
        """

        if not self.ready:
            self.prepare(None)

        if not self.reflective:
            # If not reflective no need to fuzz
            return []

        batch = []

        for raw, marked, enc in self.prebuilt_payloads:
            # If bail on first then bail
            if self.bailed():
                break
            # Replace FUZZ with the payload, uniquely mark it, encode it for URL injection
            fuzzed_query = self.original_query.replace("FUZZ", enc)
            full_url = f"{self.base_no_query}?{fuzzed_query}"

            meta ={
                "kind": "xss_param",
                "payload": raw,
                "marked": marked,
                "template": self.original_query
            }

            batch.append(("GET", full_url, {"headers": self.headers, "allow_redirects": False}, meta))

        findings = self.run_batch(batch, concurrency=self.cfg["concurrency"]["max_workers"])

        return findings


    def analyze_response(self, response: requests.Response, meta: dict[str, Any]) -> Finding | None:
        """
            analyze the response for reflected XSS
        """

        # Skip non-HTML, xml and javascript
        ctype = (response.headers.get("Content-Type") or "").lower()
        if ctype and all(t not in ctype for t in ("html", "xml", "javascript", "svg")):
            return None

        # If token bytes not present skip
        content = response.content or b""
        if self.token_b not in content:
            return None

        enc = response.encoding or "utf-8"

        # Detect XSS with detect function
        marked = (meta or {}).get("marked")

        # makes sure that the exact marked payload is reflected
        body = content.decode(enc, errors="ignore")
        low = body.lower()
        low_u = unescape(body).lower()
        low_q = unquote_plus(body).lower()

        if marked:
            mlow = marked.lower()
            if mlow not in low and mlow not in low_u and mlow not in low_q:
                return None

        ok, indicator = self.ctx.dete.detect_xss(body, self.token)

        if not ok:
            return None

        payload = (meta or {}).get("payload")
        finding = Finding(
            type="xss_param",
            url=response.url.split("?", 1)[0],
            method="GET",
            param=self.param,
            payload=payload,
            indicator=(indicator or "N/A"),
            status_code=response.status_code,
            response_snippet=body[:200],
        )
        finding.bail = True
        return finding
