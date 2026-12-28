from __future__ import annotations

import logging
import threading
from html import unescape
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, unquote_plus, urljoin, urlparse
from uuid import uuid4

import requests

from ..core.base_fuzzer import AbstractFuzzer, Found, Request, given
from ..core.report import build_evidence
from ..core.reporting import Finding
from ..runtime import runstate
from ..runtime.context import AppContext, Config
from ..runtime.throttle import SEND_ERRORS, answer
from ._form_common import form_request, form_target, plain_values
from .xss_context import context_payloads, detect_contexts

if TYPE_CHECKING:
    from ..fuzzers._form_common import FormTarget

log = logging.getLogger(__name__)

class FormXSSFuzzer(AbstractFuzzer):
    """
        Takes the forms retrieved by the crawler and fuzzes them for reflected XSS
    """
    name: str = "xss_form"

    def __init__(self, base_url: str, wordlist_path: str | Path | None = None,
                 session: requests.Session | None = None, bail_event: threading.Event | None = None,
                 cfg: Config | None = None, auth: bool | None = False, login_username: str | None = None,
                 login_password: str | None = None, login_path: str | None = None, token: str | None = None,
                 headers: dict[str, str] | None = None, ctx: AppContext | None = None) -> None:
        super().__init__(base_url=base_url, session=session, headers=headers, wordlist_path=wordlist_path, bail_event=bail_event, cfg=cfg)
        if ctx is None:
            raise ValueError("XSS Form Fuzzer requires an AppContext")
        self.ctx = ctx

        if self.cfg["http"]["add_referer"]:
            self.headers["Referer"] = self.base_url

        self.payloads = self.ctx.util.load_wordlist(self.wordlist_path) if self.wordlist_path is not None else []
        self.token = token or f"XSSCanary-{uuid4().hex[:8]}"
        self.token_b = self.token.encode("utf-8", errors="ignore")


        self.prepared = False

        p = urlparse(self.base_url)
        self.origin = f"{p.scheme}://{p.netloc}"

        self.use_login(auth, login_username, login_password, login_path, "XSSFuzzer")


    def prepare(self, ctx: Found) -> None:
        """
            Build payloads
        """

        if self.prepared:
            return

        # Each field is canaried with its own token at build time (see
        # _field_payloads), so a stored hit the revisit turns up is attributed
        # to the field that caused it, not to whichever field we fuzzed last.
        self._raw_payloads = list(dict.fromkeys(self.payloads))

        self.prepared = True


    def _field_payloads(self, page: str, token: str) -> list[tuple[str, str, str]]:
        """
            The payloads to try in one field: first those that break out of
            where the probe landed in page, then the wordlist. All carry that
            field's own token, so a finding is attributed to the right field.
        """
        contexts = detect_contexts(page, f"xssprobe-{token}")
        out = [(marked, marked, quote(marked, safe="")) for _label, marked in context_payloads(contexts, token)]
        for raw in self._raw_payloads:
            marked = self.ctx.util.canary(raw, token)
            out.append((raw, marked, quote(marked, safe="")))
        return out

    def _reflecting_fields(self, target: FormTarget) -> dict[str, str]:
        """
            {field: the page that shows what it was sent}
        """
        pages, failed = {}, []
        for field in target.fuzz_fields:
            try:
                page = self.ctx.prob.probe_reflexivity(self.session, target.url, target.method, target.fields, field,
                                                       f"{self.token}-{field}", self.headers, values=target.values)
            except SEND_ERRORS:
                log.debug("probe_reflexivity failed for %s", target.url, exc_info=True)
                failed.append(field)
                continue
            if page:
                pages[field] = page
        if failed:
            runstate.problem(f"the reflection probe for {target.url} failed (see --log), so {', '.join(sorted(failed))} "
                             "was not fuzzed")
        return pages

    def _form_batch(self, target: FormTarget) -> list[Request]:
        """
            One request per reflecting field and payload
        """
        pages = self._reflecting_fields(target)
        if not pages:
            log.debug("Form not reflective %s", target.url)
            return []

        # The page of the form tells which submit button to send along
        html = self.ctx.base.baseline_form(self.session, target.url, self.headers)["content"]
        values = plain_values(target, self.ctx.util, html)

        batch: list = []
        for field, page in pages.items():
            token = f"{self.token}-{field}"
            for raw, marked, enc in self._field_payloads(page, token):
                # If bail on first then bail
                if self.bailed():
                    return batch
                method, url, sent = form_request(target, values, field, marked, enc)
                batch.append((method, url, {"headers": self.headers, "allow_redirects": False, **sent}, {
                    "kind": "xss_form",
                    "payload": raw,
                    "marked": marked,
                    "token": token,
                    "method": method,
                    "phase": "submit",
                    "origin_url": target.url,
                    "fields": [field]
                }))
        return batch

    def run(self, ctx: Found) -> list[Finding]:
        """
            Build batch and execute via run_batch
        """
        if not self.prepared:
            self.prepare(None)

        batch = []
        for form in given(ctx, "forms"):
            # If bail on first then bail
            if self.bailed():
                break
            target = form_target(form, self.origin, self.ctx.util)
            if target is not None:
                batch.extend(self._form_batch(target))

        return self.run_batch(batch, concurrency=self.cfg["concurrency"]["max_workers"])


    def analyze_response(self, response: requests.Response, meta: dict[str, Any]) -> Finding | None:
        """
            analyze the response for reflected XSS
        """
        # Skip non-HTML, xml and javascript
        ctype = (response.headers.get("Content-Type") or "").lower()

        if ctype and all(t not in ctype for t in ("html", "xml", "javascript", "svg")):
            return None

        # If token bytes not present skip (this field's own token)
        tok = (meta or {}).get("token") or self.token
        tok_b = tok.encode("utf-8", errors="ignore")
        content = response.content or b""
        if tok_b not in content:
            return None

        enc = response.encoding or "utf-8"
        body = content.decode(enc, errors="ignore")
        low = body.lower()
        low_u = unescape(body).lower()
        low_q = unquote_plus(body).lower()

        # Detect XSS with detect function
        marked = (meta or {}).get("marked")
        if marked:
            mlow = marked.lower()
            if mlow not in low and mlow not in low_u and mlow not in low_q:
                return None

        ok, indicator = self.ctx.dete.detect_xss(body, tok)

        if not ok:
            return None

        target = response.url
        loc = response.headers.get("Location")
        if 300 <= response.status_code < 400 and loc:
            target = urljoin(response.url, loc)

        # revisit without payload to check if stored. Still a finding, but of
        # the stored kind: it used to be dropped, so --checks xss alone said
        # nothing about it
        stored = False
        revisit = (meta or {}).get("origin_url") or target
        revisit = revisit.split("?", 1)[0]
        res = answer(lambda: self.session.get(revisit, headers=self.headers,
                                              timeout=self.cfg["http"]["timeout_get_seconds"], allow_redirects=True),
                     "GET", revisit)
        if res is not None:
            stored = tok_b in (res.content or b"") and self.ctx.dete.detect_xss(res.text or "", tok)[0]

        payload = (meta or {}).get("payload")
        method = (meta or {}).get("method") or "POST"
        finding = Finding(
            type="xss_stored" if stored else "xss_form",
            url=(meta or {}).get("origin_url") or response.url.split("?", 1)[0],
            method=method,
            param=",".join((meta or {}).get("fields") or []) or None,
            payload=payload,
            indicator=(indicator or "N/A"),
            status_code=response.status_code,
            response_snippet=body[:200],
        )
        # A stored one is replayed as the submit, then the page that shows it
        if stored:
            submit = response.history[0] if getattr(response, "history", None) else response
            finding.evidence = build_evidence(res, setup=submit)
        finding.bail = True
        return finding
