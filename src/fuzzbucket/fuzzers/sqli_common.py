"""
    What the SQLi fuzzers share: finding the targets, sending the payloads and
    recording what came back. Forms (sql_inj), URL parameters (sql_iparam) and
    blind SQLi (sql_iblind) each used to have their own copy of this.
"""
from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests

from ..core.base_fuzzer import AbstractFuzzer, Found, Request, given
from ..core.reporting import Finding
from ..core.utility import query_string
from ..runtime.context import AppContext, Config
from ..runtime.throttle import SEND_ERRORS
from . import sqli_verify

log = logging.getLogger(__name__)


class SQLiFuzzer(AbstractFuzzer):
    """
        Set-up and target selection for every SQLi fuzzer
    """

    def __init__(self, base_url: str, wordlist_path: str | Path | None = None,
                 session: requests.Session | None = None, bail_event: threading.Event | None = None,
                 cfg: Config | None = None, auth: bool | None = False, login_username: str | None = None,
                 login_password: str | None = None, login_path: str | None = None,
                 headers: dict[str, str] | None = None, ctx: AppContext | None = None) -> None:
        super().__init__(base_url=base_url, session=session, headers=headers, wordlist_path=wordlist_path, bail_event=bail_event, cfg=cfg)
        if ctx is None:
            raise ValueError(f"{type(self).__name__} requires an AppContext")
        self.ctx = ctx

        if self.cfg["http"]["add_referer"]:
            self.headers["Referer"] = self.base_url

        self.use_login(auth, login_username, login_password, login_path, "SQLi Fuzzer")

        self.payloads = self.ctx.util.load_wordlist(self.wordlist_path) if self.wordlist_path is not None else []
        self.MAX_SAMPLES_PER_GROUP = self.cfg["sqli"]["max_samples_per_group"]

        self.targets: list = []
        # Findings so far, by page, method, field and signal
        self.found: dict = {}

    def candidates(self, ctx: Found) -> Iterator[tuple[Any, str, list[str], dict[str, Any]]]:
        """
            (url, method, fields, item) of everything there is to test. Forms
            by default.
        """
        for form in given(ctx, "forms"):
            yield form.get("url"), (form.get("method") or "POST").upper(), form.get("form_fields") or [], form

    def select_targets(self, ctx: Found) -> Iterator[dict[str, Any]]:
        """
            The candidates with a field to fuzz, each one once
        """
        if not ctx:
            return
        parsed = urlparse(self.base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        seen = set()

        for url, method, fields, item in self.candidates(ctx):
            # Skip invalid objects
            if not url or not fields:
                continue
            if not url.startswith("http"):
                url = f"{origin}{url}"

            # -p restricts which fields are fuzzed; others still get sent
            fuzz_only = item.get("fuzz_only")
            if fuzz_only:
                fuzz_targets = [f for f in fields if f in fuzz_only]
            else:
                fuzz_targets = [f for f in fields if self.ctx.util.is_fuzzable_field(f)]
            if not fuzz_targets:
                continue

            tkey = (url, method, tuple(sorted(fields)))
            if tkey in seen:
                continue
            seen.add(tkey)

            yield {
                "url": url,
                "method": method,
                "fields": fields,
                "fuzz_targets": fuzz_targets,
                "values": item.get("values") or {},
            }


class ResponseSQLiFuzzer(SQLiFuzzer):
    """
        SQLi that shows in the response: a SQL error, a server error or a
        changed page
    """

    def prepare(self, ctx: Found) -> None:
        """
            Get valid targets, their baselines and whether they react
        """
        self.targets = []
        for targ in self.select_targets(ctx):
            url, method, fields = targ["url"], targ["method"], targ["fields"]
            fuzz_targets, vals = targ["fuzz_targets"], targ["values"]

            # Get a baseline per fuzzed field for later comparisons
            targ["bases"] = self.sqli_baselines(url, method, fields, fuzz_targets, vals)

            # The gate is a priority hint, not a filter: a field it cannot
            # confirm as reactive still gets a short probe set (see run()),
            # so a wrong "not reactive" verdict can no longer guarantee a miss.
            verdict = self.ctx.prob.reactivity_verdict(self.session, url, method, fields, fuzz_targets,
                                                       dete=self.ctx.dete, headers=self.headers, values=vals)
            # When the gate could not tell, a short list would hide a miss
            targ["full_list"] = any(verdict.get(k) for k in ("reactive", "dynamic", "failed"))
            self.targets.append(targ)

        log.info("[%s] prepared %d targets (%d with the full list)", self.name, len(self.targets),
                 sum(1 for t in self.targets if t["full_list"]))

    def run(self, ctx: Found = None) -> list[Finding]:
        """
            Build a batch per target and execute via run_batch
        """
        self.prepare(ctx)
        all_findings = []

        for targ in self.targets if self.payloads else []:
            batch = self._build_batch(targ)
            log.info("[%s] planning %d requests for %s %s", self.name, len(batch), targ["method"], targ["url"])
            all_findings.extend(self.run_batch(batch, concurrency=self.cfg["concurrency"]["max_workers"]))

        # Anything but a SQL error is re-tested with a plain control value
        # before it is reported (see sqli_verify)
        sqli_verify.verify_pending(self.found.values(), self._verify_send)
        return all_findings or list(self.found.values())

    def _build_batch(self, targ: dict[str, Any]) -> list[Request]:
        url, method, vals = targ["url"], targ["method"], targ["values"]

        # A target that showed no reaction gets the cheap probe set rather than
        # being skipped outright, any other the full list.
        payloads = self.payloads if targ["full_list"] else self.reduced_payloads(self.payloads)

        batch: list = []
        for raw in dict.fromkeys(payloads):
            for target in targ["fuzz_targets"]:
                # If bail on first then bail
                if self.bailed():
                    return batch
                base_text, base_status = targ["bases"][target]
                sent = self._fill(targ["fields"], vals, target, raw, base_text)
                full_url = url
                if method != "POST":
                    full_url = f"{url}{'&' if '?' in url else '?'}{query_string(sent)}"
                meta = {
                    "url": full_url, "method": "POST" if method == "POST" else "GET", "target": target, "payload": raw,
                    "base_text": base_text, "base_status": base_status, "fields": targ["fields"],
                    "origin_url": url, "values": vals,
                    "verify": (url, method, tuple(targ["fields"]), vals, base_text, base_status)
                }
                batch.append((meta["method"], url, self._request_args(method, sent, target), meta))
        return batch

    def _fill(self, fields: Iterable[str], vals: dict[str, Any], target: str, value: str,
              base_text: str) -> dict[str, Any]:
        """One field set to value, the others kept at their captured value."""
        return self.ctx.util.auto_submits(base_text, {f: (value if f == target else vals.get(f, "1")) for f in fields})

    def _request_args(self, method: str, sent: dict[str, Any], target: str | None = None) -> dict[str, Any]:
        http = self.cfg["http"]
        if method == "POST":
            # csrf_skip keeps the refresh off the field we are injecting into
            return {"data": sent, "headers": self.headers, "timeout": http["timeout_post_seconds"],
                    "allow_redirects": http["redirects"]["fuzz_post"], "csrf_skip": [target] if target else None}
        return {"params": sent, "headers": self.headers, "timeout": http["timeout_get_seconds"],
                "allow_redirects": http["redirects"]["fuzz_get"]}

    def _verify_send(self, finding: Finding) -> tuple[Callable[..., Any], int, tuple, Any] | None:
        """
            Build send(value) for the finding's field, every other field kept
            as the fuzz batch sent it. Returns (send, base_status, key,
            captured value).
        """
        vctx = finding.origin
        if not vctx:
            return None
        url, method, fields, vals, base_text, base_status = vctx
        target = finding.param or ""

        def send(value: str) -> requests.Response | None:
            args = self._request_args(method, self._fill(fields, vals, target, value, base_text), target)
            try:
                return self.session.request("POST" if method == "POST" else "GET", url, **args)
            except SEND_ERRORS:
                log.debug("SQLi verify request failed for %s", url, exc_info=True)
                return None

        return send, base_status, (url, method, target), (vals or {}).get(target)

    def explained(self, signal: str, body: str, status_c: int, meta: dict[str, Any]) -> bool:
        """
            True when the target does this without a payload, so the signal
            ("error" or "content") says nothing. Each fuzzer has its own check.
        """
        return False

    def analyze_response(self, response: requests.Response, meta: dict[str, Any]) -> Finding | None:
        """
            analyze the response for successful SQL injection or SQL errors
        """
        meta = meta or {}
        body = (response.text or "")
        status_c = getattr(response, "status_code", 0)
        base_text = meta.get("base_text") or ""
        base_status = meta.get("base_status", 0)

        # Check for SQL Error, unless the page always shows it
        is_err, indicator = self.ctx.dete.detect_sql_error(body, base_text)

        # A client error (4xx) with no SQL error text is never a SQLi hit
        # (e.g. a WAF 403), so do not let the content diff flag it either.
        if 400 <= status_c < 500 and not is_err:
            return None

        # A real SQL error, or a server error (5xx) the baseline did not produce.
        if is_err or (status_c >= 500 and status_c != base_status):
            if self.explained("error", body, status_c, meta):
                return None
            return self._error_finding(is_err, indicator, body, status_c, response, meta)

        # Check for valid SQLi ran code
        if not base_status:
            return None
        content_diff = bool(self.ctx.dete.detect_sqli_diff(base_text, body, payload=meta.get("payload")))
        if not (content_diff or status_c != base_status) or self.explained("content", body, status_c, meta):
            return None

        find, new = self._record("sqli_inj", "detected_sql_content", None, body, status_c, response, meta)
        # Neither proves SQL on its own: verified in run()
        if new:
            sqli_verify.mark(find, "content_diff" if content_diff else "status_change", status_c)
        elif content_diff and sqli_verify.pending(find) == "status_change":
            # The stronger of the two signals is the one to verify
            sqli_verify.mark(find, "content_diff", status_c)
            find.payload = meta.get("payload")
        return find

    def _error_finding(self, is_err: bool, indicator: str | None, body: str, status_c: int,
                       response: requests.Response, meta: dict[str, Any]) -> Finding:
        """
            A finding for a SQL error (is_err) or for a server error alone
        """
        find, new = self._record("sqli_potential", "sql_error", indicator, body, status_c, response, meta)
        if new and not is_err:
            # 5xx with no SQL error text: verified in run()
            sqli_verify.mark(find, "server_error", status_c)
        elif is_err and sqli_verify.pending(find):
            # a real SQL error signature turned up: no need to verify
            sqli_verify.clear(find)
            find.indicator = indicator or "sql_error"
            # and the finding shows the request that proved it
            find.payload, find.status_code = meta.get("payload"), status_c
            find.response_snippet = body[:200]
            find.evidence = None
        find.bail = False
        return find

    def _record(self, kind: str, signal: str, indicator: str | None, body: str, status_c: int,
                response: requests.Response, meta: dict[str, Any]) -> tuple[Finding, bool]:
        """
            The finding for this page, field and signal, and whether it is new.
            A repeat only adds to the count and the payload samples.
        """
        payload = meta.get("payload")
        fin_url = meta.get("url") or getattr(response, "url", "")
        page_key = fin_url.split("?", 1)[0].split("#", 1)[0]
        results_key = (page_key, meta.get("method"), meta.get("target"), signal)
        find = self.found.get(results_key)
        if find:
            find.count = (find.count or 0) + 1
            if payload is not None and len(find.payload_samples) < self.MAX_SAMPLES_PER_GROUP and payload not in find.payload_samples:
                find.payload_samples.append(payload)
            return find, False

        find = Finding(
            type=kind,
            url=page_key,
            method=meta["method"],
            param=meta.get("target"),
            payload=payload,
            indicator=indicator or signal,
            status_code=status_c,
            count=1,
            payload_samples=[payload] if payload is not None else [],
            response_snippet=body[:200]
        )
        find.origin = meta.get("verify")
        self.found[results_key] = find
        return find, True
