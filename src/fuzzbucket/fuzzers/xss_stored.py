import logging
from html import unescape
from urllib.parse import quote, unquote_plus, urljoin, urlparse
from uuid import uuid4

from ..core.base_fuzzer import AbstractFuzzer
from ..core.report import build_evidence
from ..core.reporting import Finding
from ..runtime.context import AppContext
from ..runtime.throttle import SEND_ERRORS, redirect_allowed
from .xss_context import context_payloads, detect_contexts

log = logging.getLogger(__name__)

class StoredXSSFuzzer(AbstractFuzzer):
    """
        Submits payload then revisits to see if payload still there
    """
    name: str = "xss_stored"

    def __init__(self, base_url, wordlist_path=None, session=None, bail_event=None, cfg=None, auth=False, login_username=None, login_password=None, login_path=None, token=None, headers=None, ctx: AppContext | None = None):
        super().__init__(base_url=base_url, session=session, headers=headers, wordlist_path=wordlist_path, bail_event=bail_event, cfg=cfg)
        self.ctx = ctx
        if self.ctx is None:
            raise ValueError("XSS Stored Fuzzer requires an AppContext")

        if self.cfg["http"]["add_referer"]:
            self.headers["Referer"] = self.base_url

        self.payloads = self.ctx.util.load_wordlist(self.wordlist_path) if self.wordlist_path is not None else []
        self.token = token or f"XSSCanary-{uuid4().hex[:8]}"
        self.token_b = self.token.encode("utf-8", errors="ignore")


        self.prepared = False
        self.reported: set = set()

        self.use_login(auth, login_username, login_password, login_path, "XSSFuzzer")


    def prepare(self, ctx):
        """
            Build payloads
        """

        if self.prepared:
            return

        # The raw payloads, deduped. Each field gets its own canary token at
        # submit time (see _field_payloads) so a payload stored by one field is
        # never mis-attributed to another field whose revisit shows it too.
        self._raw_payloads = list(dict.fromkeys(self.payloads))
        self.prepared = True


    def _field_payloads(self, url, method, fields, field, vals, token):
        """
            The payloads to try in one field, each canaried with that field's
            own token so a stored hit is attributable to the field that caused
            it.
        """
        out = self._context_payloads(url, method, fields, [field], vals, token=token)
        for raw in self._raw_payloads:
            marked = self.ctx.util.canary(raw, token)
            out.append((raw, marked, quote(marked, safe="")))
        return out

    def _context_payloads(self, url, method, fields, fuzz_fields, vals, token=None):
        """
            Submit a marker, revisit the page, and return break-out payloads
            tailored to where the stored value lands as (label, marked, enc).
        """
        token = token or self.token
        probe = f"xssprobe-{token}"
        submit_redirects = self.cfg["http"]["redirects"]["submit"]
        t = self.cfg["http"]["timeout_get_seconds"]
        try:
            if method == "POST":
                data = {f: (probe if f in fuzz_fields else vals.get(f, "test")) for f in fields}
                self.session.post(url, data=data, headers=self.headers, timeout=t, allow_redirects=submit_redirects)
            else:
                params = {f: (probe if f in fuzz_fields else vals.get(f, "test")) for f in fields}
                self.session.get(url, params=params, headers=self.headers, timeout=t, allow_redirects=submit_redirects)
            res = self.session.get(url.split("?", 1)[0], headers=self.headers, timeout=t, allow_redirects=True)
            body = res.text or ""
        except SEND_ERRORS:
            log.debug("Stored context probe failed for %s", url, exc_info=True)
            return []
        contexts = detect_contexts(body, probe)
        return [(marked, marked, quote(marked, safe=""))
                for _label, marked in context_payloads(contexts, token)]

    def run(self, ctx):
        """
            Build batch and execute via run_batch
        """
        self.reported.clear()
        pages = []

        if isinstance(ctx, dict):
            forms = ctx.get("forms")
        else:
            forms = getattr(ctx, "forms", None)

        if not self.prepared:
            self.prepare(None)

        parsed = urlparse(self.base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        # Submit part

        batch = []
        for form in (forms or []):
            # If bail on first then bail
            if self.bail_event and self.bail_event.is_set():
                break

            url = form.get("url")
            method = (form.get("method") or "POST").upper()
            fields = form.get("form_fields") or []

            if not url or not fields:
                log.debug("Skipping invalid form (url/fields missing): %s", form)
                continue

            if not url.startswith("http"):
                url = f"{origin}{url}"

            fuzz_fields = [f for f in fields if self.ctx.util.is_fuzzable_field(f)]
            fuzz_only = form.get("fuzz_only")
            if fuzz_only:
                fuzz_fields = [f for f in fields if f in fuzz_only]
            vals = form.get("values") or {}

            if not fuzz_fields:
                log.debug("No fuzzable fields for form %s", url)
                continue

            # Get baseline to check for submit buttons
            base_html = self.ctx.base.baseline_form(self.session, url, self.headers)["content"]

            # Track the form to potentially revisit
            if url not in pages:
                pages.append(url)

            if method == "POST":
                # POST form fuzzing: one field at a time, with that field's own
                # canary token, so a stored hit is attributed to the field that
                # carried the payload.
                base_d = {f: vals.get(f, "test") for f in fields}
                base_d = self.ctx.util.auto_submits(base_html, base_d)
                for field in fuzz_fields:
                    ftoken = f"{self.token}-{field}"
                    for raw, marked, _enc in self._field_payloads(url, method, fields, field, vals, ftoken):
                        # If bail on first then bail
                        if self.bail_event and self.bail_event.is_set():
                            break
                        data = dict(base_d)
                        data[field] = marked

                        meta = {"phase": "submit", "kind": "xss_stored_submit",
                                "payload": raw, "marked": marked, "token": ftoken, "fields": [field],
                                "submit_method": "POST", "origin_url": url}

                        batch.append(("POST", url,{"headers": self.headers,"data": data,
                                              "allow_redirects": self.cfg["http"]["redirects"]["submit"],
                                              "csrf_skip": [field]}, meta))

            else:
                # GET form fuzzing: one field at a time (see the POST note above)
                base_p = {f: vals.get(f, "test") for f in fields}
                separator = "&" if "?" in url else "?"
                for field in fuzz_fields:
                    ftoken = f"{self.token}-{field}"
                    for raw, marked, enc in self._field_payloads(url, method, fields, field, vals, ftoken):
                        # If bail on first then bail
                        if self.bail_event and self.bail_event.is_set():
                            break
                        # A captured value can hold & or #, which would cut it short
                        params = {k: quote(str(v), safe="") for k, v in base_p.items()}
                        params[field] = enc

                        log_params = [f"{quote(str(k), safe='')}={v}" for k, v in params.items()]
                        full_url = f"{url}{separator}{'&'.join(log_params)}"

                        meta = {"phase": "submit", "kind": "xss_stored_submit",
                                "payload": raw, "marked": marked, "token": ftoken, "fields": [field],
                                "submit_method": "GET", "origin_url": url}

                        batch.append(("GET", full_url, {"headers": self.headers,
                                                    "allow_redirects": self.cfg["http"]["redirects"]["submit"]}, meta))

        if not batch:
            return []

        findings = self.run_batch(batch, concurrency=self.cfg["concurrency"]["max_workers"])

        return findings

    def analyze_response(self, response, meta):
        """
            analyze the response for stored XSS
        """

        target = response.url
        loc = response.headers.get("Location")
        if 300 <= response.status_code < 400 and loc:
            target = urljoin(response.url, loc)

        # The payload can show up on the form's own page or on the page the
        # submit redirected to (/guestbook/add -> /guestbook), so look at both
        pages = [(meta or {}).get("origin_url") or target]
        if redirect_allowed(response.url, target):
            pages.append(target)
        for revisit in dict.fromkeys(self._without_payload(p) for p in pages):
            finding = self._stored_on(revisit, response, meta)
            if finding:
                return finding
        return None


    def _without_payload(self, url):
        """The page as a visitor opens it: a query that carries the payload is dropped."""
        return url.split("?", 1)[0] if self.token in unquote_plus(url) else url


    def _stored_on(self, revisit, response, meta):
        """
            Open one page without the payload and look for it there
        """
        try:
            res = self.session.get(revisit, headers=self.headers, timeout=self.cfg["http"]["timeout_get_seconds"], allow_redirects=True)
        except SEND_ERRORS:
            log.debug("Revisit check failed for %s", revisit, exc_info=True)
            return None

        # Skip non-HTML, xml and javascript
        ctype = (res.headers.get("Content-Type") or "").lower()

        if ctype and all(t not in ctype for t in ("html", "xml", "javascript", "svg")):
            return None

        tok = (meta or {}).get("token") or self.token
        tok_b = tok.encode("utf-8", errors="ignore")
        revisit_b = res.content or b""
        if tok_b not in revisit_b:
            return None

        enc = res.encoding or "utf-8"
        body = revisit_b.decode(enc, errors="ignore")
        low = body.lower()
        low_u = unescape(body).lower()
        low_q = unquote_plus(body).lower()

        marked = (meta or {}).get("marked")
        if marked:
            mlow = marked.lower()
            if mlow not in low and mlow not in low_u and mlow not in low_q:
                return None

        ok, indicator = self.ctx.dete.detect_xss(body, tok)

        if not ok:
            return None

        payload = (meta or {}).get("payload")
        method = (meta or {}).get("submit_method") or (meta or {}).get("method")
        finding = Finding(
            type="xss_stored",
            url=res.url,
            method=method,
            param=",".join((meta or {}).get("fields") or []) or None,
            payload=payload,
            indicator=(indicator or "N/A"),
            status_code=res.status_code,
            response_snippet=body[:200],
        )
        # Replay needs the submit first, then the page that shows the payload
        submit = response.history[0] if getattr(response, "history", None) else response
        finding.evidence = build_evidence(res, setup=submit)
        finding.bail = True
        return finding
