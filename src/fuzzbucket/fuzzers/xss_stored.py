import logging
from html import unescape
from urllib.parse import quote, unquote_plus, urljoin, urlparse
from uuid import uuid4

from ..core.base_fuzzer import AbstractFuzzer
from ..core.reporting import Finding
from ..runtime.context import AppContext
from ..runtime.throttle import redirect_allowed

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
        self.prebuilt_payloads: list = []
        self.reported: set = set()

        self.use_login(auth, login_username, login_password, login_path, "XSSFuzzer")


    def prepare(self, ctx):
        """
            Build payloads
        """

        if self.prepared:
            return

        # Prebuilding to remove multiple canary and quote calls
        self.prebuilt_payloads = []
        seen = set()

        for raw in self.payloads:
            if raw in seen:
                continue

            seen.add(raw)
            marked = self.ctx.util.canary(raw, self.token)
            enc = quote(marked, safe="")
            self.prebuilt_payloads.append((raw, marked, enc))

        self.prepared = True


    def _context_payloads(self, url, method, fields, fuzz_fields, vals):
        """
            Submit a marker, revisit the page, and return break-out payloads
            tailored to where the stored value lands as (label, marked, enc).
        """
        try:
            from .xss_context import context_payloads, detect_contexts
        except Exception:
            return []
        probe = f"xssprobe-{self.token}"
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
        except Exception:
            log.debug("Stored context probe failed for %s", url, exc_info=True)
            return []
        contexts = detect_contexts(body, probe)
        return [(marked, marked, quote(marked, safe=""))
                for _label, marked in context_payloads(contexts, self.token)]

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
            try:
                base = self.ctx.base.baseline_form(self.session, url, self.headers)
                base_html = base.get("content") or ""
            except Exception:
                log.debug("baseline_form failed for %s", url, exc_info=True)
                base_html = ""

            # Track the form to potentially revisit
            if url not in pages:
                pages.append(url)

            # Context-aware: break-out payloads for where the stored value lands
            form_payloads = self._context_payloads(url, method, fields, fuzz_fields, vals) + self.prebuilt_payloads

            if method == "POST":
                # POST form fuzzing
                base_d = {f: vals.get(f, "test") for f in fields}
                base_d = self.ctx.util.auto_submits(base_html, base_d)
                for raw, marked, _enc in form_payloads:
                    # If bail on first then bail
                    if self.bail_event and self.bail_event.is_set():
                        break
                    data = dict(base_d)
                    for f in fuzz_fields:
                        data[f] = marked

                    meta = {"phase": "submit", "kind": "xss_stored_submit",
                            "payload": raw, "marked": marked, "fields": fuzz_fields,
                            "submit_method": "POST", "origin_url": url}

                    batch.append(("POST", url,{"headers": self.headers,"data": data,
                                          "allow_redirects": self.cfg["http"]["redirects"]["submit"]}, meta))

            else:
                # GET form fuzzing
                base_p = {f: vals.get(f, "test") for f in fields}
                separator = "&" if "?" in url else "?"
                for raw, marked, enc in form_payloads:
                    # If bail on first then bail
                    if self.bail_event and self.bail_event.is_set():
                        break
                    # A captured value can hold & or #, which would cut it short
                    params = {k: quote(str(v), safe="") for k, v in base_p.items()}
                    for f in fuzz_fields:
                        params[f] = enc

                    log_params = [f"{quote(str(k), safe='')}={v}" for k, v in params.items()]
                    full_url = f"{url}{separator}{'&'.join(log_params)}"

                    meta = {"phase": "submit", "kind": "xss_stored_submit",
                            "payload": raw, "marked": marked, "fields": fuzz_fields,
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
        except Exception:
            log.debug("Revisit check failed for %s", revisit, exc_info=True)
            return None

        # Skip non-HTML, xml and javascript
        ctype = (res.headers.get("Content-Type") or "").lower()

        if ctype and all(t not in ctype for t in ("html", "xml", "javascript", "svg")):
            return None

        revisit_b = res.content or b""
        if self.token_b not in revisit_b:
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

        ok, indicator = self.ctx.dete.detect_xss(body, self.token)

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
        try:
            from ..core.report import build_evidence
            submit = response.history[0] if getattr(response, "history", None) else response
            finding.evidence = build_evidence(res, setup=submit)
        except Exception:
            log.debug("stored evidence capture failed", exc_info=True)
        finding.bail = True
        return finding
