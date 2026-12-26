import logging
from html import unescape
from urllib.parse import quote, unquote_plus, urljoin, urlparse
from uuid import uuid4

from ..core.base_fuzzer import AbstractFuzzer
from ..core.reporting import Finding
from ..runtime.context import AppContext

log = logging.getLogger(__name__)

class FormXSSFuzzer(AbstractFuzzer):
    """
        Takes the forms retrieved by the crawler and fuzzes them for reflected XSS
    """
    name: str = "xss_form"

    def __init__(self, base_url, wordlist_path=None, session=None, bail_event=None, cfg=None, auth=False, login_username=None, login_password=None, login_path=None, token=None, headers=None, ctx: AppContext | None = None):
        super().__init__(base_url=base_url, session=session, headers=headers, wordlist_path=wordlist_path, bail_event=bail_event, cfg=cfg)
        self.ctx = ctx
        if self.ctx is None:
            raise ValueError("XSS Form Fuzzer requires an AppContext")

        if self.cfg["http"]["add_referer"]:
            self.headers["Referer"] = self.base_url

        self.payloads = self.ctx.util.load_wordlist(self.wordlist_path) if self.wordlist_path is not None else []
        self.token = token or f"XSSCanary-{uuid4().hex[:8]}"
        self.token_b = self.token.encode("utf-8", errors="ignore")


        self.prepared = False
        self.prebuilt_payloads: list = []

        p = urlparse(self.base_url)
        self.origin = f"{p.scheme}://{p.netloc}"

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


    def _context_payloads(self, url, method, fields, fuzz_field, vals):
        """
            Probe once with a marker, see where it lands, and return break-out
            payloads tailored to that context as (label, marked, enc) tuples.
        """
        try:
            from .xss_context import context_payloads, detect_contexts
        except Exception:
            return []
        probe = f"xssprobe-{self.token}"
        try:
            if method == "POST":
                data = {f: (probe if f in fuzz_field else vals.get(f, "test")) for f in fields}
                res = self.session.post(url, data=data, headers=self.headers,
                                        timeout=self.cfg["http"]["timeout_get_seconds"],
                                        allow_redirects=False)
            else:
                params = {f: (probe if f in fuzz_field else vals.get(f, "test")) for f in fields}
                res = self.session.get(url, params=params, headers=self.headers,
                                       timeout=self.cfg["http"]["timeout_get_seconds"],
                                       allow_redirects=False)
            body = res.text or ""
        except Exception:
            log.debug("Context probe failed for %s", url, exc_info=True)
            return []
        contexts = detect_contexts(body, probe)
        return [(marked, marked, quote(marked, safe=""))
                for _label, marked in context_payloads(contexts, self.token)]

    def run(self, ctx):
        """
            Build batch and execute via run_batch
        """

        if isinstance(ctx, dict):
            forms = ctx.get("forms")
        else:
            forms = getattr(ctx, "forms", None)

        if not self.prepared:
            self.prepare(None)

        if not forms:
            # If not reflective no need to fuzz
            return []

        batch = []

        for form in (forms or []):
            # If bail on first then bail
            if self.bail_event and self.bail_event.is_set():
                break

            url = form.get("url")
            method = (form.get("method") or "POST").upper()
            fields = form.get("form_fields") or []

            # Skip invalid form objects
            if not url or not fields:
                log.debug("Skipping invalid form object (url/fields missing): %s", form)
                continue

            # Normalize Url
            if not url.startswith("http"):
                url = f"{self.origin}{url}"

            fuzz_field = [f for f in fields if self.ctx.util.is_fuzzable_field(f)]
            fuzz_only = form.get("fuzz_only")
            if fuzz_only:
                fuzz_field = [f for f in fields if f in fuzz_only]
            vals = form.get("values") or {}

            if not fuzz_field:
                log.debug("No fuzzable fields for form %s", url)
                continue

            # Singular probe to check if reflective
            try:
                if not self.ctx.prob.probe_reflexivity(self.session, url, method, fields, fuzz_field, self.token, self.headers,
                                                       values=vals):
                    log.debug("Form not reflective %s", url)
                    continue

            except Exception:
                log.debug("probe_reflexivity failed for %s", url, exc_info=True)
                continue

            # Get baseline to check for submit buttons
            try:
                base = self.ctx.base.baseline_form(self.session, url, self.headers)
                base_html = base.get("content") or ""
            except Exception:
                log.debug("baseline_form failed for %s", url, exc_info=True)
                base_html = ""

            # Context-aware: try break-out payloads for where the value lands first
            form_payloads = self._context_payloads(url, method, fields, fuzz_field, vals) + self.prebuilt_payloads

            if method == "POST":
                # POST form fuzzing (non-target fields keep their captured value)
                base_d = {f: vals.get(f, "test") for f in fields}
                base_d = self.ctx.util.auto_submits(base_html, base_d)
                for raw, marked, _enc in form_payloads:
                    # If bail on first then bail
                    if self.bail_event and self.bail_event.is_set():
                        break
                    data = dict(base_d)
                    for f in fuzz_field:
                        data[f] = marked

                    meta = {
                        "kind": "xss_form",
                        "payload": raw,
                        "marked": marked,
                        "method": "POST",
                        "phase": "submit",
                        "origin_url": url,
                        "fields": list(fuzz_field)
                    }

                    batch.append(("POST", url, {"headers": self.headers, "data": data, "allow_redirects": False},meta))

            else:
                # GET form fuzzing (non-target fields keep their captured value)
                base_p = {f: vals.get(f, "test") for f in fields}
                separator = "&" if "?" in url else "?"

                for raw, marked, enc in form_payloads:
                    # If bail on first then bail
                    if self.bail_event and self.bail_event.is_set():
                        break
                    # A captured value can hold & or #, which would cut it short
                    params = {k: quote(str(v), safe="") for k, v in base_p.items()}
                    for f in fuzz_field:
                        params[f] = enc

                    log_params = [f"{quote(str(k), safe='')}={v}" for k, v in params.items()]
                    full_url = f"{url}{separator}{'&'.join(log_params)}"

                    meta = {
                        "kind": "xss_form",
                        "payload": raw,
                        "marked": marked,
                        "method": "GET",
                        "phase": "submit",
                        "origin_url": url,
                        "fields": list(fuzz_field)
                    }

                    batch.append(( "GET", full_url,{"headers": self.headers, "allow_redirects": False}, meta))

        if not batch:
            return []

        findings = self.run_batch(batch, concurrency=self.cfg["concurrency"]["max_workers"])

        return findings


    def analyze_response(self, response, meta):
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

        ok, indicator = self.ctx.dete.detect_xss(body, self.token)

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
        try:
            res = self.session.get(revisit, headers=self.headers, timeout=self.cfg["http"]["timeout_get_seconds"],allow_redirects=True)
            stored = self.token_b in (res.content or b"") and self.ctx.dete.detect_xss(res.text or "", self.token)[0]
        except Exception:
            log.debug("Revisit check failed for %s", revisit, exc_info=True)
            pass

        payload = (meta or {}).get("payload")
        method = (meta or {}).get("method")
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
            try:
                from ..core.report import build_evidence
                submit = response.history[0] if getattr(response, "history", None) else response
                finding.evidence = build_evidence(res, setup=submit)
            except Exception:
                log.debug("stored evidence capture failed", exc_info=True)
        finding.bail = True
        return finding
