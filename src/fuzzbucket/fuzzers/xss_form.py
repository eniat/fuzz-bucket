import logging

from html import unescape
from urllib.parse import urlparse, quote, unquote_plus, urljoin
from uuid import uuid4

from ..runtime.context import AppContext
from ..core.base_fuzzer import AbstractFuzzer
from ..core.reporting import Finding

log = logging.getLogger(__name__)

class FormXSSFuzzer(AbstractFuzzer):
    """
        Takes the forms retrieved by the crawler and fuzzes them for reflected XSS
    """
    name: str = "xss_form"

    def __init__(self, baseUrl, wordlistPath=None, session=None, bailEvent=None, cfg=None, auth=False, loginUsername=None, loginPassword=None, loginPath=None, token=None, headers=None, ctx: AppContext | None = None):
        super().__init__(baseUrl=baseUrl, session=session, headers=headers, wordlistPath=wordlistPath, bailEvent=bailEvent, cfg=cfg)
        self.ctx = ctx
        if self.ctx is None:
            raise ValueError("XSS Form Fuzzer requires an AppContext")

        if self.cfg["http"]["add_referer"]:
            self.headers["Referer"] = self.baseUrl

        self.payloads = self.ctx.util.load_wordlist(self.wordlistPath) if self.wordlistPath is not None else []
        self.token = token or f"XSSCanary-{uuid4().hex[:8]}"
        self.tokenB = self.token.encode("utf-8", errors="ignore")

        self.auth = auth
        self.loginUsername = loginUsername
        self.loginPassword = loginPassword
        self.loginPath = loginPath

        self.prepared = False
        self.prebuiltPayloads = []

        p = urlparse(self.baseUrl)
        self.origin = f"{p.scheme}://{p.netloc}"

        if self.auth and self.loginUsername and self.loginPassword:
            # Use the generic HTTP login in auth.py
            ok = self.ctx.auth.http_login(
                self.session,
                start_url=self.baseUrl,
                username=self.loginUsername,
                password=self.loginPassword,
                login_path=self.loginPath,
                selectors=None,
                headers=None
            )
            if not ok:
                self.ctx.util.status("[!] HTTP login in XSSFuzzer failed")
                log.warning("HTTP login in XSSFuzzer failed")


    def prepare(self, ctx):
        """
            Build payloads
        """

        if self.prepared:
            return

        # Prebuilding to remove multiple canary and quote calls
        self.prebuiltPayloads = []
        seen = set()

        for raw in self.payloads:
            if raw in seen:
                continue

            seen.add(raw)
            marked = self.ctx.util.canary(raw, self.token)
            enc = quote(marked, safe="")
            self.prebuiltPayloads.append((raw, marked, enc))

        self.prepared = True


    def _context_payloads(self, url, method, fields, fuzzField, vals):
        """
            Probe once with a marker, see where it lands, and return break-out
            payloads tailored to that context as (label, marked, enc) tuples.
        """
        try:
            from .xss_context import detect_contexts, context_payloads
        except Exception:
            return []
        probe = f"xssprobe-{self.token}"
        try:
            if method == "POST":
                data = {f: (probe if f in fuzzField else vals.get(f, "test")) for f in fields}
                res = self.session.post(url, data=data, headers=self.headers,
                                        timeout=self.cfg["http"]["timeout_get_seconds"],
                                        allow_redirects=False)
            else:
                params = {f: (probe if f in fuzzField else vals.get(f, "test")) for f in fields}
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
            Build batch and execute via runBatch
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
            if self.bailEvent and self.bailEvent.is_set():
                break

            url = form.get("url")
            method = (form.get("method") or "POST").upper()
            fields = form.get("formFields") or []

            # Skip invalid form objects
            if not url or not fields:
                log.debug("Skipping invalid form object (url/fields missing): %s", form)
                continue

            # Normalize Url
            if not url.startswith("http"):
                url = f"{self.origin}{url}"

            fuzzField = [f for f in fields if self.ctx.util.is_fuzzable_field(f)]
            fuzzOnly = form.get("fuzz_only")
            if fuzzOnly:
                fuzzField = [f for f in fields if f in fuzzOnly]
            vals = form.get("values") or {}

            if not fuzzField:
                log.debug("No fuzzable fields for form %s", url)
                continue

            # Singular probe to check if reflective
            try:
                if not self.ctx.prob.probe_reflexivity(self.session, url, method, fields, fuzzField, self.token, self.headers,
                                                       values=vals):
                    log.debug("Form not reflective %s", url)
                    continue

            except Exception:
                log.debug("probeReflexivity failed for %s", url, exc_info=True)
                continue

            # Get baseline to check for submit buttons
            try:
                base = self.ctx.base.baseline_form(self.session, url, self.headers)
                baseHtml = base.get("content") or ""
            except Exception:
                log.debug("baselineForm failed for %s", url, exc_info=True)
                baseHtml = ""

            # Context-aware: try break-out payloads for where the value lands first
            formPayloads = self._context_payloads(url, method, fields, fuzzField, vals) + self.prebuiltPayloads

            if method == "POST":
                # POST form fuzzing (non-target fields keep their captured value)
                baseD = {f: vals.get(f, "test") for f in fields}
                baseD = self.ctx.util.auto_submits(baseHtml, baseD)
                for raw, marked, _enc in formPayloads:
                    # If bail on first then bail
                    if self.bailEvent and self.bailEvent.is_set():
                        break
                    data = dict(baseD)
                    for f in fuzzField:
                        data[f] = marked

                    meta = {
                        "kind": "xss_form",
                        "payload": raw,
                        "marked": marked,
                        "method": "POST",
                        "phase": "submit",
                        "origin_url": url,
                        "fields": list(fuzzField)
                    }

                    batch.append(("POST", url, {"headers": self.headers, "data": data, "allow_redirects": False},meta))

            else:
                # GET form fuzzing (non-target fields keep their captured value)
                baseP = {f: vals.get(f, "test") for f in fields}
                separator = "&" if "?" in url else "?"

                for raw, marked, enc in formPayloads:
                    # If bail on first then bail
                    if self.bailEvent and self.bailEvent.is_set():
                        break
                    params = dict(baseP)
                    for f in fuzzField:
                        params[f] = enc

                    logParams = [f"{k}={v}" for k, v in params.items()]
                    fullUrl = f"{url}{separator}{'&'.join(logParams)}"

                    meta = {
                        "kind": "xss_form",
                        "payload": raw,
                        "marked": marked,
                        "method": "GET",
                        "phase": "submit",
                        "origin_url": url,
                        "fields": list(fuzzField)
                    }

                    batch.append(( "GET", fullUrl,{"headers": self.headers, "allow_redirects": False}, meta))

        if not batch:
            return []

        findings = self.runBatch(batch, concurrency=self.cfg["concurrency"]["max_workers"])

        return findings


    def analyzeResponse(self, response, meta):
        """
            analyze the response for reflected XSS
        """
        # Skip non-HTML, xml and javascript
        ctype = (response.headers.get("Content-Type") or "").lower()

        if ctype and all(t not in ctype for t in ("html", "xml", "javascript", "svg")):
            return None

        # If token bytes not present skip
        content = response.content or b""
        if self.tokenB not in content:
            return None

        enc = response.encoding or "utf-8"
        body = content.decode(enc, errors="ignore")
        low = body.lower()
        lowU = unescape(body).lower()
        lowQ = unquote_plus(body).lower()

        # Detect XSS with detect function
        marked = (meta or {}).get("marked")
        if marked:
            mlow = marked.lower()
            if mlow not in low and mlow not in lowU and mlow not in lowQ:
                return None

        ok, indicator = self.ctx.dete.detect_xss(body, self.token)

        if not ok:
            return None

        target = response.url
        loc = response.headers.get("Location")
        if 300 <= response.status_code < 400 and loc:
            target = urljoin(response.url, loc)

        # revisit without payload to check if stored
        revisit = (meta or {}).get("origin_url") or target
        revisit = revisit.split("?", 1)[0]
        try:
            res = self.session.get(revisit, headers=self.headers, timeout=self.cfg["http"]["timeout_get_seconds"],allow_redirects=True)
            if self.tokenB in (res.content or b""):
                return None
        except Exception:
            log.debug("Revisit check failed for %s", revisit, exc_info=True)
            pass

        payload = (meta or {}).get("payload")
        method = (meta or {}).get("method")
        finding = Finding(
            type="xss_form",
            url=(meta or {}).get("origin_url") or response.url.split("?", 1)[0],
            method=method,
            param=",".join((meta or {}).get("fields") or []) or None,
            payload=payload,
            indicator=(indicator or "N/A"),
            status_code=response.status_code,
            response_snippet=body[:200],
        )
        setattr(finding, "bail", True)
        return finding