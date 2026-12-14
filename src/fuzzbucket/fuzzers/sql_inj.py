import logging

from urllib.parse import urlparse, quote

from ..runtime.context import AppContext
from ..core.base_fuzzer import AbstractFuzzer
from ..core.reporting import Finding
from . import sqli_verify

log = logging.getLogger(__name__)

class InjSQLFuzzer(AbstractFuzzer):
    """
        Takes the forms retrieved by the crawler and fuzzes them for SQLi vulnerabilities
    """
    name: str = "sqli"

    def __init__(self, baseUrl, wordlistPath=None, session=None, bailEvent=None, cfg=None, auth=False,loginUsername=None, loginPassword=None, loginPath=None,headers=None, ctx: AppContext | None = None):
        super().__init__(baseUrl=baseUrl, session=session, headers=headers, wordlistPath=wordlistPath,bailEvent=bailEvent, cfg=cfg)
        self.ctx=ctx
        if self.ctx is None:
            raise ValueError("Sqli Fuzzer requires an AppContext")

        if self.cfg["http"]["add_referer"]:
            self.headers["Referer"] = self.baseUrl

        # Authentication
        self.loginUsername = loginUsername
        self.loginPassword = loginPassword
        self.loginPath = loginPath
        self.auth = auth
        if self.auth and self.loginUsername and self.loginPassword:
            ok = self.ctx.auth.http_login(self.session, self.baseUrl, self.loginUsername, self.loginPassword, self.loginPath)
            if not ok:
                self.ctx.util.status("[!] HTTP login in SQLi Fuzzer failed")
                log.warning("HTTP login in SQLi Fuzzer failed")

        self.payloads = self.ctx.util.load_wordlist(self.wordlistPath) if self.wordlistPath is not None else []

        self.MAX_SAMPLES_PER_GROUP = self.cfg["sqli"]["max_samples_per_group"]

        self.targets = []
        self.vulnerableForms = {}


    def prepare(self, ctx):
        """
            Get valid form/target and probe
        """
        self.targets = []
        seen = set()
        if not ctx:
            return

        if isinstance(ctx, dict):
            forms = ctx.get("forms") or []
        else:
            forms = getattr(ctx, "forms", []) or []

        # Normalize Urls
        parsed = urlparse(self.baseUrl)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        # Sort Forms first for valid targets
        for form in forms:

            url = form.get("url")
            method = (form.get("method") or "POST").upper()
            fields = form.get("formFields") or []

            # Skip invalid form objects
            if not url or not fields:
                continue

            if not url.startswith("http"):
                url = f"{origin}{url}"

            tkey = (url, method, tuple(sorted(fields)))
            if tkey in seen:
                continue
            seen.add(tkey)

            fuzzTargets = [f for f in fields if self.ctx.util.is_fuzzable_field(f)]
            # -p restricts which params are fuzzed; others still get sent
            fuzzOnly = form.get("fuzz_only")
            if fuzzOnly:
                fuzzTargets = [f for f in fields if f in fuzzOnly]
            if not fuzzTargets:
                continue

            # Priority hint, not a filter: an unconfirmed target still gets the
            # short probe set in run() instead of being dropped.
            verdict = self.ctx.prob.probe_reactivity_verdict(self.session, url, method, fields, fuzzTargets,
                                                             dete=self.ctx.dete, headers=self.headers,
                                                             values=form.get("values") or {})

            # Get a baseline for later comparisons
            baseText, baseStatus = self.ctx.base.sqli_baseline(self.session, url, method, fields, util=self.ctx.util, headers=self.headers)

            self.targets.append({
                "url": url,
                "method": method,
                "fields": fields,
                "fuzz_targets": fuzzTargets,
                "base_text": baseText,
                "base_status": baseStatus,
                "values": form.get("values") or {},
                "reactive": bool(verdict.get("reactive")),
            })
        log.info("[SQLi] prepared %d forms (%d reactive)", len(self.targets),
                 sum(1 for t in self.targets if t.get("reactive")))


    def run(self, ctx=None):
        """
            Build batch and execute via runBatch
        """
        self.prepare(ctx)

        allFindings = []
        seen = set()

        if not self.targets or not self.payloads:
            log.info("[SQLi] nothing to fuzz ")
            return list(self.vulnerableForms.values())

        for targ in self.targets:
            url, method, fields = targ["url"], targ["method"], targ["fields"]
            fuzzTargets = targ["fuzz_targets"]
            baseText, baseStatus = targ["base_text"], targ["base_status"]
            vals = targ.get("values") or {}

            # Reactive target gets the full list; an unconfirmed one gets the
            # cheap probe set rather than being skipped outright.
            payloads = self.payloads if targ.get("reactive", True) else self.reduced_payloads(self.payloads)

            batch = []

            planned = len(payloads) * len(fuzzTargets)
            log.info("[SQLi] planning %d requests for %s %s", planned, method, url)

            for raw in payloads:
                # If bail on first then bail
                if self.bailEvent and self.bailEvent.is_set():
                    break

                jKey = (method, url, tuple(sorted(fields)), raw)
                if jKey in seen:
                    continue
                seen.add(jKey)

                for target in fuzzTargets:
                    # If bail on first then bail
                    if self.bailEvent and self.bailEvent.is_set():
                        break

                    if method == "POST":
                        # POST form fuzzing (non-target fields keep their captured value)
                        data = {f: (raw if f == target else vals.get(f, "1")) for f in fields}
                        data = self.ctx.util.auto_submits(baseText, data)
                        meta = {
                            "url": url, "method": "POST", "target": target, "payload": raw,
                            "base_text": baseText, "base_status": baseStatus, "fields": fields,"origin_url": url,
                            "verify": (url, method, tuple(fields), vals, baseText, baseStatus)
                        }
                        batch.append((
                            "POST", url,{"data": data, "headers": self.headers,
                             "timeout": self.cfg["http"]["timeout_post_seconds"],
                             "allow_redirects": self.cfg["http"]["redirects"]["fuzz_post"]},meta))

                    else:
                        # GET form fuzzing (non-target fields keep their captured value)
                        params = {f: (raw if f == target else vals.get(f, "1")) for f in fields}
                        params = self.ctx.util.auto_submits(baseText, params)

                        # Contruct GET requests
                        logParams = [f"{k}={quote(str(v), safe='')}" for k, v in params.items()]
                        separator = "&" if "?" in url else "?"
                        fullUrl = f"{url}{separator}{'&'.join(logParams)}"

                        meta = {
                            "url": fullUrl, "method": "GET", "target": target, "payload": raw,
                            "base_text": baseText, "base_status": baseStatus, "fields": fields,"origin_url": url,
                            "verify": (url, method, tuple(fields), vals, baseText, baseStatus)
                        }

                        batch.append((
                            "GET", url,{"params": params, "headers": self.headers,
                             "timeout": self.cfg["http"]["timeout_get_seconds"],
                            "allow_redirects": self.cfg["http"]["redirects"]["fuzz_get"]}, meta
                        ))

            allFindings.extend(self.runBatch(batch, concurrency=self.cfg["concurrency"]["max_workers"]) or [])
        # A bare 5xx or status change is re-tested with a plain control value
        # before it is reported (see sqli_verify)
        sqli_verify.verify_pending(self.vulnerableForms.values(), self._verify_send)
        return allFindings or list(self.vulnerableForms.values())

    def _verify_send(self, finding):
        """
            Build send(value) for the finding's field, every other field kept
            as the fuzz batch sent it. Returns (send, base_status, key).
        """
        vctx = getattr(finding, "_verify_ctx", None)
        if not vctx:
            return None
        url, method, fields, vals, baseText, baseStatus = vctx
        target = finding.param

        def send(value):
            filled = {f: (value if f == target else vals.get(f, "1")) for f in fields}
            filled = self.ctx.util.auto_submits(baseText, filled)
            try:
                if method == "POST":
                    return self.session.post(url, data=filled, headers=self.headers,
                                             timeout=self.cfg["http"]["timeout_post_seconds"],
                                             allow_redirects=self.cfg["http"]["redirects"]["fuzz_post"])
                return self.session.get(url, params=filled, headers=self.headers,
                                        timeout=self.cfg["http"]["timeout_get_seconds"],
                                        allow_redirects=self.cfg["http"]["redirects"]["fuzz_get"])
            except Exception:
                log.debug("SQLi verify request failed for %s", url, exc_info=True)
                return None

        return send, baseStatus, (url, method, target)


    def analyzeResponse(self, response, meta):
        """
            analyze the response for successful SQL injection or SQL errors
        """
        body = (response.text or "")
        statusC = getattr(response, "status_code", 0)

        baseText = (meta or {}).get("base_text", "")
        baseStatus = (meta or {}).get("base_status", 0)
        payload = (meta or {}).get("payload")
        method = (meta or {}).get("method")
        target = (meta or {}).get("target")
        finUrl = (meta or {}).get("url") or getattr(response, "url", "")

        fields = meta.get("fields") or []
        actionUrl = meta.get("origin_url") or finUrl.split("?", 1)[0]

        # Fresh baseline to double check
        freshText, freshStatus = self.ctx.base.sqli_baseline(self.session, actionUrl, method, fields, util=self.ctx.util, headers=self.headers)

        # Check for SQL Error
        isErr, indicator = self.ctx.dete.detect_sql_error(body)

        # A client error (4xx) with no SQL error text is never a SQLi hit
        # (e.g. a WAF 403), so do not let the content diff flag it either.
        if 400 <= statusC < 500 and not isErr:
            return None

        # A real SQL error, or a server error (5xx) that the baseline did not
        # produce. Client errors (4xx, e.g. a WAF 403) are NOT treated as SQLi.
        if isErr or (statusC >= 500 and statusC != baseStatus):

            fErr, _ = self.ctx.dete.detect_sql_error(freshText or "")
            if fErr or (freshStatus >= 500 and freshStatus != baseStatus):
                log.debug("Second baseline matched (%s) false positive", actionUrl)
                return None

            pageKey = finUrl.split("?", 1)[0].split("#", 1)[0]
            resultsKey = (pageKey,"sql_error", "sqli_potential")
            find = self.vulnerableForms.get(resultsKey)
            if not find:
                self.vulnerableForms[resultsKey] = Finding(
                    type="sqli_potential",
                    url=pageKey,
                    method=method,
                    param=target,
                    payload=payload,
                    indicator=indicator or "sql_error",
                    status_code=statusC,
                    count=1,
                    payload_samples=[payload] if payload is not None else [],
                    response_snippet=(body or "")[:200]
                )
                find = self.vulnerableForms[resultsKey]
                setattr(find, "_verify_ctx", meta.get("verify"))
                if not isErr:
                    # 5xx with no SQL error text: verified in run()
                    sqli_verify.mark(find, "server_error", statusC)

            else:
                if payload is not None and len(find.payload_samples) < self.MAX_SAMPLES_PER_GROUP and payload not in find.payload_samples:
                    find.payload_samples.append(payload)
                    find.count = (find.count or 0) + 1
                if isErr and sqli_verify.pending(find):
                    sqli_verify.clear(find)
                    find.indicator = indicator
            setattr(find, "bail", False)
            return find

        # Check for valid SQLi ran code
        freshTrips = (freshStatus != baseStatus) or self.ctx.dete.detect_sqli_diff(baseText, freshText or "", payload=None)
        contentDiff = bool(baseStatus) and self.ctx.dete.detect_sqli_diff(baseText, body, payload=payload)
        if baseStatus and (statusC != baseStatus or contentDiff):
            if freshTrips:
                log.debug("Second baseline matched (%s) false positive", actionUrl)
                return None

            pageKey = finUrl.split("?", 1)[0].split("#", 1)[0]
            resultsKey = (pageKey, method, target, "detected_sql_content", "sqli_inj")
            find = self.vulnerableForms.get(resultsKey)

            if not find:
                self.vulnerableForms[resultsKey] = Finding(
                    type="sqli_inj",
                    url=pageKey,
                    method=method,
                    param=target,
                    payload=payload,
                    indicator="detected_sql_content",
                    status_code=statusC,
                    count=1,
                    payload_samples=[payload] if payload is not None else [],
                    response_snippet=(body or "")[:200]
                )
                find = self.vulnerableForms[resultsKey]
                setattr(find, "bail", True)
                setattr(find, "_verify_ctx", meta.get("verify"))
                if not contentDiff:
                    # status change alone: verified in run()
                    sqli_verify.mark(find, "status_change", statusC)
            else:
                if payload is not None and len(find.payload_samples) < self.MAX_SAMPLES_PER_GROUP and payload not in find.payload_samples:
                    find.payload_samples.append(payload)
                    find.count = (find.count or 0) + 1
                if contentDiff and sqli_verify.pending(find):
                    sqli_verify.clear(find)
                    setattr(find, "bail", True)
            return find

        return None