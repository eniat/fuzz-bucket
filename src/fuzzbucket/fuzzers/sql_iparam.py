import logging
from urllib.parse import quote, urlparse

from ..core.base_fuzzer import AbstractFuzzer
from ..core.reporting import Finding
from ..runtime.context import AppContext
from . import sqli_verify

log = logging.getLogger(__name__)

class ParamSQLFuzzer(AbstractFuzzer):
    """
        Takes the endpoints retrieved by the crawler and fuzzes them for SQLi vulnerabilities
    """
    name: str = "sqli_param"

    def __init__(self, base_url, wordlist_path=None, session=None, bail_event=None, cfg=None, auth=False,login_username=None, login_password=None, login_path=None,headers=None, ctx: AppContext | None = None):
        super().__init__(base_url=base_url, session=session, headers=headers, wordlist_path=wordlist_path,bail_event=bail_event, cfg=cfg)
        self.ctx = ctx
        if self.ctx is None:
            raise ValueError("Sqli Param Fuzzer requires an AppContext")

        if self.cfg["http"]["add_referer"]:
            self.headers["Referer"] = self.base_url

        self.use_login(auth, login_username, login_password, login_path, "SQLi Fuzzer")

        self.payloads = self.ctx.util.load_wordlist(self.wordlist_path) if self.wordlist_path is not None else []

        self.MAX_SAMPLES_PER_GROUP = self.cfg["sqli"]["max_samples_per_group"]

        self.targets = []
        self.vulnerable_params = {}


    def prepare(self, ctx):
        """
            Get valid endpoints/target and probe
        """
        self.targets = []
        seen = set()

        if not ctx:
            return

        if isinstance(ctx, dict):
            endpoints = ctx.get("endpoints") or []
        else:
            endpoints = getattr(ctx, "endpoints", []) or []

        # Normalize Urls
        parsed = urlparse(self.base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        # Sort endpoints with parameters
        for ep in endpoints:

            if not isinstance(ep, dict):
                continue

            raw_url = ep.get("url")
            params = list(ep.get("params") or [])

            if not raw_url or not params:
                continue

            url = raw_url if raw_url.startswith("http") else f"{origin}{raw_url}"
            method = "GET"
            # Fields are the param keys
            fields = params[:]

            fuzz_targets = [f for f in fields if self.ctx.util.is_fuzzable_field(f)]
            fuzz_only = ep.get("fuzz_only")
            if fuzz_only:
                fuzz_targets = [f for f in fields if f in fuzz_only]
            if not fuzz_targets:
                continue

            tkey = (url, method, tuple(sorted(fields)))
            if tkey in seen:
                continue
            seen.add(tkey)

            # Get a baseline for later comparisons
            base_text, base_status = self.ctx.base.sqli_baseline(self.session, url, method, fields, util=self.ctx.util, headers= self.headers)

            # The gate is a priority hint, not a filter: a param it cannot
            # confirm as reactive still gets a short probe set (see run()),
            # so a wrong "not reactive" verdict can no longer guarantee a miss.
            verdict = self.ctx.prob.probe_reactivity_verdict(self.session, url, method, fields, fuzz_targets,
                                                             dete=self.ctx.dete, headers=self.headers,
                                                             values=ep.get("values") or {})

            self.targets.append({
                "url": url,
                "method": method,
                "fields": fields,
                "fuzz_targets": fuzz_targets,
                "base_text": base_text,
                "base_status": base_status,
                "values": ep.get("values") or {},
                "reactive": bool(verdict.get("reactive")),
            })

    def run(self, ctx=None):
        """
            Build batch and execute via run_batch
        """
        self.prepare(ctx)
        seen = set()

        if not self.targets or not self.payloads:
            return list(self.vulnerable_params.values())

        batch = []

        for targ in self.targets:
            url, method, fields = targ["url"], targ["method"], targ["fields"]
            fuzz_targets = targ["fuzz_targets"]
            base_text, base_status = targ["base_text"], targ["base_status"]
            vals = targ.get("values") or {}

            # Reactive target gets the full list; an unconfirmed one gets the
            # cheap probe set rather than being skipped outright.
            payloads = self.payloads if targ.get("reactive", True) else self.reduced_payloads(self.payloads)

            for raw in payloads:
                # If bail on first then bail
                if self.bail_event and self.bail_event.is_set():
                    break

                for target in fuzz_targets:
                    # If bail on first then bail
                    if self.bail_event and self.bail_event.is_set():
                        break

                    j_key = (method,url, tuple(sorted(fields)), target, raw)
                    if j_key in seen:
                        continue
                    seen.add(j_key)

                    if method == "POST":
                        # POST param fuzzing (non-target params keep their value)
                        data = {f: (raw if f == target else vals.get(f, "1")) for f in fields}
                        data = self.ctx.util.auto_submits(base_text, data)
                        meta = {
                            "url": url, "method": "POST", "target": target, "payload": raw,
                            "base_text": base_text, "base_status": base_status,
                            "verify": (url, "POST", tuple(fields), vals, base_text, base_status)
                        }
                        batch.append((
                            "POST", url,{"data": data, "headers": self.headers,
                             "timeout": self.cfg["http"]["timeout_post_seconds"],
                             "allow_redirects": self.cfg["http"]["redirects"]["fuzz_post"]},meta))

                    else:
                        # GET param fuzzing (non-target params keep their value)
                        params = {f: (raw if f == target else vals.get(f, "1")) for f in fields}
                        params = self.ctx.util.auto_submits(base_text, params)

                        # Contruct GET requests
                        log_params = [f"{k}={quote(str(v), safe='')}" for k, v in params.items()]
                        separator = "&" if "?" in url else "?"
                        full_url = f"{url}{separator}{'&'.join(log_params)}"

                        meta = {
                            "url": full_url, "method": "GET", "target": target, "payload": raw,
                            "base_text": base_text, "base_status": base_status,
                            "verify": (url, "GET", tuple(fields), vals, base_text, base_status)
                        }

                        batch.append((
                            "GET", url,{"params": params, "headers": self.headers,
                             "timeout": self.cfg["http"]["timeout_get_seconds"],
                            "allow_redirects": self.cfg["http"]["redirects"]["fuzz_get"]}, meta
                        ))

        findings = self.run_batch(batch, concurrency=self.cfg["concurrency"]["max_workers"])
        # A bare 5xx or status change is re-tested with a plain control value
        # before it is reported (see sqli_verify)
        sqli_verify.verify_pending(self.vulnerable_params.values(), self._verify_send)
        return findings or list(self.vulnerable_params.values())

    def _verify_send(self, finding):
        """
            Build send(value) for the finding's parameter, every other field
            kept as the fuzz batch sent it. Returns (send, base_status, key).
        """
        vctx = getattr(finding, "_verify_ctx", None)
        if not vctx:
            return None
        url, method, fields, vals, base_text, base_status = vctx
        target = finding.param

        def send(value):
            filled = {f: (value if f == target else vals.get(f, "1")) for f in fields}
            filled = self.ctx.util.auto_submits(base_text, filled)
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

        return send, base_status, (url, method, target)


    def analyze_response(self, response, meta):
        """
            analyze the response for successful SQL injection or SQL errors
        """
        body = (response.text or "")
        status_c = getattr(response, "status_code", 0)

        base_text = (meta or {}).get("base_text", "")
        base_status = (meta or {}).get("base_status", 0)
        payload = (meta or {}).get("payload")
        method = (meta or {}).get("method")
        target = (meta or {}).get("target")
        fin_url = (meta or {}).get("url") or getattr(response, "url", "")


        # Check for SQL Error
        is_err, indicator = self.ctx.dete.detect_sql_error(body)

        base_lower = (base_text or "").lower()
        if is_err and indicator and indicator.lower() in base_lower:
            is_err = False

        # A client error (4xx) with no SQL error text is never a SQLi hit
        # (e.g. a WAF 403), so do not let the content diff flag it either.
        if 400 <= status_c < 500 and not is_err:
            return None

        # A real SQL error, or a server error (5xx) the baseline did not produce.
        # Client errors (4xx, e.g. a WAF 403) are NOT treated as SQLi.
        if is_err or (status_c >= 500 and status_c != base_status):
            page_key = fin_url.split("?", 1)[0].split("#", 1)[0]
            results_key = (page_key, method, target, "sql_error", "sqli_potential")
            find = self.vulnerable_params.get(results_key)
            if not find:
                self.vulnerable_params[results_key] = Finding(
                    type="sqli_potential",
                    url=page_key,
                    method=method,
                    param=target,
                    payload=payload,
                    indicator=indicator or "sql_error",
                    status_code=status_c,
                    count=1,
                    payload_samples=[payload] if payload is not None else [],
                    response_snippet=(body or "")[:200]
                )
                find = self.vulnerable_params[results_key]
                find._verify_ctx = (meta or {}).get("verify")
                if not is_err:
                    # 5xx with no SQL error text: verified in run()
                    sqli_verify.mark(find, "server_error", status_c)

            else:
                find.count = (find.count or 0) + 1
                if payload is not None and len(
                        find.payload_samples) < self.MAX_SAMPLES_PER_GROUP and payload not in find.payload_samples:
                    find.payload_samples.append(payload)
                if is_err and sqli_verify.pending(find):
                    # a real SQL error signature turned up: no need to verify
                    sqli_verify.clear(find)
                    find.indicator = indicator
            find.bail = False
            return find

        if status_c == base_status:
            abs_delta = abs(len(body) - len(base_text))
            rel_delta = abs_delta / max(1, len(base_text))
            if abs_delta < 40 and rel_delta < 0.02:
                return None

        # Check for valid SQLi ran code
        content_diff = bool(base_status) and self.ctx.dete.detect_sqli_diff(base_text, body, payload=payload)
        if base_status and (status_c != base_status or content_diff):

            page_key = fin_url.split("?", 1)[0].split("#", 1)[0]
            results_key = (page_key, method, target, "detected_sql_content", "sqli_inj")
            find = self.vulnerable_params.get(results_key)

            if not find:
                self.vulnerable_params[results_key] = Finding(
                    type="sqli_inj",
                    url=page_key,
                    method=method,
                    param=target,
                    payload=payload,
                    indicator="detected_sql_content",
                    status_code=status_c,
                    count=1,
                    payload_samples=[payload] if payload is not None else [],
                    response_snippet=(body or "")[:200]
                )
                find = self.vulnerable_params[results_key]
                find.bail = True
                find._verify_ctx = (meta or {}).get("verify")
                if not content_diff:
                    # status change alone: verified in run()
                    sqli_verify.mark(find, "status_change", status_c)
            else:
                find.count = (find.count or 0) + 1
                if payload is not None and len(find.payload_samples) < self.MAX_SAMPLES_PER_GROUP and payload not in find.payload_samples:
                    find.payload_samples.append(payload)
                if content_diff and sqli_verify.pending(find):
                    sqli_verify.clear(find)
                    find.bail = True
            return find

        return None
