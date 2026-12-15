import logging
import threading
from urllib.parse import quote, urlparse

from ..core.base_fuzzer import AbstractFuzzer
from ..core.reporting import Finding
from ..runtime.context import AppContext
from . import sqli_verify

log = logging.getLogger(__name__)

class InjSQLFuzzer(AbstractFuzzer):
    """
        Takes the forms retrieved by the crawler and fuzzes them for SQLi vulnerabilities
    """
    name: str = "sqli"

    def __init__(self, base_url, wordlist_path=None, session=None, bail_event=None, cfg=None, auth=False,login_username=None, login_password=None, login_path=None,headers=None, ctx: AppContext | None = None):
        super().__init__(base_url=base_url, session=session, headers=headers, wordlist_path=wordlist_path,bail_event=bail_event, cfg=cfg)
        self.ctx=ctx
        if self.ctx is None:
            raise ValueError("Sqli Fuzzer requires an AppContext")

        if self.cfg["http"]["add_referer"]:
            self.headers["Referer"] = self.base_url

        self.use_login(auth, login_username, login_password, login_path, "SQLi Fuzzer")

        self.payloads = self.ctx.util.load_wordlist(self.wordlist_path) if self.wordlist_path is not None else []

        self.MAX_SAMPLES_PER_GROUP = self.cfg["sqli"]["max_samples_per_group"]

        self.targets = []
        self.vulnerable_forms = {}

        # The "second baseline" double-check in analyze_response is identical
        # for every response of a given (url, method, fields), so fetch it once
        # per target per batch instead of once per response. On GET that
        # baseline is two requests, so re-fetching it per response roughly
        # tripled this phase's request volume.
        self._fresh_baselines = {}
        self._fresh_lock = threading.Lock()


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
        parsed = urlparse(self.base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        # Sort Forms first for valid targets
        for form in forms:

            url = form.get("url")
            method = (form.get("method") or "POST").upper()
            fields = form.get("form_fields") or []

            # Skip invalid form objects
            if not url or not fields:
                continue

            if not url.startswith("http"):
                url = f"{origin}{url}"

            tkey = (url, method, tuple(sorted(fields)))
            if tkey in seen:
                continue
            seen.add(tkey)

            fuzz_targets = [f for f in fields if self.ctx.util.is_fuzzable_field(f)]
            # -p restricts which params are fuzzed; others still get sent
            fuzz_only = form.get("fuzz_only")
            if fuzz_only:
                fuzz_targets = [f for f in fields if f in fuzz_only]
            if not fuzz_targets:
                continue

            # Priority hint, not a filter: an unconfirmed target still gets the
            # short probe set in run() instead of being dropped.
            verdict = self.ctx.prob.probe_reactivity_verdict(self.session, url, method, fields, fuzz_targets,
                                                             dete=self.ctx.dete, headers=self.headers,
                                                             values=form.get("values") or {})

            # Get a baseline for later comparisons
            base_text, base_status = self.ctx.base.sqli_baseline(self.session, url, method, fields, util=self.ctx.util, headers=self.headers)

            self.targets.append({
                "url": url,
                "method": method,
                "fields": fields,
                "fuzz_targets": fuzz_targets,
                "base_text": base_text,
                "base_status": base_status,
                "values": form.get("values") or {},
                "reactive": bool(verdict.get("reactive")),
            })
        log.info("[SQLi] prepared %d forms (%d reactive)", len(self.targets),
                 sum(1 for t in self.targets if t.get("reactive")))


    def run(self, ctx=None):
        """
            Build batch and execute via run_batch
        """
        self.prepare(ctx)

        # Per-batch cache: do not carry a double-check baseline across runs.
        with self._fresh_lock:
            self._fresh_baselines.clear()

        all_findings = []
        seen = set()

        if not self.targets or not self.payloads:
            log.info("[SQLi] nothing to fuzz ")
            return list(self.vulnerable_forms.values())

        for targ in self.targets:
            url, method, fields = targ["url"], targ["method"], targ["fields"]
            fuzz_targets = targ["fuzz_targets"]
            base_text, base_status = targ["base_text"], targ["base_status"]
            vals = targ.get("values") or {}

            # Reactive target gets the full list; an unconfirmed one gets the
            # cheap probe set rather than being skipped outright.
            payloads = self.payloads if targ.get("reactive", True) else self.reduced_payloads(self.payloads)

            batch = []

            planned = len(payloads) * len(fuzz_targets)
            log.info("[SQLi] planning %d requests for %s %s", planned, method, url)

            for raw in payloads:
                # If bail on first then bail
                if self.bail_event and self.bail_event.is_set():
                    break

                j_key = (method, url, tuple(sorted(fields)), raw)
                if j_key in seen:
                    continue
                seen.add(j_key)

                for target in fuzz_targets:
                    # If bail on first then bail
                    if self.bail_event and self.bail_event.is_set():
                        break

                    if method == "POST":
                        # POST form fuzzing (non-target fields keep their captured value)
                        data = {f: (raw if f == target else vals.get(f, "1")) for f in fields}
                        data = self.ctx.util.auto_submits(base_text, data)
                        meta = {
                            "url": url, "method": "POST", "target": target, "payload": raw,
                            "base_text": base_text, "base_status": base_status, "fields": fields,"origin_url": url,
                            "verify": (url, method, tuple(fields), vals, base_text, base_status)
                        }
                        batch.append((
                            "POST", url,{"data": data, "headers": self.headers,
                             "timeout": self.cfg["http"]["timeout_post_seconds"],
                             "allow_redirects": self.cfg["http"]["redirects"]["fuzz_post"]},meta))

                    else:
                        # GET form fuzzing (non-target fields keep their captured value)
                        params = {f: (raw if f == target else vals.get(f, "1")) for f in fields}
                        params = self.ctx.util.auto_submits(base_text, params)

                        # Contruct GET requests
                        log_params = [f"{k}={quote(str(v), safe='')}" for k, v in params.items()]
                        separator = "&" if "?" in url else "?"
                        full_url = f"{url}{separator}{'&'.join(log_params)}"

                        meta = {
                            "url": full_url, "method": "GET", "target": target, "payload": raw,
                            "base_text": base_text, "base_status": base_status, "fields": fields,"origin_url": url,
                            "verify": (url, method, tuple(fields), vals, base_text, base_status)
                        }

                        batch.append((
                            "GET", url,{"params": params, "headers": self.headers,
                             "timeout": self.cfg["http"]["timeout_get_seconds"],
                            "allow_redirects": self.cfg["http"]["redirects"]["fuzz_get"]}, meta
                        ))

            all_findings.extend(self.run_batch(batch, concurrency=self.cfg["concurrency"]["max_workers"]) or [])
        # A bare 5xx or status change is re-tested with a plain control value
        # before it is reported (see sqli_verify)
        sqli_verify.verify_pending(self.vulnerable_forms.values(), self._verify_send)
        return all_findings or list(self.vulnerable_forms.values())

    def _verify_send(self, finding):
        """
            Build send(value) for the finding's field, every other field kept
            as the fuzz batch sent it. Returns (send, base_status, key).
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


    def _fresh_baseline(self, action_url, method, fields):
        """
            The "second baseline" used to reject false positives. Cached per
            (url, method, fields) so a batch of N payloads over M fields fetches
            it once per target, not once per response.
        """
        key = (action_url, method, tuple(sorted(fields)))
        with self._fresh_lock:
            cached = self._fresh_baselines.get(key)
        if cached is not None:
            return cached

        result = self.ctx.base.sqli_baseline(self.session, action_url, method, list(fields),
                                             util=self.ctx.util, headers=self.headers)
        with self._fresh_lock:
            # setdefault: if another thread fetched it first, reuse that one.
            return self._fresh_baselines.setdefault(key, result)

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

        fields = meta.get("fields") or []
        action_url = meta.get("origin_url") or fin_url.split("?", 1)[0]

        # Fresh baseline to double check, cached per (url, method, fields) for
        # the batch so it is fetched once rather than once per response.
        fresh_text, fresh_status = self._fresh_baseline(action_url, method, fields)

        # Check for SQL Error
        is_err, indicator = self.ctx.dete.detect_sql_error(body)

        # A client error (4xx) with no SQL error text is never a SQLi hit
        # (e.g. a WAF 403), so do not let the content diff flag it either.
        if 400 <= status_c < 500 and not is_err:
            return None

        # A real SQL error, or a server error (5xx) that the baseline did not
        # produce. Client errors (4xx, e.g. a WAF 403) are NOT treated as SQLi.
        if is_err or (status_c >= 500 and status_c != base_status):

            f_err, _ = self.ctx.dete.detect_sql_error(fresh_text or "")
            if f_err or (fresh_status >= 500 and fresh_status != base_status):
                log.debug("Second baseline matched (%s) false positive", action_url)
                return None

            page_key = fin_url.split("?", 1)[0].split("#", 1)[0]
            results_key = (page_key,"sql_error", "sqli_potential")
            find = self.vulnerable_forms.get(results_key)
            if not find:
                self.vulnerable_forms[results_key] = Finding(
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
                find = self.vulnerable_forms[results_key]
                find._verify_ctx = meta.get("verify")
                if not is_err:
                    # 5xx with no SQL error text: verified in run()
                    sqli_verify.mark(find, "server_error", status_c)

            else:
                if payload is not None and len(find.payload_samples) < self.MAX_SAMPLES_PER_GROUP and payload not in find.payload_samples:
                    find.payload_samples.append(payload)
                    find.count = (find.count or 0) + 1
                if is_err and sqli_verify.pending(find):
                    sqli_verify.clear(find)
                    find.indicator = indicator
            find.bail = False
            return find

        # Check for valid SQLi ran code
        fresh_trips = (fresh_status != base_status) or self.ctx.dete.detect_sqli_diff(base_text, fresh_text or "", payload=None)
        content_diff = bool(base_status) and self.ctx.dete.detect_sqli_diff(base_text, body, payload=payload)
        if base_status and (status_c != base_status or content_diff):
            if fresh_trips:
                log.debug("Second baseline matched (%s) false positive", action_url)
                return None

            page_key = fin_url.split("?", 1)[0].split("#", 1)[0]
            results_key = (page_key, method, target, "detected_sql_content", "sqli_inj")
            find = self.vulnerable_forms.get(results_key)

            if not find:
                self.vulnerable_forms[results_key] = Finding(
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
                find = self.vulnerable_forms[results_key]
                find.bail = True
                find._verify_ctx = meta.get("verify")
                if not content_diff:
                    # status change alone: verified in run()
                    sqli_verify.mark(find, "status_change", status_c)
            else:
                if payload is not None and len(find.payload_samples) < self.MAX_SAMPLES_PER_GROUP and payload not in find.payload_samples:
                    find.payload_samples.append(payload)
                    find.count = (find.count or 0) + 1
                if content_diff and sqli_verify.pending(find):
                    sqli_verify.clear(find)
                    find.bail = True
            return find

        return None
