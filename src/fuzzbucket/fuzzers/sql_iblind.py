import logging
from urllib.parse import quote, urlparse

from ..core.base_fuzzer import AbstractFuzzer
from ..core.reporting import Finding
from ..runtime import runstate
from ..runtime.context import AppContext
from ..runtime.throttle import net_elapsed_ms

log = logging.getLogger(__name__)

class BlindSQLiFuzzer(AbstractFuzzer):
    """
        Takes the forms retrieved by the crawler and fuzzes them for SQLi blind vulnerabilities
    """
    name: str = "sqli_blind"

    def __init__(self, base_url, wordlist_path=None, session=None, bail_event=None, cfg=None, auth=False, login_username=None, login_password=None, login_path=None, headers=None, ctx: AppContext | None = None):
        super().__init__(base_url=base_url, session=session, headers=headers, wordlist_path=wordlist_path, bail_event=bail_event, cfg=cfg)
        self.ctx=ctx
        if self.ctx is None:
            raise ValueError("Sqli Blind Fuzzer requires an AppContext")

        if self.cfg["http"]["add_referer"]:
            self.headers["Referer"] = self.base_url

        self.use_login(auth, login_username, login_password, login_path, "SQLi Fuzzer")

        self.payloads = self.ctx.util.load_wordlist(self.wordlist_path) if self.wordlist_path is not None else []
        # Build boolean true/False pairs
        self.bool_pairs = self.ctx.util.build_boolean_payloads()

        # Sort to make sure no duplicates
        self.bool_pairs = list(dict.fromkeys(self.bool_pairs))
        self.payloads = list(dict.fromkeys(self.payloads))

        self.MAX_SAMPLES_PER_GROUP = self.cfg["sqli"]["max_samples_per_group"]
        self.TIMING_PAYLOAD_TRIALS = self.cfg["sqli"]["timing_payload_trials"]
        self.TIMING_CONFIRM_PROBES = self.cfg["sqli"]["timing_confirm_probes"]

        self.targets = []
        self.precheck_bools = {}
        self.vulnerable_forms = {}


    def prepare(self, ctx):
        """
            Get valid form/targets probe and make payloads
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

        # Forms first
        for form in forms:

            url = form.get("url")
            method = (form.get("method") or "POST").upper()
            fields = form.get("form_fields") or []

            # Skip invalid form objects
            if not url or not fields:
                continue

            if not url.startswith("http"):
                url = f"{origin}{url}"

            fuzz_targets = [f for f in fields if self.ctx.util.is_fuzzable_field(f)]
            fuzz_only = form.get("fuzz_only")
            if fuzz_only:
                fuzz_targets = [f for f in fields if f in fuzz_only]
            if not fuzz_targets:
                continue

            tkey = (url, method, tuple(sorted(fields)))
            if tkey in seen:
                continue
            seen.add(tkey)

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
            })


    def run(self, ctx=None):
        """
            Build batch and execute via run_batch
        """
        self.prepare(ctx)
        b_seen = set()

        if not self.targets:
            return []

        # First create the boolean batch
        bool_batch = []
        for targ in self.targets:
            # If bail on first then bail
            if self.bail_event and self.bail_event.is_set():
                break

            url, method, fields = targ["url"], targ["method"], targ["fields"]
            base_text = targ["base_text"]
            allowed = set(targ.get("fuzz_targets") or [])
            vals = targ.get("values") or {}

            # Test one parameter per true/false pair. Mutating every eligible
            # field in the same request can create a boolean difference but
            # cannot attribute it to a specific parameter.
            for target in sorted(allowed):
                for true_cond, false_cond in self.bool_pairs:
                    if self.bail_event and self.bail_event.is_set():
                        break

                    pair_id = f"{target}|||{true_cond}|||{false_cond}"
                    f_key = tuple(sorted(fields))
                    b_key_t = ("BOOL", method, url, f_key, pair_id, "T")
                    b_key_f = ("BOOL", method, url, f_key, pair_id, "F")

                    do_true = b_key_t not in b_seen
                    do_false = b_key_f not in b_seen
                    if do_true:
                        b_seen.add(b_key_t)
                    if do_false:
                        b_seen.add(b_key_f)

                    if method == "POST":
                        data_true = {field: ("1" + true_cond if field == target else vals.get(field, "1"))
                                     for field in fields}
                        data_false = {field: ("1" + false_cond if field == target else vals.get(field, "1"))
                                      for field in fields}
                        data_true = self.ctx.util.auto_submits(base_text, data_true)
                        data_false = self.ctx.util.auto_submits(base_text, data_false)
                        if do_true:
                            bool_batch.append((
                                "POST", url, {"headers": self.headers, "data": data_true,
                                 "timeout": self.cfg["sqli"]["timeout_blind"], "allow_redirects": self.cfg["http"]["redirects"]["fuzz_post"]},
                                {"phase": "bool", "kind": "bool_true", "pair_id": pair_id, "method": "POST",
                                 "url": url, "raw_url": url, "fields": tuple(sorted(fields)), "cond": true_cond, "target": target}
                            ))
                        if do_false:
                            bool_batch.append((
                                "POST", url, {"headers": self.headers, "data": data_false,
                                 "timeout": self.cfg["sqli"]["timeout_blind"], "allow_redirects": self.cfg["http"]["redirects"]["fuzz_post"]},
                                {"phase": "bool", "kind": "bool_false", "pair_id": pair_id, "method": "POST",
                                 "url": url, "raw_url": url, "fields": tuple(sorted(fields)), "cond": false_cond, "target": target}
                            ))
                    else:
                        params_true = {field: ("1" + true_cond if field == target else vals.get(field, "1"))
                                       for field in fields}
                        params_false = {field: ("1" + false_cond if field == target else vals.get(field, "1"))
                                        for field in fields}
                        params_true = self.ctx.util.auto_submits(base_text, params_true)
                        params_false = self.ctx.util.auto_submits(base_text, params_false)

                        log_params_t = [f"{k}={quote(str(value), safe='')}"
                                        for k, values in params_true.items()
                                        for value in (values if isinstance(values, (list, tuple)) else [values])]
                        log_params_f = [f"{k}={quote(str(value), safe='')}"
                                        for k, values in params_false.items()
                                        for value in (values if isinstance(values, (list, tuple)) else [values])]
                        separator = "&" if "?" in url else "?"
                        full_url_t = f"{url}{separator}{'&'.join(log_params_t)}"
                        full_url_f = f"{url}{separator}{'&'.join(log_params_f)}"

                        if do_true:
                            bool_batch.append((
                                "GET", url, {"headers": self.headers, "params": params_true,
                                 "timeout": self.cfg["sqli"]["timeout_blind"], "allow_redirects": self.cfg["http"]["redirects"]["fuzz_get"]},
                                {"phase": "bool", "kind": "bool_true", "pair_id": pair_id, "method": "GET",
                                 "url": full_url_t, "raw_url": url, "fields": tuple(sorted(fields)), "cond": true_cond, "target": target}
                            ))
                        if do_false:
                            bool_batch.append((
                                "GET", url, {"headers": self.headers, "params": params_false,
                                 "timeout": self.cfg["sqli"]["timeout_blind"], "allow_redirects": self.cfg["http"]["redirects"]["fuzz_get"]},
                                {"phase": "bool", "kind": "bool_false", "pair_id": pair_id, "method": "GET",
                                 "url": full_url_f, "raw_url": url, "fields": tuple(sorted(fields)), "cond": false_cond, "target": target}
                            ))

        bool_findings = self.run_batch(bool_batch, concurrency=self.cfg["concurrency"]["max_workers"])

        # If bail on first then bail
        if self.bail_event and self.bail_event.is_set():
            return bool_findings

        # If there are no potential timing payloads skip
        if not self.payloads or not any(self.ctx.util.is_blind_payload(payload) for payload in self.payloads):
            return bool_findings

        # Sequentially fuzz for blind timing
        timing_findings = []
        bl_seen = set()
        for targ in self.targets:
            # If bail on first then bail
            if self.bail_event and self.bail_event.is_set():
                break

            url, method, fields = targ["url"], targ["method"], targ["fields"]
            base_text = targ["base_text"]
            allowed = set(targ.get("fuzz_targets") or [])
            vals = targ.get("values") or {}

            baseline_ms = self.ctx.base.get_blind_baseline(self.session, url, method, fields, util=self.ctx.util, probes = self.cfg["sqli"]["timing_baseline_probes"] ,headers=self.headers)

            if baseline_ms <= 0.0:
                continue

            confirm_jobs = []
            for raw in self.payloads:
                # If bail on first then bail
                if self.bail_event and self.bail_event.is_set():
                    break

                if not self.ctx.util.is_blind_payload(raw):
                    continue

                payload = self.ctx.util.expand_time_token(raw)
                targets = [f for f in fields if f in allowed]
                if not targets:
                    continue

                for target in targets:
                    # If bail on first then bail
                    if self.bail_event and self.bail_event.is_set():
                        break
                    data = {}
                    params = {}

                    if method == "POST":
                        # POST form fuzzing
                        data = {f: (payload if f == target else vals.get(f, "1")) for f in fields}
                        data = self.ctx.util.auto_submits(base_text, data)

                    else:
                        # GET form fuzzing
                        params = {f: (payload if f == target else vals.get(f, "1")) for f in fields}
                        params = self.ctx.util.auto_submits(base_text, params)

                    # Run multiple trials to get more accurate reading
                    trial_elapses = []

                    for _ in range(max(1, int(self.TIMING_PAYLOAD_TRIALS))):
                        try:
                            if method == "POST":
                                res = self.session.post(url, data=data, headers=self.headers,
                                                        timeout=self.cfg["sqli"]["timeout_blind"],
                                                        allow_redirects=self.cfg["http"]["redirects"]["fuzz_post"])

                            else:
                                res = self.session.get(url, params=params, headers=self.headers,
                                                       timeout=self.cfg["sqli"]["timeout_blind"],
                                                       allow_redirects=self.cfg["http"]["redirects"]["fuzz_get"])

                            # Convert and keep only time data (network time, excludes throttle waits)
                            trial_elapses.append(net_elapsed_ms(res))

                        except Exception:
                            log.debug("Timing trial request failed for %s", url, exc_info=True)
                            continue

                    if not trial_elapses:
                        continue

                    # Use the median to help with anomalies
                    trial_elapses.sort()
                    mid = len(trial_elapses) // 2
                    test_ms = trial_elapses[mid] if len(trial_elapses) % 2 == 1 else (trial_elapses[mid - 1] + trial_elapses[mid]) / 2.0

                    if not self.ctx.dete.detect_sqli_blind(baseline_ms, test_ms):
                        continue

                    ckey = (url, method, tuple(sorted(fields)), target, payload)
                    if ckey in bl_seen:
                        continue
                    bl_seen.add(ckey)
                    confirm_jobs.append((target, payload))

            # Check previous hits again serially to stop other payloads having a domino effect
            if confirm_jobs:
                    confirm_base_ms = self.ctx.base.get_blind_baseline(self.session, url, method, fields, probes=self.TIMING_CONFIRM_PROBES, util=self.ctx.util, headers = self.headers) or baseline_ms
                    for (target, payload) in confirm_jobs:
                        try:
                            if method == "POST":
                                # POST form fuzzing
                                data = {f: (payload if f == target else vals.get(f, "1")) for f in fields}
                                data = self.ctx.util.auto_submits(base_text, data)

                                res = self.session.post(
                                    url,
                                    data=data,
                                    headers=self.headers,
                                    timeout=self.cfg["sqli"]["timeout_blind"],
                                    allow_redirects=self.cfg["http"]["redirects"]["fuzz_post"]
                                )

                            else:
                                # GET form fuzzing
                                params = {f: (payload if f == target else vals.get(f, "1")) for f in fields}
                                params = self.ctx.util.auto_submits(base_text, params)

                                res = self.session.get(
                                    url,
                                    params=params,
                                    headers=self.headers,
                                    timeout=self.cfg["sqli"]["timeout_blind"],
                                    allow_redirects=self.cfg["http"]["redirects"]["fuzz_get"]
                                )

                        except Exception:
                            log.debug("Timing confirm request failed for %s", url, exc_info=True)
                            continue

                        # Confirm the timing
                        test_ms = net_elapsed_ms(res)
                        if not self.ctx.dete.detect_sqli_blind(confirm_base_ms, test_ms):
                            continue

                        # Record the confirmed payload
                        fin_url = getattr(res, "url", url) or url
                        page_key = fin_url.split("?", 1)[0].split("#", 1)[0]
                        results_key = (page_key, "blind_sql_timing", "sqli_blind", target)

                        find = self.vulnerable_forms.get(results_key)
                        if not find:
                            self.vulnerable_forms[results_key] = Finding(
                                type="sqli_blind",
                                url=page_key,
                                method=method,
                                param=target,
                                payload=payload,
                                indicator="blind_sql_timing",
                                status_code=res.status_code,
                                count=1,
                                payload_samples=[payload],
                                response_snippet=(res.text or "")[:200]
                            )
                            find = self.vulnerable_forms[results_key]
                            try:
                                from ..core.report import build_evidence
                                find.evidence = build_evidence(res)
                            except Exception:
                                log.debug("blind evidence capture failed", exc_info=True)
                            runstate.add_findings([find])

                        else:
                            find.count = (find.count or 0) + 1
                            if len(find.payload_samples) < self.MAX_SAMPLES_PER_GROUP and payload not in find.payload_samples:
                                find.payload_samples.append(payload)

                        find.bail = True
                        timing_findings.append(find)

        return (bool_findings or []) + (timing_findings or [])


    def analyze_response(self, response, meta):
        """
            analyze the response for successful SQL blind injection
        """
        meta = meta or {}
        if meta.get("phase") != "bool":
            return None

        kind = meta.get("kind")
        method = meta.get("method")
        pair_id = meta.get("pair_id")
        fields = meta.get("fields") or ()
        raw_url = meta.get("raw_url") or meta.get("url") or getattr(response, "url", "")
        fin_url = getattr(response, "url", meta.get("url") or "")
        body = response.text or ""
        status_c = getattr(response, "status_code", 0)
        cond_str = meta.get("cond", "")

        # Store bools then check when we have both
        target = meta.get("target")
        key = (method, raw_url, fields, target, pair_id)
        slot = self.precheck_bools.setdefault(key, {})
        slot[kind] = {"body": body, "status": status_c, "url": fin_url, "cond": cond_str}

        if "bool_true" not in slot or "bool_false" not in slot:
            return None

        true, false = slot["bool_true"], slot["bool_false"]

        if self.ctx.dete.detect_sqli_diff(true["body"], false["body"], is_not_sqli_blind=False, true=true["cond"], false=false["cond"]):

            # A keyword divergence alone is weak (the lists are English words
            # that come and go on dynamic pages), so also require either a
            # status difference or a meaningful size change: at least an
            # absolute floor AND a fraction of the larger page, not a single
            # byte. The fraction stops a large dynamic page that drifts a few
            # bytes between requests from reading as a hit.
            size_delta = abs(len(true["body"]) - len(false["body"]))
            min_delta = int(self.cfg["sqli"].get("boolean_min_size_delta", 8))
            min_ratio = float(self.cfg["sqli"].get("boolean_min_size_ratio", 0.05))
            longer = max(len(true["body"]), len(false["body"]), 1)
            size_ok = size_delta >= min_delta and (size_delta / longer) >= min_ratio
            if true["status"] != false["status"] or size_ok:

                page_key = (true["url"] or fin_url).split("?", 1)[0].split("#", 1)[0]
                results_key = (page_key, "blind_sql_boolean", "sqli_blind", target)
                payload_used = f'TRUE:{true["cond"]} | FALSE:{false["cond"]}'

                find = self.vulnerable_forms.get(results_key)
                if not find:
                    self.vulnerable_forms[results_key] = Finding(
                        type="sqli_blind",
                        url=page_key,
                        method=method,
                        param=target,
                        payload=payload_used,
                        indicator="blind_sql_boolean",
                        status_code=true["status"],
                        count=1,
                        payload_samples=[payload_used],
                        response_snippet=(true["body"] or "")[:200],
                    )
                    find = self.vulnerable_forms[results_key]

                else:
                    find = self.vulnerable_forms[results_key]
                    find.count = (find.count or 0) + 1
                    if len(find.payload_samples) < self.MAX_SAMPLES_PER_GROUP and payload_used not in find.payload_samples:
                        find.payload_samples.append(payload_used)
                find.bail = True
                self.precheck_bools.pop(key, None)
                return find

            self.precheck_bools.pop(key, None)
            return None
