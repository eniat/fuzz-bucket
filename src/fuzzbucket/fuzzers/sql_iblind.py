import logging

from ..core.baseline import baseline_values
from ..core.reporting import Finding
from ..core.utility import query_string
from ..runtime import runstate
from ..runtime.throttle import net_elapsed_ms
from .sqli_common import SQLiFuzzer

log = logging.getLogger(__name__)

class BlindSQLiFuzzer(SQLiFuzzer):
    """
        Takes the forms retrieved by the crawler and fuzzes them for SQLi blind vulnerabilities
    """
    name: str = "sqli_blind"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Boolean true/False pairs, no duplicates in either list
        self.bool_pairs = list(dict.fromkeys(self.ctx.util.build_boolean_payloads()))
        self.payloads = list(dict.fromkeys(self.payloads))

        self.TIMING_PAYLOAD_TRIALS = self.cfg["sqli"]["timing_payload_trials"]
        self.TIMING_CONFIRM_PROBES = self.cfg["sqli"]["timing_confirm_probes"]

        self.precheck_bools: dict = {}

    def prepare(self, ctx):
        """
            Get valid form/targets and their baselines
        """
        self.targets = []
        for targ in self.select_targets(ctx):
            # Get a baseline for later comparisons
            targ["base_text"], targ["base_status"] = self.ctx.base.sqli_baseline(
                self.session, targ["url"], targ["method"], targ["fields"], util=self.ctx.util,
                headers=self.headers, values=targ["values"])
            self.targets.append(targ)

    def _run_timing(self):
        """
            Blind timing pass: per eligible parameter, send the delay payloads,
            compare medians to a per-parameter baseline, then re-confirm each hit
            serially so one slow payload does not drag the rest in. Returns the
            confirmed timing findings.
        """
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

            baselines_ms = self._timing_baselines(targ, sorted(allowed), self.cfg["sqli"]["timing_baseline_probes"])

            confirm_jobs = []
            for raw in self.payloads:
                # If bail on first then bail
                if self.bail_event and self.bail_event.is_set():
                    break

                if not self.ctx.util.is_blind_payload(raw):
                    continue

                payload = self.ctx.util.expand_time_token(raw)
                targets = [f for f in fields if f in allowed and baselines_ms[f] > 0.0]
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

                    if not self.ctx.dete.detect_sqli_blind(baselines_ms[target], test_ms):
                        continue

                    ckey = (url, method, tuple(sorted(fields)), target, payload)
                    if ckey in bl_seen:
                        continue
                    bl_seen.add(ckey)
                    confirm_jobs.append((target, payload))

            # Check previous hits again serially to stop other payloads having a domino effect
            if confirm_jobs:
                    hit_fields = sorted({target for target, _payload in confirm_jobs})
                    confirm_ms = self._timing_baselines(targ, hit_fields, self.TIMING_CONFIRM_PROBES)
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
                        if not self.ctx.dete.detect_sqli_blind(confirm_ms[target] or baselines_ms[target], test_ms):
                            continue

                        # Record the confirmed payload
                        fin_url = getattr(res, "url", url) or url
                        page_key = fin_url.split("?", 1)[0].split("#", 1)[0]
                        results_key = (page_key, "blind_sql_timing", "sqli_blind", target)

                        find = self.found.get(results_key)
                        if not find:
                            self.found[results_key] = Finding(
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
                            find = self.found[results_key]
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

        return timing_findings

    def _build_bool_batch(self):
        """
            One true/false request pair per eligible parameter (never several
            fields at once, so a boolean difference stays attributable). Returns
            the batch of (method, url, kwargs, meta) tuples.
        """
        b_seen = set()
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

                        separator = "&" if "?" in url else "?"
                        full_url_t = f"{url}{separator}{query_string(params_true)}"
                        full_url_f = f"{url}{separator}{query_string(params_false)}"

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

        return bool_batch

    def run(self, ctx=None):
        """
            Build batch and execute via run_batch
        """
        self.prepare(ctx)

        if not self.targets:
            return []

        bool_batch = self._build_bool_batch()

        self._bool_requests = {(req[3]["method"], req[1], req[3]["pair_id"], req[3]["kind"]): req for req in bool_batch}
        bool_findings = self.run_batch(bool_batch, concurrency=self.cfg["concurrency"]["max_workers"])
        self._confirm_booleans()

        # If bail on first then bail
        if self.bail_event and self.bail_event.is_set():
            return bool_findings

        # If there are no potential timing payloads skip
        if not self.payloads or not any(self.ctx.util.is_blind_payload(payload) for payload in self.payloads):
            return bool_findings

        timing_findings = self._run_timing()

        return (bool_findings or []) + (timing_findings or [])

    def _timing_baselines(self, targ, targets, probes):
        """
            Baseline time per fuzzed field, with the other fields' captured
            values in place so a slow page is timed as that same slow page.
            Fields whose baseline request would be identical share one timing.
        """
        url, method, fields, vals = targ["url"], targ["method"], targ["fields"], targ.get("values") or {}
        timed, out = {}, {}
        for target in targets:
            key = repr(sorted(baseline_values(fields, vals, target).items()))
            if key not in timed:
                timed[key] = self.ctx.base.get_blind_baseline(self.session, url, method, fields, util=self.ctx.util,
                                                              probes=probes, headers=self.headers,
                                                              values=vals, target=target)
            out[target] = timed[key]
        return out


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

        if self._pair_differs(true, false):
            page_key = (true["url"] or fin_url).split("?", 1)[0].split("#", 1)[0]
            results_key = (page_key, "blind_sql_boolean", "sqli_blind", target)
            payload_used = f'TRUE:{true["cond"]} | FALSE:{false["cond"]}'

            find = self.found.get(results_key)
            if not find:
                self.found[results_key] = Finding(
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
                find = self.found[results_key]

            else:
                find = self.found[results_key]
                find.count = (find.count or 0) + 1
                if len(find.payload_samples) < self.MAX_SAMPLES_PER_GROUP and payload_used not in find.payload_samples:
                    find.payload_samples.append(payload_used)
            find._bool_pairs = [*getattr(find, "_bool_pairs", []), (method, raw_url, pair_id, true, false)]
            # Not a reason to stop yet: _confirm_booleans() decides
            find.bail = False
            self.precheck_bools.pop(key, None)
            return find

        self.precheck_bools.pop(key, None)
        return None


    def _pair_differs(self, true, false):
        """
            Whether a true and a false condition gave different pages
        """
        if not self.ctx.dete.detect_sqli_diff(true["body"], false["body"], is_not_sqli_blind=False,
                                              true=true["cond"], false=false["cond"]):
            return False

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
        return true["status"] != false["status"] or size_ok


    def _confirm_booleans(self):
        """
            Ask each hit's pair again, false condition first. A page that only
            happened to change between two requests does not repeat the same way.
        """
        for find in self.found.values():
            pairs = getattr(find, "_bool_pairs", [])
            if not pairs:
                continue
            if any(self._pair_repeats(*pair) for pair in pairs[:self.MAX_SAMPLES_PER_GROUP]):
                find.bail = True
                if self.bail_event:
                    self.bail_event.set()
            else:
                find.confidence = "tentative"
                find.indicator = "blind_sql_boolean (did not repeat: the page changes on its own)"


    def _pair_repeats(self, method, url, pair_id, true, false):
        """
            The two pages differ again, and the same way round as before
        """
        pages = {}
        for kind in ("bool_false", "bool_true"):
            req = self._bool_requests.get((method, url, pair_id, kind))
            res = self.send_request(req[0], req[1], **dict(req[2])) if req else None
            if res is None:
                return False
            pages[kind] = {"body": res.text or "", "status": res.status_code, "cond": req[3]["cond"]}
        return (self._pair_differs(pages["bool_true"], pages["bool_false"])
                and not self._pair_differs(true, pages["bool_true"])
                and not self._pair_differs(false, pages["bool_false"]))
