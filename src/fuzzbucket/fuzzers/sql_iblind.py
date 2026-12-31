from __future__ import annotations

import logging
import statistics
from typing import TYPE_CHECKING, Any

import requests

from ..core import confirm
from ..core.baseline import baseline_values
from ..core.report import build_evidence
from ..core.reporting import Finding
from ..core.utility import query_string
from ..runtime import runstate
from ..runtime.throttle import answer, net_elapsed_ms
from . import sqli_verify
from .sqli_common import SQLiFuzzer

if TYPE_CHECKING:
    from ..core.base_fuzzer import Found, Request

log = logging.getLogger(__name__)

class BlindSQLiFuzzer(SQLiFuzzer):
    """
        Takes the forms retrieved by the crawler and fuzzes them for SQLi blind vulnerabilities
    """
    name: str = "sqli_blind"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # Boolean true/False pairs, no duplicates in either list
        self.bool_pairs = list(dict.fromkeys(self.ctx.util.build_boolean_payloads()))
        self.payloads = list(dict.fromkeys(self.payloads))

        self.TIMING_PAYLOAD_TRIALS = self.cfg["sqli"]["timing_payload_trials"]
        self.TIMING_CONFIRM_PROBES = self.cfg["sqli"]["timing_confirm_probes"]

        self.precheck_bools: dict = {}

    def prepare(self, ctx: Found) -> None:
        """
            Get valid form/targets and their baselines
        """
        self.targets = []
        for targ in self.select_targets(ctx):
            # Get a baseline for later comparisons
            targ["base_text"], targ["base_status"] = self.ctx.base.sqli_baseline(
                self.session, targ["url"], targ["method"], targ["fields"],
                headers=self.headers, values=targ["values"])
            self.targets.append(targ)

    def _send_timed(self, targ: dict[str, Any], target: str, payload: str) -> tuple[requests.Response, float] | None:
        """
            Send one payload in one field, the others at their captured value.
            Returns (response, network time in ms) or None. The network time
            leaves out the waits of the throttle.
        """
        url, method, vals = targ["url"], targ["method"], targ.get("values") or {}
        redirects = self.cfg["http"]["redirects"]
        sent = self.ctx.util.auto_submits(targ["base_text"], {f: (payload if f == target else vals.get(f, "1"))
                                                              for f in targ["fields"]})
        args: dict[str, Any] = {"headers": self.headers, "timeout": self.cfg["sqli"]["timeout_blind"]}
        if method == "POST":
            args["csrf_skip"] = [target]
            res = answer(lambda: self.session.post(url, data=sent, allow_redirects=redirects["fuzz_post"], **args),
                         method, url)
        else:
            res = answer(lambda: self.session.get(url, params=sent, allow_redirects=redirects["fuzz_get"], **args),
                         method, url)
        return None if res is None else (res, net_elapsed_ms(res))

    def _delay_scales(self, targ: dict[str, Any], target: str, payload: str) -> requests.Response | None:
        """
            Whether the database sleeps as long as it is told to. The payload
            is sent again with no delay, its own and three times that, one at a
            time. A page that is slow for any other reason (this text, a busy
            server) takes as long without the delay. Returns the response to
            the payload itself, or None.
        """
        times = []
        for factor in (0, 1, 3):
            text = self.ctx.util.scale_delay(payload, factor)
            if text is None:
                return None
            sent = (self._send_timed(targ, target, text) for _ in range(max(1, int(self.TIMING_CONFIRM_PROBES))))
            tries = [t for t in sent if t is not None]
            if not tries:
                return None
            # Noise only ever adds time, so the quickest try is the closest
            times.append(min(tries, key=lambda t: t[1]))
        base, once, thrice = (ms for _res, ms in times)
        asked = self.cfg["sqli"]["timing_threshold_ms"] / 1000.0
        if confirm.time_scales_linearly(base, once, asked, thrice, 3 * asked, floor_ratio=1.0, scale_low=2.0):
            return times[1][0]
        return None

    def _run_timing(self) -> list[Finding]:
        """
            Blind timing pass: per eligible parameter, send the delay payloads,
            compare medians to a per-parameter baseline, then confirm a hit by
            changing the delay (see _delay_scales). Returns the confirmed
            timing findings.
        """
        timing_findings = []
        payloads = [self.ctx.util.expand_time_token(p) for p in self.payloads if self.ctx.util.is_blind_payload(p)]
        for targ in self.targets:
            # If bail on first then bail
            if self.bailed():
                break

            allowed = [f for f in targ["fields"] if f in set(targ.get("fuzz_targets") or [])]
            baselines_ms = self._timing_baselines(targ, sorted(allowed), self.cfg["sqli"]["timing_baseline_probes"])

            for target in allowed:
                if baselines_ms[target] <= 0.0:
                    continue        # no baseline, already reported
                for payload in payloads:
                    # If bail on first then bail
                    if self.bailed():
                        break
                    find = self._try_delay(targ, target, payload, baselines_ms[target])
                    if find:
                        # One proof is enough, each costs several delays
                        timing_findings.append(find)
                        break

        return timing_findings

    def _try_delay(self, targ: dict[str, Any], target: str, payload: str, base_ms: float) -> Finding | None:
        """A Finding when this payload makes the database wait, else None."""
        # The median of a few trials helps with anomalies
        trials = [self._send_timed(targ, target, payload) for _ in range(max(1, int(self.TIMING_PAYLOAD_TRIALS)))]
        trial_ms = [t[1] for t in trials if t is not None]
        if not trial_ms or not self.ctx.dete.detect_sqli_blind(base_ms, statistics.median(trial_ms)):
            return None
        res = self._delay_scales(targ, target, payload)
        if res is None:
            log.debug("Slow with %r on %s, but not because of the delay", payload, targ["url"])
            return None

        page_key = (getattr(res, "url", "") or targ["url"]).split("?", 1)[0].split("#", 1)[0]
        find = Finding(
            type="sqli_blind",
            url=page_key,
            method=targ["method"],
            param=target,
            payload=payload,
            indicator="blind_sql_timing",
            status_code=res.status_code,
            count=1,
            payload_samples=[payload],
            response_snippet=(res.text or "")[:200]
        )
        find.evidence = build_evidence(res)
        find.bail = True
        self.found[(page_key, "blind_sql_timing", "sqli_blind", target)] = find
        runstate.add_findings([find])
        return find

    def _build_bool_batch(self) -> list[Request]:
        """
            One true/false request pair per eligible parameter (never several
            fields at once, so a boolean difference stays attributable). Returns
            the batch of (method, url, kwargs, meta) tuples.
        """
        batch: list = []
        for targ in self.targets:
            for target in sorted(set(targ.get("fuzz_targets") or [])):
                for true_cond, false_cond in self.bool_pairs:
                    if self.bailed():
                        return batch
                    pair_id = f"{target}|||{true_cond}|||{false_cond}"
                    batch.append(self._bool_request(targ, target, "bool_true", true_cond, pair_id))
                    batch.append(self._bool_request(targ, target, "bool_false", false_cond, pair_id))
        return batch

    def _bool_request(self, targ: dict[str, Any], target: str, kind: str, cond: str, pair_id: str) -> Request:
        """
            One half of a pair. The condition goes behind the parameter's real
            captured value ("42' AND (1=1)"), not a hardcoded "1", so the pair
            selects the same row the application normally returns.
        """
        url, fields, vals = targ["url"], targ["fields"], targ.get("values") or {}
        method = "POST" if targ["method"] == "POST" else "GET"
        own = vals.get(target, "1")
        if isinstance(own, (list, tuple)):
            own = own[0] if own else "1"

        sent = self.ctx.util.auto_submits(targ["base_text"], {f: (f"{own}{cond}" if f == target else vals.get(f, "1"))
                                                              for f in fields})
        kwargs = {"headers": self.headers, "timeout": self.cfg["sqli"]["timeout_blind"],
                  "allow_redirects": self.cfg["http"]["redirects"][f"fuzz_{method.lower()}"]}
        full_url = url
        if method == "POST":
            kwargs.update(data=sent, csrf_skip=[target])
        else:
            kwargs.update(params=sent)
            full_url = f"{url}{'&' if '?' in url else '?'}{query_string(sent)}"

        return method, url, kwargs, {"phase": "bool", "kind": kind, "pair_id": pair_id, "method": method,
                                     "url": full_url, "raw_url": url, "fields": tuple(sorted(fields)), "cond": cond,
                                     "target": target, "base_status": targ.get("base_status")}

    def run(self, ctx: Found = None) -> list[Finding]:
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
        if self.bailed():
            return bool_findings

        # If there are no potential timing payloads skip
        if not self.payloads or not any(self.ctx.util.is_blind_payload(payload) for payload in self.payloads):
            return bool_findings

        timing_findings = self._run_timing()

        return (bool_findings or []) + (timing_findings or [])

    def _timing_baselines(self, targ: dict[str, Any], targets: list[str], probes: int) -> dict[str, float]:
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
                timed[key] = self.ctx.base.get_blind_baseline(self.session, url, method, fields,
                                                              probes=probes, headers=self.headers,
                                                              values=vals, target=target,
                                                              page=targ["base_text"])
            out[target] = timed[key]
        return out


    def analyze_response(self, response: requests.Response, meta: dict[str, Any]) -> Finding | None:
        """
            analyze the response for successful SQL blind injection
        """
        meta = meta or {}
        if meta.get("phase") != "bool":
            return None

        kind = meta.get("kind")
        method = meta["method"]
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
        slot[kind] = {"body": body, "status": status_c, "url": fin_url, "cond": cond_str,
                      "base_status": meta.get("base_status")}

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


    def _pair_differs(self, true: dict[str, Any], false: dict[str, Any]) -> bool:
        """
            Whether a true and a false condition gave meaningfully different
            pages. A difference in HTTP status, in page structure (extra rows
            or <pre> blocks) or a clear size change is enough on its own;
            This no longer requires English success/failure wording, which
            used to miss a boolean SQLi whose only tell was a different number of
            rows (or a non-English page) and also mis-read a single page that
            holds both a "found" and a "not found" word as a difference.
            _confirm_booleans re-tests every hit, so a page that merely drifts
            does not survive. The two condition strings in a pair are the same
            length, so a reflected condition cannot create a size difference.
        """
        t_body, f_body = true["body"] or "", false["body"] or ""

        # A 4xx/5xx on either condition means the payload was rejected or
        # mishandled (a WAF 403, a validation 400, a crash), not evaluated as
        # SQL. A boolean difference only means something between two responses
        # the server answered normally, so such a pair is not a signal. This
        # stops a filter that blocks one condition from reading as "confirmed".
        for leg in (true, false):
            st, bs = leg.get("status"), leg.get("base_status")
            if st is not None and bs is not None and st >= 400 and st != bs:
                return False

        # A status difference between two normal responses is a strong signal
        if true["status"] != false["status"]:
            return True

        # Structure: one condition returned rows / <pre> the other did not.
        # Counts of raw tags are unaffected by a reflected (unparsed) payload.
        def counts(body: str) -> tuple[int, int, int]:
            low = body.lower()
            return low.count("<tr"), low.count("<td"), low.count("<pre")
        tr, td, pre = (abs(a - b) for a, b in zip(counts(t_body), counts(f_body), strict=False))
        if pre >= 2 or (tr >= 2 and td >= 2):
            return True

        # Size: a clear change relative to the larger page
        size_delta = abs(len(t_body) - len(f_body))
        min_delta = int(self.cfg["sqli"].get("boolean_min_size_delta", 8))
        min_ratio = float(self.cfg["sqli"].get("boolean_min_size_ratio", 0.05))
        longer = max(len(t_body), len(f_body), 1)
        return size_delta >= min_delta and (size_delta / longer) >= min_ratio


    def _confirm_booleans(self) -> None:
        """
            Ask each hit's pair again, false condition first. A page that only
            happened to change between two requests does not repeat the same way,
            and a word search does not care whether the condition is true.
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
                find.indicator = "blind_sql_boolean (did not hold up: the page changes on its own, or by the words sent)"


    def _pair_repeats(self, method: str, url: str, pair_id: str, true: dict[str, Any], false: dict[str, Any]) -> bool:
        """
            The two pages differ again, the same way round as before, and also
            for a true and a false condition made of the same characters
        """
        def fetch(kind: str, truth: bool | None = None) -> dict[str, Any] | None:
            req = self._bool_requests.get((method, url, pair_id, kind))
            if not req:
                return None
            kwargs, meta = dict(req[2]), req[3]
            if truth is not None:
                part = "data" if "data" in kwargs else "params"
                value = kwargs[part][meta["target"]]
                cond = sqli_verify.reworded(meta["cond"], truth)
                if cond is None:
                    return None
                kwargs[part] = {**kwargs[part], meta["target"]: value[:len(value) - len(meta["cond"])] + cond}
            res = self.send_request(req[0], req[1], **kwargs)
            if res is None:
                return None
            return {"body": res.text or "", "status": res.status_code, "base_status": meta.get("base_status")}

        again_false, again_true = fetch("bool_false"), fetch("bool_true")
        if not (again_false and again_true and self._pair_differs(again_true, again_false)):
            return False
        if self._pair_differs(true, again_true) or self._pair_differs(false, again_false):
            return False
        same_false, same_true = fetch("bool_true", truth=False), fetch("bool_true", truth=True)
        return bool(same_false and same_true and self._pair_differs(same_true, same_false))
