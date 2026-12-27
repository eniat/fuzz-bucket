import logging
from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor, as_completed

from ..core.baseline import baseline_values
from ..core.report import build_evidence
from ..core.utility import get_cfg
from ..runtime import engine, runstate, session_guard
from ..runtime.context import AppContext
from ..runtime.throttle import BACKOFF_STATUSES, SEND_ERRORS, build_session

log = logging.getLogger(__name__)

class AbstractFuzzer (ABC):

    def __init__(self, base_url, session=None, headers =None, wordlist_path= None, bail_event=None, cfg=None, ctx: AppContext | None = None):
        self.base_url = base_url
        self.wordlist_path = wordlist_path
        self.cfg = cfg or (ctx.cfg if ctx else get_cfg())
        self.headers = headers or {"User-Agent": self.cfg["http"]["user_agent"]}
        self.bail_event = bail_event
        self.session = session

        # Create session if none given
        if self.session is None:
            mw = int(self.cfg["concurrency"]["max_workers"])
            # Shared throttled adapter: rate limiting, retries and 429 back off
            self.session = build_session(pool_size=mw)

    def use_login(self, auth, login_username, login_password, login_path, label):
        """
            Store the --auth details and log this fuzzer's session in with the
            HTTP form login. Shared by every fuzzer (it used to be copied into
            each __init__). Returns True/False for a login attempt, None when
            no login was asked for. A failed login stops the run (exit 2):
            fuzzing logged-out pages would read as a clean scan.
        """
        self.auth = auth
        self.login_username = login_username
        self.login_password = login_password
        self.login_path = login_path
        if not (self.auth and self.login_username and self.login_password):
            return None
        ok = self.ctx.auth.http_login(self.session, self.base_url, self.login_username,
                                      self.login_password, self.login_path)
        if not ok:
            self.ctx.util.status(f"[!] HTTP login in {label} failed")
            log.warning("HTTP login in %s failed", label)
            session_guard.mark_dead(self.ctx, f"{label} could not log in")
        return ok

    def prepare(self, ctx):
        """
            Optional for baselines, probes ect
        """
        return None

    def sqli_baselines(self, url, method, fields, targets, values):
        """
            One baseline per fuzzed field, each with the other fields' captured
            values in place. Fields whose baseline request would be identical
            (nothing captured) share one fetch.
        """
        fetched, out = {}, {}
        for target in targets:
            key = repr(sorted(baseline_values(fields, values, target).items()))
            if key not in fetched:
                fetched[key] = self.ctx.base.sqli_baseline(self.session, url, method, fields,
                                                           headers=self.headers, values=values, target=target)
            out[target] = fetched[key]
        return out

    def reduced_payloads(self, payloads):
        """
            A short, cheap probe set for a target the reactivity gate could not
            confirm: the two error probes, one boolean tautology and one timing
            payload, drawn from the live wordlist so --swordlist and mutation
            still apply. The gate is a priority hint, not a filter, so a target
            that fails it is throttled to this set rather than skipped, and any
            hit still goes through analyze_response / sqli_verify.
        """
        picks = []
        for p in payloads:
            low = (p or "").lower().strip()
            if low in ("'", '"') and p not in picks:
                picks.append(p)
        for p in payloads:
            low = (p or "").lower()
            if ("or 1=1" in low or "or '1'='1" in low) and p not in picks:
                picks.append(p)
                break
        util = getattr(getattr(self, "ctx", None), "util", None)
        if util is not None:
            for p in payloads:
                if util.is_blind_payload(p) and p not in picks:
                    picks.append(p)
                    break
        return picks or list(payloads[:4])


    @abstractmethod
    def analyze_response(self, response, meta):
        """
            Return a Finding
        """
        ...


    def send_request(self, method, url, **kwargs):
        """
            Send a request
        """
        # If bail on first then bail
        if self.bail_event and getattr(self.bail_event, "is_set", lambda: False)():
            return  None
        # A lost session stops all further sends
        if session_guard.is_dead():
            return None

        try:
            # To allow overrides
            allow = kwargs.pop("allow_redirects", None)
            timeout = kwargs.pop("timeout", None)

            kwargs.setdefault("headers", self.headers)
            if method.upper() == "POST":
                if allow is None:
                    allow = self.cfg["http"]["redirects"]["fuzz_post"]
                if timeout is None:
                    timeout = self.cfg["http"]["timeout_post_seconds"]
                return self.session.post( url, timeout=timeout, allow_redirects=allow, **kwargs)

            else:
                if allow is None:
                    allow = self.cfg["http"]["redirects"]["fuzz_get"]
                if timeout is None:
                    timeout = self.cfg["http"]["timeout_get_seconds"]
                return self.session.get(url, timeout=timeout, allow_redirects=allow, **kwargs)

        except SEND_ERRORS:
            log.debug("send_request failed: %s %s", method, url, exc_info=True)
            return None

    def run_batch (self, requests_list, concurrency =None, collect_raw=False):
        """
            Run a batch of requests and return the findings
        """

        findings = []
        if not requests_list:
            return findings

        # Pages that answered, and pages that stayed logged out after a re-login
        answered, refused = set(), {}

        # Cap per-fuzzer concurrency so nested pools (phase pool x batch pool)
        # stay bounded; actual request rate is also capped by the throttle.
        want = concurrency or int(self.cfg["concurrency"]["max_workers"])
        cap = int(self.cfg["concurrency"].get("batch_workers", want))
        max_workers = max(1, min(want, cap))

        resume = engine.current().resume

        with ThreadPoolExecutor(max_workers= max_workers) as executor:
            futures = {}
            futures_req = {}
            futures_key = {}
            for method, url, kwargs, meta in requests_list:
                if self.bail_event and self.bail_event.is_set():
                    break

                # Skip a request already completed in an earlier --resume run
                key = resume.key(method, url, kwargs, meta) if resume else None
                if key and resume.is_done(key):
                    continue

                fut = executor.submit(self.send_request, method, url, **dict(kwargs or {}))
                futures[fut] = meta
                futures_req[fut] = (method, url, kwargs)
                futures_key[fut] = key

            for fut in as_completed(futures):
                if self.bail_event and self.bail_event.is_set():
                    break
                if session_guard.is_dead():
                    break

                try:
                    res = fut.result()

                except Exception:
                    # A bug, not the network: send_request answers None for that
                    log.debug("Future failed in run_batch", exc_info=True)
                    runstate.problem("a check crashed while sending (see --log), so it was not fully tested")
                    continue

                if res is None:
                    continue

                meta = futures[fut] or {}

                # A dropped authenticated session: never analyse the logged-out
                # response (it is not the app's answer to the payload). Re-login
                # and resend the request once; if that fails the run stops.
                if session_guard.enabled() and session_guard.looks_logged_out(res):
                    if not session_guard.recover(self.session, getattr(self, "ctx", None)):
                        break
                    method, url, kwargs = futures_req[fut]
                    res = self.send_request(method, url, **dict(kwargs or {}))
                    if res is None:
                        continue
                    if session_guard.looks_logged_out(res):
                        refused[(method, url.split("?", 1)[0])] = res.status_code
                        continue

                method, url, _kwargs = futures_req[fut]
                answered.add((method, url.split("?", 1)[0]))

                # If raw responses required
                if collect_raw:
                    findings.append((res, meta))
                    continue

                try:
                    finding = self.analyze_response(res, meta)

                except Exception:
                    # One response that breaks a detector must not lose the rest
                    log.debug("analyze_response failed", exc_info=True)
                    runstate.problem("a check crashed on a response (see --log), so it was not fully tested")
                    continue

                # Answered by the logged-in app and looked at, so a resumed run
                # need not repeat it. A logged-out answer never gets here and is
                # sent again, and so is one the target's rate limit refused.
                if resume and futures_key.get(fut) and res.status_code not in BACKOFF_STATUSES:
                    resume.mark(futures_key[fut])

                if finding:
                    # Capture full request/response/curl evidence once per finding
                    if getattr(finding, "evidence", None) is None:
                        finding.evidence = build_evidence(res)
                    findings.append(finding)
                    runstate.add_findings([finding])
                    bail = getattr(finding, "bail", False)
                    if self.bail_event and bail:
                        self.bail_event.set()
                        break

            # Do not send what is still queued after a bail or a lost session
            for pending in futures:
                pending.cancel()

        # One refused payload can be the app's answer to it. A page that never
        # let the logged-in session through was not tested.
        for (method, url), status in refused.items():
            if (method, url) not in answered:
                runstate.problem(f"{method} {url} still looked logged out after logging in "
                                 f"(status {status}), so it was not tested")
        return findings
