import logging
import requests

from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor, as_completed

from ..core.utility import get_cfg
from ..runtime.throttle import buildSession
from ..runtime import session_guard, runstate
from ..runtime.context import AppContext

log = logging.getLogger(__name__)

class AbstractFuzzer (ABC):

    def __init__(self, baseUrl, session=None, headers =None, wordlistPath= None, bailEvent=None, cfg=None, ctx: AppContext | None = None):
        self.baseUrl = baseUrl
        self.wordlistPath = wordlistPath
        self.cfg = cfg or (ctx.cfg if ctx else get_cfg())
        self.headers = headers or {"User-Agent": self.cfg["http"]["user_agent"]}
        self.bailEvent = bailEvent
        self.session = session

        # Create session if none given
        if self.session is None:
            mw = int(self.cfg["concurrency"]["max_workers"])
            # Shared throttled adapter: rate limiting, retries and 429 back off
            self.session = buildSession(poolSize=mw)

    def prepare(self, ctx):
        """
            Optional for baselines, probes ect
        """
        return None

    def reduced_payloads(self, payloads):
        """
            A short, cheap probe set for a target the reactivity gate could not
            confirm: the two error probes, one boolean tautology and one timing
            payload, drawn from the live wordlist so --swordlist and mutation
            still apply. The gate is a priority hint, not a filter, so a target
            that fails it is throttled to this set rather than skipped, and any
            hit still goes through analyzeResponse / sqli_verify.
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
    def analyzeResponse(self, response, meta):
        """
            Return a Finding
        """
        ...


    def sendRequest(self, method, url, **kwargs):
        """
            Send a request
        """
        # If bail on first then bail
        if self.bailEvent and getattr(self.bailEvent, "is_set", lambda: False)():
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

        except Exception:
            log.debug("sendRequest failed: %s %s", method, url, exc_info=True)
            return None

    def runBatch (self, requestsList, concurrency =None, collectRaw=False):
        """
            Run a batch of requests and return the findings
        """

        findings = []
        if not requestsList:
            return findings

        # Cap per-fuzzer concurrency so nested pools (phase pool x batch pool)
        # stay bounded; actual request rate is also capped by the throttle.
        want = concurrency or int(self.cfg["concurrency"]["max_workers"])
        cap = int(self.cfg["concurrency"].get("batch_workers", want))
        max_workers = max(1, min(want, cap))

        with ThreadPoolExecutor(max_workers= max_workers) as executor:
            futures = {}
            futures_req = {}
            for method, url, kwargs, meta in requestsList:
                if self.bailEvent and self.bailEvent.is_set():
                    break

                fut = executor.submit(self.sendRequest, method, url, **dict(kwargs or {}))
                futures[fut] = meta
                futures_req[fut] = (method, url, kwargs)

            for fut in as_completed(futures):
                if self.bailEvent and self.bailEvent.is_set():
                    break
                if session_guard.is_dead():
                    break

                try:
                    res = fut.result()

                except Exception:
                    log.debug("Future failed in runBatch", exc_info=True)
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
                    res = self.sendRequest(method, url, **dict(kwargs or {}))
                    if res is None or session_guard.looks_logged_out(res):
                        continue

                # If raw responses required
                if collectRaw:
                    findings.append((res, meta))
                    continue

                try:
                    finding = self.analyzeResponse(res, meta)

                except Exception:
                    log.debug("analyzeResponse failed", exc_info=True)
                    continue

                if finding:
                    # Capture full request/response/curl evidence once per finding
                    if getattr(finding, "evidence", None) is None:
                        try:
                            from ..core.report import build_evidence
                            finding.evidence = build_evidence(res)
                        except Exception:
                            log.debug("evidence capture failed", exc_info=True)
                    findings.append(finding)
                    runstate.add_findings([finding])
                    bail = getattr(finding, "bail", False)
                    if self.bailEvent and bail:
                        self.bailEvent.set()
                        break

            # Do not send what is still queued after a bail or a lost session
            for pending in futures:
                pending.cancel()
        return findings