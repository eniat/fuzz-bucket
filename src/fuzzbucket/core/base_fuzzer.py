from __future__ import annotations

import logging
import threading
from abc import ABC, abstractmethod
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple, TypeAlias

import requests

from ..core.baseline import baseline_values
from ..core.report import build_evidence
from ..core.utility import get_cfg
from ..runtime import engine, runstate, session_guard
from ..runtime.context import AppContext, Config
from ..runtime.sessions import build_session
from ..runtime.throttle import BACKOFF_STATUSES, answer

if TYPE_CHECKING:
    from ..core.reporting import Finding
    from ..phases.fuzzer_phases import PhaseContext

log = logging.getLogger(__name__)

# Method, URL, the arguments for requests, and what the fuzzer has to know about it
Request = tuple[str, str, dict[str, Any], dict[str, Any]]

# What a fuzzer is handed: a whole phase, or the endpoints or forms alone
Found: TypeAlias = "PhaseContext | dict[str, Any] | None"


class _Sent(NamedTuple):
    """One request of a batch"""
    method: str
    url: str
    kwargs: dict
    meta: dict
    key: str | None         # its id for --resume

    @property
    def page(self) -> str:
        return self.url.split("?", 1)[0]


def given(ctx: Found, name: str) -> list[dict[str, Any]]:
    """
        The forms or endpoints a fuzzer was handed, as a dict or an object
    """
    return (ctx.get(name) if isinstance(ctx, dict) else getattr(ctx, name, None)) or []


class AbstractFuzzer (ABC):
    name: str = ""
    ctx: AppContext         # each fuzzer refuses to start without one

    def __init__(self, base_url: str, session: requests.Session | None = None, headers: dict[str, str] | None = None,
                 wordlist_path: str | Path | None = None, bail_event: threading.Event | None = None,
                 cfg: Config | None = None, ctx: AppContext | None = None) -> None:
        self.base_url = base_url
        self.wordlist_path = wordlist_path
        self.cfg = cfg or (ctx.cfg if ctx else get_cfg())
        self.headers = headers or {"User-Agent": self.cfg["http"]["user_agent"]}
        self.bail_event = bail_event

        # Create session if none given
        if session is None:
            mw = int(self.cfg["concurrency"]["max_workers"])
            # Shared throttled adapter: rate limiting, retries and 429 back off
            session = build_session(pool_size=mw)
        self.session = session

    def bailed(self) -> bool:
        """
            Whether --bail-on-hit has its hit
        """
        return self.bail_event is not None and self.bail_event.is_set()

    def use_login(self, auth: bool | None, login_username: str | None, login_password: str | None,
                  login_path: str | None, label: str) -> bool | None:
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
            session_guard.mark_dead(self.ctx.util, f"{label} could not log in")
        return ok

    def prepare(self, ctx: Found) -> None:
        """
            Optional for baselines, probes ect
        """
        return None

    def sqli_baselines(self, url: str, method: str, fields: list[str], targets: list[str],
                       values: dict[str, Any] | None) -> dict[str, tuple[str, int]]:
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

    def reduced_payloads(self, payloads: list[str]) -> list[str]:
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
    def analyze_response(self, response: requests.Response, meta: dict[str, Any]) -> Finding | None:
        """
            Return a Finding
        """
        ...


    def send_request(self, method: str, url: str, **kwargs: Any) -> requests.Response | None:
        """
            Send a request. page is what to count it under when the payload is
            in the path.
        """
        # If bail on first then bail
        if self.bailed():
            return  None
        # A lost session stops all further sends
        if session_guard.is_dead():
            return None

        # To allow overrides
        page = kwargs.pop("page", None)
        allow = kwargs.pop("allow_redirects", None)
        timeout = kwargs.pop("timeout", None)

        kwargs.setdefault("headers", self.headers)
        kind = "post" if method.upper() == "POST" else "get"
        if allow is None:
            allow = self.cfg["http"]["redirects"][f"fuzz_{kind}"]
        if timeout is None:
            timeout = self.cfg["http"][f"timeout_{kind}_seconds"]
        call = self.session.post if kind == "post" else self.session.get
        return answer(lambda: call(url, timeout=timeout, allow_redirects=allow, **kwargs), kind, url, page)

    def run_batch(self, requests_list: list[Request], concurrency: int | None = None) -> list[Finding]:
        """
            Run a batch of requests and return the findings
        """

        findings: list = []
        if not requests_list:
            return findings

        # Pages that answered, and pages that stayed logged out after a re-login
        answered: set = set()
        refused: dict = {}

        # Cap per-fuzzer concurrency so nested pools (phase pool x batch pool)
        # stay bounded; actual request rate is also capped by the throttle.
        want = concurrency or int(self.cfg["concurrency"]["max_workers"])
        cap = int(self.cfg["concurrency"].get("batch_workers", want))

        with ThreadPoolExecutor(max_workers=max(1, min(want, cap))) as executor:
            futures = self._submit_batch(executor, requests_list)

            for fut in as_completed(futures):
                if self.bailed() or session_guard.is_dead():
                    break
                sent = futures[fut]
                res = self._answer_to(sent, fut, refused)
                if res is None:
                    continue

                answered.add((sent.method, sent.page))
                finding = self._judge(res, sent)
                if finding:
                    findings.append(finding)
                    runstate.add_findings([finding])
                    if self.bail_event and getattr(finding, "bail", False):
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

    def _submit_batch(self, executor: ThreadPoolExecutor, requests_list: list[Request]) -> dict[Future, _Sent]:
        """
            Queue the batch, without what an earlier --resume run completed.
            Returns {future: what it sends}.
        """
        resume = engine.current().resume
        futures = {}
        for method, url, kwargs, meta in requests_list:
            if self.bailed():
                break
            key = resume.key(method, url, kwargs, meta) if resume else None
            if resume and key and resume.is_done(key):
                continue
            sent = _Sent(method, url, kwargs or {}, meta or {}, key)
            futures[executor.submit(self.send_request, method, url, **sent.kwargs)] = sent
        return futures

    def _answer_to(self, sent: _Sent, fut: Future, refused: dict[tuple[str, str], int]) -> requests.Response | None:
        """
            The app's answer to one request, or None when there is none
        """
        try:
            res = fut.result()
        except Exception:
            # A bug, not the network: send_request answers None for that
            log.debug("Future failed in run_batch", exc_info=True)
            runstate.problem("a check crashed while sending (see --log), so it was not fully tested")
            return None
        if res is not None and session_guard.enabled() and session_guard.looks_logged_out(res):
            return self._resend_logged_in(sent, refused)
        return res

    def _resend_logged_in(self, sent: _Sent, refused: dict[tuple[str, str], int]) -> requests.Response | None:
        """
            Log in again and resend a request whose answer was a logged-out
            page: that is not the app's answer to the payload, so it is never
            analysed. None when it stays logged out, or when the login fails,
            which stops the run.
        """
        if not session_guard.recover(self.session, self.ctx):
            return None
        res = self.send_request(sent.method, sent.url, **sent.kwargs)
        if res is not None and session_guard.looks_logged_out(res):
            refused[(sent.method, sent.page)] = res.status_code
            return None
        return res

    def _judge(self, res: requests.Response, sent: _Sent) -> Finding | None:
        """
            The finding in one response, with its evidence, or None
        """
        try:
            finding = self.analyze_response(res, sent.meta)
        except Exception:
            # One response that breaks a detector must not lose the rest
            log.debug("analyze_response failed", exc_info=True)
            runstate.problem("a check crashed on a response (see --log), so it was not fully tested")
            return None

        # Answered by the logged-in app and looked at, so a resumed run need not
        # repeat it. A logged-out answer never gets here and is sent again, and
        # so is one the target's rate limit refused.
        resume = engine.current().resume
        if resume and sent.key and res.status_code not in BACKOFF_STATUSES:
            resume.mark(sent.key)

        # Capture full request/response/curl evidence once per finding
        if finding and getattr(finding, "evidence", None) is None:
            finding.evidence = build_evidence(res)
        return finding
