"""
    Sends the requests of a run: spaced out, tried again when that is safe,
    counted and logged
"""
import logging
import time
from collections.abc import Callable, Mapping
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlparse

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.exceptions import NewConnectionError

from . import audit, engine, pacing, runstate
from .body import read_capped
from .budget import BudgetExceeded, stop_if_over, take_budget
from .pacing import pause

log = logging.getLogger(__name__)

# Status codes that mean "slow down" rather than "broken"
BACKOFF_STATUSES = (429, 503)

# Methods that change nothing, so sending one twice does no harm
READ_ONLY = ("GET", "HEAD", "OPTIONS")

# What sending a request can raise: the network, a body that does not decode,
# or a payload that does not fit in a URL or a header (a ValueError). Anything
# else is a bug, and must not pass for a page that did not answer.
SEND_ERRORS = (requests.exceptions.RequestException, urllib3.exceptions.HTTPError, OSError, ValueError)


def configure(cfg: Mapping[str, Any] | None, headers: Mapping[str, str] | None = None,
              cookies: Mapping[str, str] | None = None) -> pacing.RateLimiter:
    """
        Rebuild the run wide limiter/stats from the merged config.

        cfg["rate"] keys (all optional):
          min_interval_seconds  fixed spacing between requests per host
          max_rps               alternative cap, converted to an interval
          retries               transient-error / 429 retries
          retry_backoff_seconds base backoff, doubled each attempt
          honor_retry_after     obey a Retry-After header
          penalty_cap_seconds   ceiling for the adaptive delay

        headers/cookies are applied to every session built with build_session.
    """
    cur = engine.current()
    conf = cur.throttle_config

    rate = (cfg or {}).get("rate", {}) or {}

    interval = float(rate.get("min_interval_seconds", 0.0) or 0.0)
    max_rps = float(rate.get("max_rps", 0.0) or 0.0)
    if max_rps > 0.0:
        interval = max(interval, 1.0 / max_rps)

    penalty_cap = float(rate.get("penalty_cap_seconds", 30.0) or 30.0)

    cur.limiter = pacing.RateLimiter(min_interval=interval, penalty_cap=penalty_cap)
    cur.stats = pacing.Stats()

    # A new run starts with no redirect policy until the controller sets one
    conf["redirect_guard"] = None
    conf["form_pages"] = {}
    conf["retries"] = max(0, int(rate.get("retries", 0) or 0))
    conf["backoff"] = max(0.0, float(rate.get("retry_backoff_seconds", 0.3) or 0.3))
    conf["honor_retry_after"] = bool(rate.get("honor_retry_after", True))
    conf["headers"] = dict(headers or {})
    http = (cfg or {}).get("http", {}) or {}
    conf["user_agent"] = http.get("user_agent")
    conf["max_response_mb"] = http.get("max_response_mb", 10)
    conf["max_body_seconds"] = http.get("max_body_seconds", 60)
    conf["cookies"] = dict(cookies or {})
    conf["operation"] = ({}, {})

    proxy = http.get("proxy")
    conf["proxies"] = {"http": proxy, "https": proxy} if proxy else None
    conf["verify"] = bool(http.get("verify_tls", True))

    # Quieten the noisy per-request warning when the user opts out of TLS checks
    if not conf["verify"]:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    conf["pool_size"] = int((cfg or {}).get("concurrency", {}).get("max_workers", conf["pool_size"]))

    log.debug("throttle configured: interval=%.3fs retries=%d backoff=%.2fs",
              interval, conf["retries"], conf["backoff"])

    return cur.limiter


def note_unanswered(error: Exception, method: str | None, url: str) -> None:
    """
        Count a test request that the network lost. One that does not fit in a
        URL or a header can never be sent, and one that a limit of this run
        held back is reported by that limit.
    """
    if not isinstance(error, (ValueError, BudgetExceeded)):
        runstate.add_unanswered(method, url)


# Timeouts a page may have before its next ones are not tried a second time
_SECOND_TRIES = 3


def answer(send: Callable[[], requests.Response], method: str | None, url: str,
           page: str | None = None) -> requests.Response | None:
    """
        What send() returns, or None when there is no answer, which is counted.
        The adapter retries a dropped connection but not a timeout, so a GET
        gets one more try here: a busy moment must not cost a payload. A page
        that keeps timing out does not get it, or the scan takes twice as long.
        page is what to count it under when the payload is in the path.
    """
    tries = 1
    if ((method or "GET").upper() in READ_ONLY and engine.settings().get("retries")
            and runstate.unanswered(method, page or url) < _SECOND_TRIES):
        tries = 2
    while True:
        tries -= 1
        try:
            return send()
        except SEND_ERRORS as e:
            log.debug("no answer: %s %s", method, url, exc_info=True)
            if tries and isinstance(e, requests.exceptions.ReadTimeout):
                continue
            note_unanswered(e, method, page or url)
            return None


def net_elapsed_ms(response: Any) -> float:
    """
        Network time for a response in milliseconds, its body included.

        Prefer the value measured inside the adapter (which excludes any
        rate limit wait or backoff) so timing based blind SQLi stays accurate
        when throttling is on. Fall back to requests' own elapsed.
    """
    ms = getattr(response, "net_elapsed_ms", None)
    if ms is not None:
        return ms
    elapsed = getattr(response, "elapsed", None)
    return elapsed.total_seconds() * 1000.0 if elapsed is not None else 0.0


def _retry_after_seconds(response: requests.Response) -> float | None:
    """
        Parse Retry-After as either delta-seconds or an HTTP-date.
    """
    raw = (response.headers.get("Retry-After") or "").strip()
    if not raw:
        return None
    try:
        return max(0.0, float(int(raw)))
    except (TypeError, ValueError):
        pass
    try:
        retry_at = parsedate_to_datetime(raw)
        if retry_at.tzinfo is None:
            return None
        return max(0.0, retry_at.timestamp() - time.time())
    except (TypeError, ValueError, OverflowError):
        return None


def _safe_to_resend(request: requests.PreparedRequest, error: Exception) -> bool:
    """
        Whether a dropped connection may be retried. A GET always, a POST only
        if it never left: the target may have acted on it already.
    """
    if (request.method or "").upper() in READ_ONLY:
        return True
    if isinstance(error, requests.exceptions.ConnectTimeout):
        return True
    cause = error.args[0] if error.args else None
    return isinstance(getattr(cause, "reason", cause), NewConnectionError)


class ThrottledHTTPAdapter(HTTPAdapter):
    """
        HTTPAdapter that spaces requests, retries transient network errors
        and honours 429/503 back off. Mounted on every session so the whole
        tool is throttled in one place.
    """

    def __init__(self, *args: Any, retries: int = 0, backoff: float = 0.3, honor_retry_after: bool = True,
                 **kwargs: Any) -> None:
        self.limiter = pacing.limiter()
        self.stats = pacing.stats()
        self.retries = max(0, int(retries))
        self.backoff = max(0.0, float(backoff))
        self.honor_retry_after = bool(honor_retry_after)
        super().__init__(*args, **kwargs)

    def send(self, request: requests.PreparedRequest, **kwargs: Any) -> requests.Response:      # type: ignore[override]
        cur = engine.current()
        # --dry-run must never touch the network. The controller lists the plan
        # and returns before any fuzzing, so this is a safety net: if a code
        # path still tries to send, stop it loudly rather than leak a request.
        if cur.dry_run:
            raise BudgetExceeded("--dry-run: no request was sent")

        host = urlparse(request.url or "").netloc
        attempt = 0

        # A 429/503 can come after the app acted on a POST, so only a request
        # that changes nothing is sent again
        resendable = (request.method or "").upper() in READ_ONLY

        while True:
            # Hard ceiling first: once --max-requests / --max-time is reached,
            # nothing leaves. Every send counts, retries included.
            reason = take_budget()
            if reason:
                raise BudgetExceeded(reason)

            # Space out before every real network hit, retries included
            self.limiter.acquire(host)
            stop_if_over()

            may_retry = attempt < self.retries
            response = self._send_once(request, may_retry, kwargs)
            if response is None:
                pause(self.backoff * (2 ** attempt))
                attempt += 1
                continue

            if response.status_code in BACKOFF_STATUSES:
                wait = self._wait_asked(response, host, attempt) if may_retry and resendable else None
                if wait is not None:
                    attempt += 1
                    pause(wait)
                    continue
                self.stats.add("refused")
                if not resendable:
                    # The target still wants a slower pace
                    asked = _retry_after_seconds(response) if self.honor_retry_after else None
                    self.limiter.penalise(host, asked if asked is not None else self.backoff, pause=asked is not None)
                    self.stats.add("throttled")
            # A 403 or 404 is a normal answer too: the target is keeping up
            elif response.status_code < 500:
                self.limiter.relax(host)
            return response

    def _send_once(self, request: requests.PreparedRequest, may_retry: bool,
                   kwargs: dict[str, Any]) -> requests.Response | None:
        """
            Put one request on the wire, counted and audited. None for a
            dropped connection that may be tried again.
        """
        t0 = time.perf_counter()

        def note_failure(kind: str) -> None:
            self.stats.add("errors")
            audit.write_entry(request.method, request.url, kind, (time.perf_counter() - t0) * 1000.0)

        try:
            response: Any = super().send(request, **kwargs)
        except requests.exceptions.ConnectionError as e:
            # Covers connect timeouts too, but not read timeouts
            if may_retry and _safe_to_resend(request, e):
                self.stats.add("retries")
                return None
            note_failure("timeout" if isinstance(e, requests.exceptions.ConnectTimeout) else "error")
            raise
        except requests.exceptions.Timeout:
            # Read timeout: the request was sent, so it is not retried, but
            # it is counted and audited so a slow target is visible.
            self.stats.add("timeouts")
            note_failure("timeout")
            raise
        except requests.exceptions.RequestException:
            note_failure("error")
            raise

        net_ms = (time.perf_counter() - t0) * 1000.0
        response.net_elapsed_ms = net_ms
        self.stats.add("requests")
        audit.write_entry(request.method, request.url, response.status_code, net_ms)
        if not kwargs.get("stream"):
            read_capped(response)
            # A page can send its headers first and run the query after
            # that, so the delay of a blind SQLi is in the body
            response.net_elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return response

    def _wait_asked(self, response: requests.Response, host: str, attempt: int) -> float | None:
        """
            How long to wait before a 429/503 is tried again. None gives the
            request up: a target can ask for an hour, so do not hang that long,
            and do not push on sooner than asked either.
        """
        retry_after = _retry_after_seconds(response) if self.honor_retry_after else None
        self.stats.add("throttled")
        if retry_after is not None and retry_after > self.limiter.penalty_cap:
            runstate.problem(f"{host} asked for a {int(retry_after)}s pause (Retry-After), longer than the "
                             f"{int(self.limiter.penalty_cap)}s this tool waits, so some requests were not tested")
            self.limiter.penalise(host, retry_after, pause=True)
            return None
        wait = retry_after if retry_after is not None else self.backoff * (2 ** attempt)
        self.limiter.penalise(host, wait, pause=retry_after is not None)
        return wait
