import logging
import re
import threading
import time
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlparse

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.exceptions import NewConnectionError

from . import engine, runstate
from .private import open_private

log = logging.getLogger(__name__)

# Status codes that mean "slow down" rather than "broken"
BACKOFF_STATUSES = (429, 503)

# What sending a request can raise: the network, a body that does not decode,
# or a payload that does not fit in a URL or a header (a ValueError). Anything
# else is a bug, and must not pass for a page that did not answer.
SEND_ERRORS = (requests.exceptions.RequestException, urllib3.exceptions.HTTPError, OSError, ValueError)


def _pause(seconds):
    """Sleep, in short steps so Ctrl-C does not have to wait for a long one."""
    stop = engine.current().stop
    while seconds > 0 and not stop.is_set():
        step = min(seconds, 0.5)
        time.sleep(step)
        seconds -= step


class RateLimiter:
    """
        Thread safe, per host request spacer shared by every session in a run.

        Threads reserve the next slot for a host under a lock so concurrent
        workers space out instead of all firing at once. A min_interval of 0
        is a no-op fast path so the default behaviour is unchanged.
    """

    def __init__(self, min_interval=0.0, penalty_cap=30.0):
        self.min_interval = max(0.0, float(min_interval or 0.0))
        self.penalty_cap = float(penalty_cap)
        self.lock = threading.Lock()
        self.next_free = {}
        self.penalty = {}
        self.paused_until = {}      # host -> when its Retry-After has passed

    def _interval(self, host):
        return self.min_interval + self.penalty.get(host, 0.0)

    def acquire(self, host):
        """
            Block until this thread is allowed to send to host
        """
        if self._interval(host) <= 0.0 and not self.paused_until:
            return

        while True:
            with self.lock:
                now = time.monotonic()
                start = max(now, self.next_free.get(host, 0.0), self.paused_until.get(host, 0.0))
                self.next_free[host] = start + self._interval(host)
                wait = start - now

            if wait <= 0:
                return
            _pause(wait)
            if engine.current().stop.is_set():
                return

            # Another thread may have been told to back off during the sleep
            with self.lock:
                if self.paused_until.get(host, 0.0) <= time.monotonic():
                    return

    def penalise(self, host, seconds, pause=False):
        """
            Add an adaptive delay for a host after it asked us to back off.
            pause=True (it named the time in Retry-After) also holds back every
            thread until that time has passed.
        """
        seconds = min(self.penalty_cap, max(0.0, float(seconds or 0.0)))
        with self.lock:
            self.penalty[host] = min(self.penalty_cap, max(self.penalty.get(host, 0.0), seconds))
            if pause:
                self.paused_until[host] = max(self.paused_until.get(host, 0.0), time.monotonic() + seconds)

    def relax(self, host):
        """
            Decay the adaptive delay after a clean response
        """
        if not self.penalty:
            return
        with self.lock:
            cur = self.penalty.get(host, 0.0)
            if cur <= 0.0:
                return
            cur *= 0.5
            if cur < 0.01:
                self.penalty.pop(host, None)
            else:
                self.penalty[host] = cur


class Stats:
    """
        Counters for the end of run summary
    """

    def __init__(self):
        self.lock = threading.Lock()
        self.requests = 0
        self.retries = 0
        self.throttled = 0
        self.errors = 0
        self.timeouts = 0
        self.refused = 0        # still 429/503 after the retries: never tested

    def add_request(self, n=1):
        with self.lock:
            self.requests += n

    def add_retry(self, n=1):
        with self.lock:
            self.retries += n

    def add_throttled(self, n=1):
        with self.lock:
            self.throttled += n

    def add_error(self, n=1):
        with self.lock:
            self.errors += n

    def add_timeout(self, n=1):
        with self.lock:
            self.timeouts += n

    def add_refused(self, n=1):
        with self.lock:
            self.refused += n

    def snapshot(self):
        with self.lock:
            return {
                "requests": self.requests,
                "retries": self.retries,
                "throttled": self.throttled,
                "errors": self.errors,
                "timeouts": self.timeouts,
                "refused": self.refused,
            }


def limiter():
    """
        The active run's rate limiter. configure() builds one per run; outside
        a run the engine's default is used.
    """
    cur = engine.current()
    if cur.limiter is None:
        cur.limiter = RateLimiter()
    return cur.limiter


def stats():
    """The active run's counters (see limiter())."""
    cur = engine.current()
    if cur.stats is None:
        cur.stats = Stats()
    return cur.stats


class BudgetExceeded(requests.exceptions.RequestException):
    """
        Raised by the adapter once --max-requests or --max-time is reached, so
        every further request stops before it leaves and the scan winds down.
    """


class Budget:
    """
        A hard ceiling on a run: a request count, a wall-clock time, or both.
        Once either is hit no more requests are sent. Shared across threads.
    """

    def __init__(self, max_requests=0, max_seconds=0.0):
        self.max_requests = max(0, int(max_requests or 0))
        self.max_seconds = max(0.0, float(max_seconds or 0.0))
        self.start = time.monotonic()
        self.sent = 0
        self.reason = None
        self.lock = threading.Lock()

    def out_of_time(self):
        """Whether --max-time has passed (for a tunnel that is already open)."""
        return bool(self.max_seconds) and (time.monotonic() - self.start) >= self.max_seconds

    def take(self):
        """
            Reserve one request. Returns None if it may go, or a reason string
            once a limit is reached (the same reason from then on).
        """
        with self.lock:
            if self.reason:
                return self.reason
            if self.max_seconds and (time.monotonic() - self.start) >= self.max_seconds:
                self.reason = f"the --max-time limit of {int(self.max_seconds)}s was reached"
            elif self.max_requests and self.sent >= self.max_requests:
                self.reason = f"the --max-requests limit of {self.max_requests} was reached"
            else:
                self.sent += 1
            return self.reason


def set_budget(max_requests=0, max_seconds=0.0):
    """
        Install a hard request/time ceiling for the active run, or clear it with
        no limits. Returns the Budget (or None).
    """
    cur = engine.current()
    cur.budget = Budget(max_requests, max_seconds) if (max_requests or max_seconds) else None
    return cur.budget


def budget():
    return engine.current().budget


def take_budget():
    """
        Reserve one request against the run's hard limits. Returns None if it
        may go, or the reason once a limit is reached (recorded once, exit 2).
    """
    cap = engine.current().budget
    reason = cap.take() if cap is not None else None
    if reason and runstate.once("budget-stop"):
        runstate.problem(reason + ", so the scan was stopped early and some checks did not run")
    return reason


def _audit_write(method, url, status, ms):
    audit = engine.current().audit
    fh = audit["fh"]
    if fh is None:
        return
    import json as _json

    from ..core.report import redact_url
    url = redact_url(url)
    now = time.time()
    line = _json.dumps({
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(now)) + ".%03d" % int((now % 1) * 1000),
        "t": round(now, 3),
        "method": method,
        "url": url,
        "status": status,
        "ms": round(ms, 1),
    })
    audit = engine.current().audit
    with audit["lock"]:
        try:
            fh.write(line + "\n")
            fh.flush()
        except (OSError, ValueError) as e:      # disk full, or closed as the run ends
            log.debug("request log write failed", exc_info=True)
            if isinstance(e, OSError) and runstate.once("audit-write"):
                runstate.problem(f"the request log could not be written ({e.__class__.__name__}), so it is incomplete")


def set_audit_log(path):
    """
        Start (or stop, with None) a JSONL audit log of every request. Raises
        OSError when the file cannot be opened.
    """
    audit = engine.current().audit
    with audit["lock"]:
        if audit["fh"] is not None:
            try:
                audit["fh"].close()
            except OSError:
                log.debug("closing the request log failed", exc_info=True)
            audit["fh"] = None
        if path:
            audit["fh"] = open_private(path, "a")


def _conf():
    """The active run's throttle settings (see engine.py)."""
    return engine.current().throttle_config


def _retry_after_seconds(response):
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


def _safe_to_resend(request, error):
    """
        Whether a dropped connection may be retried. A GET always, a POST only
        if it never left: the target may have acted on it already.
    """
    if (request.method or "").upper() in ("GET", "HEAD", "OPTIONS"):
        return True
    if isinstance(error, requests.exceptions.ConnectTimeout):
        return True
    cause = error.args[0] if error.args else None
    return isinstance(getattr(cause, "reason", cause), NewConnectionError)


def net_elapsed_ms(response):
    """
        Network time for a response in milliseconds.

        Prefer the value measured inside the adapter (which excludes any
        rate limit wait or backoff) so timing based blind SQLi stays accurate
        when throttling is on. Fall back to requests' own elapsed.
    """
    ms = getattr(response, "net_elapsed_ms", None)
    if ms is not None:
        return ms
    elapsed = getattr(response, "elapsed", None)
    return elapsed.total_seconds() * 1000.0 if elapsed is not None else 0.0


class ThrottledHTTPAdapter(HTTPAdapter):
    """
        HTTPAdapter that spaces requests, retries transient network errors
        and honours 429/503 back off. Mounted on every session so the whole
        tool is throttled in one place.
    """

    def __init__(self, *args, retries=0, backoff=0.3, honor_retry_after=True, **kwargs):
        self.limiter = limiter()
        self.stats = stats()
        self.retries = max(0, int(retries))
        self.backoff = max(0.0, float(backoff))
        self.honor_retry_after = bool(honor_retry_after)
        super().__init__(*args, **kwargs)

    def send(self, request, **kwargs):
        cur = engine.current()
        # --dry-run must never touch the network. The controller lists the plan
        # and returns before any fuzzing, so this is a safety net: if a code
        # path still tries to send, stop it loudly rather than leak a request.
        if cur.dry_run:
            raise BudgetExceeded("--dry-run: no request was sent")

        host = urlparse(request.url).netloc
        attempt = 0

        # A 429/503 can come after the app acted on a POST, so only a request
        # that changes nothing is sent again
        resendable = (request.method or "").upper() in ("GET", "HEAD", "OPTIONS")

        while True:
            # Hard ceiling first: once --max-requests / --max-time is reached,
            # nothing leaves. Every send counts, retries included.
            reason = take_budget()
            if reason:
                raise BudgetExceeded(reason)

            # Space out before every real network hit, retries included
            self.limiter.acquire(host)
            _stop_if_over()

            t0 = time.perf_counter()
            try:
                response = super().send(request, **kwargs)
            except requests.exceptions.ConnectionError as e:
                # Covers connect timeouts too, but not read timeouts
                if attempt < self.retries and _safe_to_resend(request, e):
                    attempt += 1
                    self.stats.add_retry()
                    _pause(self.backoff * (2 ** (attempt - 1)))
                    continue
                self.stats.add_error()
                kind = "timeout" if isinstance(e, requests.exceptions.ConnectTimeout) else "error"
                _audit_write(request.method, request.url, kind, (time.perf_counter() - t0) * 1000.0)
                raise
            except requests.exceptions.Timeout:
                # Read timeout: the request was sent, so it is not retried, but
                # it is counted and audited so a slow target is visible.
                self.stats.add_error()
                self.stats.add_timeout()
                _audit_write(request.method, request.url, "timeout", (time.perf_counter() - t0) * 1000.0)
                raise
            except requests.exceptions.RequestException:
                self.stats.add_error()
                _audit_write(request.method, request.url, "error", (time.perf_counter() - t0) * 1000.0)
                raise

            net_ms = (time.perf_counter() - t0) * 1000.0
            response.net_elapsed_ms = net_ms

            self.stats.add_request()
            _audit_write(request.method, request.url, response.status_code, net_ms)
            if not kwargs.get("stream"):
                _read_capped(response)

            if response.status_code in BACKOFF_STATUSES and attempt < self.retries and resendable:
                retry_after = _retry_after_seconds(response) if self.honor_retry_after else None
                # A target can ask for an hour. Do not hang that long, and do
                # not push on sooner than asked either: give this request up.
                if retry_after is not None and retry_after > self.limiter.penalty_cap:
                    runstate.problem(f"{host} asked for a {int(retry_after)}s pause (Retry-After), longer than the "
                                     f"{int(self.limiter.penalty_cap)}s this tool waits, so some requests were not tested")
                    self.limiter.penalise(host, retry_after, pause=True)
                    self.stats.add_throttled()
                    self.stats.add_refused()
                    return response
                wait = retry_after if retry_after is not None else self.backoff * (2 ** attempt)
                self.limiter.penalise(host, wait, pause=retry_after is not None)
                self.stats.add_throttled()
                attempt += 1
                if wait > 0:
                    _pause(wait)
                continue

            if response.status_code in BACKOFF_STATUSES:
                # Out of retries, or a POST: the target still wants a slower pace
                if not resendable:
                    asked = _retry_after_seconds(response) if self.honor_retry_after else None
                    self.limiter.penalise(host, asked if asked is not None else self.backoff, pause=asked is not None)
                    self.stats.add_throttled()
                self.stats.add_refused()
            # A 403 or 404 is a normal answer too: the target is keeping up
            if response.status_code < 500 and response.status_code != 429:
                self.limiter.relax(host)
            return response


def _stop_if_over():
    """
        Raise when the run ended (Ctrl-C, --max-time) while this thread waited
        for its turn or for a slow page
    """
    if engine.current().stop.is_set():
        raise BudgetExceeded("the run was interrupted")
    cap = budget()
    if cap is not None and cap.out_of_time():
        raise BudgetExceeded(take_budget() or "the --max-time limit was reached")


def _pieces(response):
    """
        The body as it comes in. iter_content only hands over full blocks, and
        a page that sends a byte now and then would hold the thread for hours.
    """
    read = getattr(response.raw, "read1", None)
    if read is None:
        yield from response.iter_content(65536)
        return
    try:
        while piece := read(65536, decode_content=True):
            yield piece
    except urllib3.exceptions.ProtocolError as e:
        raise requests.exceptions.ChunkedEncodingError(e) from e
    except urllib3.exceptions.DecodeError as e:
        raise requests.exceptions.ContentDecodingError(e) from e
    except urllib3.exceptions.ReadTimeoutError as e:
        raise requests.exceptions.ConnectionError(e) from e


def _read_capped(response):
    """
        Read the body here, up to http.max_response_mb once unpacked and for up
        to http.max_body_seconds. An endless or compressed-to-nothing page would
        otherwise fill the memory, and one that trickles would hold the run.
    """
    if response._content is not False or response.raw is None:
        return
    cap = int(float(_conf().get("max_response_mb") or 0) * 1024 * 1024)
    seconds = float(_conf().get("max_body_seconds") or 0)
    started = time.monotonic()
    chunks, size = [], 0
    try:
        for chunk in _pieces(response):
            chunks.append(chunk)
            size += len(chunk)
            _stop_if_over()
            if 0 < cap < size:
                response.close()
                note_too_large(response.url, cap)
                break
            if 0 < seconds < time.monotonic() - started:
                response.close()
                runstate.problem(f"{(response.url or '').split('?', 1)[0]} was still sending after {seconds:g}s, "
                                 "and only the start of it was checked (http.max_body_seconds)")
                break
    except requests.exceptions.RequestException:
        response.close()
        raise
    body = b"".join(chunks)
    response._content = body[:cap] if cap > 0 else body
    response._content_consumed = True


def note_too_large(url, cap):
    """A page that was cut short was only checked in part, so say so."""
    runstate.problem(f"{(url or '').split('?', 1)[0]} answered with more than {cap // (1024 * 1024)} MB, "
                     "and only the start of it was checked (http.max_response_mb)")


def configure(cfg, headers=None, cookies=None):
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

    cur.limiter = RateLimiter(min_interval=interval, penalty_cap=penalty_cap)
    cur.stats = Stats()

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


def set_operation(headers=None, cookies=None):
    """
        Headers and cookies one --openapi operation declares, sent by every
        session built from now on. The run's own -H/--cookie values win over
        the spec's example values.
    """
    _conf()["operation"] = (dict(headers or {}), dict(cookies or {}))


def target_headers():
    """The headers every request to the target carries: -H and the spec's."""
    conf = _conf()
    return {**conf["operation"][0], **conf["headers"]}


def target_cookies():
    """The cookies the run was given: --cookie, -r and the spec's."""
    conf = _conf()
    return {**conf["operation"][1], **conf["cookies"]}


def note_form_page(action_url, page_url):
    """
        Remember the page a form was found on. That page holds a fresh CSRF
        token; the form's action often only answers POST.
    """
    _conf().setdefault("form_pages", {}).setdefault(action_url.split("#", 1)[0], page_url)


def origin(url):
    """(scheme, host, port) of a URL, default ports filled in."""
    parts = urlparse(url or "")
    scheme = parts.scheme.lower()
    return scheme, (parts.hostname or "").lower(), parts.port or {"http": 80, "https": 443}.get(scheme)


def scope_redirect_guard(scope):
    """
        Redirect policy for a run: a hop is followed only if it stays on the
        host that sent it and the destination passes the scope gate (--scope,
        --exclude and the built-in denylist). Each hop is checked against the
        one before it, so a chain can never leave the host it started on.
        Another port is another service, and https to http would send the
        session in clear, so of those only plain http:80 to https:443 is fine.
    """
    def allow(source_url, target_url):
        try:
            src, dst = origin(source_url), origin(target_url)
        except ValueError:
            return False        # not a valid port
        if not dst[1] or dst[1] != src[1]:
            return False
        if dst != src and (src[0], src[2], dst[0], dst[2]) != ("http", 80, "https", 443):
            return False
        return scope.allows_url(target_url) if scope is not None else True
    return allow


def set_redirect_guard(guard):
    """
        Install (or clear, with None) the run's redirect policy. guard is
        called as guard(source_url, target_url) for every redirect hop that
        any session built here would follow; False stops at that hop and the
        caller gets the 3xx response itself.
    """
    _conf()["redirect_guard"] = guard


def redirect_allowed(source_url, target_url):
    """
        Whether the run's redirect policy lets a hop from source_url go to
        target_url. With no policy installed every hop is allowed.
    """
    guard = _conf().get("redirect_guard")
    return True if guard is None else bool(guard(source_url, target_url))


_TOKENISH = re.compile(r"""[\s<>"'`\\]""")


def _looks_like_token(value):
    """
        Whether a value is a plausible server-issued CSRF token (a short,
        opaque, URL-safe string) rather than an injected payload. A payload
        carries whitespace, a quote or an angle bracket; a token does not.
    """
    v = str(value or "")
    return len(v) <= 512 and not _TOKENISH.search(v)


class ScopedSession(requests.Session):
    """
        A Session whose automatic redirects obey the run's redirect guard, so
        no request (baseline, probe, revisit, mining, login, active check)
        can be redirected out of scope by the target.
    """

    def get_redirect_target(self, resp):
        target = super().get_redirect_target(resp)
        if target:
            destination = urljoin(resp.url, target)
            if not redirect_allowed(resp.url, destination):
                log.info("Not following out-of-scope redirect %s -> %s", resp.url, destination)
                return None
        return target

    def request(self, method, url, **kwargs):
        # Before a form POST, swap any captured anti-CSRF token in the body for
        # a fresh one read from the page. A token captured once during the crawl
        # is rejected by apps that mint a new (often single-use) token per view,
        # so every probe and payload after the first would miss the bug. Only a
        # body that actually carries a token field pays for the extra fetch.
        # A fuzzer naming the field it is injecting into (csrf_skip) so the
        # refresh never overwrites that payload, whatever it looks like.
        skip = kwargs.pop("csrf_skip", None)
        if (method or "").upper() == "POST" and isinstance(kwargs.get("data"), dict):
            self._refresh_csrf_tokens(url, kwargs["data"], kwargs.get("headers"), skip=skip)
        return super().request(method, url, **kwargs)

    def _refresh_csrf_tokens(self, url, data, headers, skip=None):
        from ..core.utility import fresh_tokens_from_html, get_cfg, token_fields
        if not get_cfg().get("csrf", {}).get("refresh", True):
            return
        # Never refresh the field being fuzzed (the fuzzer names it in skip).
        # Otherwise only refresh a token field that still carries a token-shaped
        # value, so a payload that landed in a token-named field under
        # --fuzz-all-fields or -p (and was not named in skip) is not overwritten.
        skip = set(skip or ())
        fields = [f for f in token_fields(data.keys())
                  if f not in skip and _looks_like_token(data.get(f))]
        if not fields:
            return
        # The page the form was found on first, else the action itself
        source = (_conf().get("form_pages") or {}).get(url.split("#", 1)[0])
        for page_url in dict.fromkeys(u for u in (source, url) if u):
            try:
                timeout = get_cfg()["http"]["timeout_get_seconds"]
                page = super().request("GET", page_url, headers=headers, timeout=timeout, allow_redirects=True)
            except SEND_ERRORS:
                log.debug("CSRF token refresh fetch failed for %s", page_url, exc_info=True)
                continue
            fresh = fresh_tokens_from_html(getattr(page, "text", "") or "", fields)
            if fresh:
                data.update(fresh)
                log.debug("Refreshed CSRF field(s) %s from %s", list(fresh), page_url)
                return


def build_session(pool_size=None, block=False, for_target=True):
    """
        Create a requests Session with the throttled adapter mounted.

        Replaces the duplicated adapter setup in the fuzzers, crawlers and
        the session pool so every session shares the run wide limiter.

        for_target=False leaves out the run's -H headers and cookies, for hosts
        that are not the target (OOB collaborator, a spec hosted elsewhere) and
        must never see its credentials.
    """
    conf = _conf()
    size = int(pool_size or conf.get("pool_size", 10) or 10)
    size = max(1, size)

    session = ScopedSession()
    adapter = ThrottledHTTPAdapter(
        pool_connections=size,
        pool_maxsize=size,
        max_retries=0,
        pool_block=block,
        retries=conf["retries"],
        backoff=conf["backoff"],
        honor_retry_after=conf["honor_retry_after"],
    )
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.trust_env = False

    # Route through a proxy (e.g. Burp) and honour the TLS verify setting
    if conf.get("proxies"):
        session.proxies.update(conf["proxies"])
    session.verify = conf.get("verify", True)

    # Every request identifies the scanner the same way (active checks, OOB,
    # the browser proxy...), unless a fuzzer or -H sets its own
    if conf.get("user_agent"):
        session.headers["User-Agent"] = conf["user_agent"]

    # Run wide extra headers/cookies (e.g. auth tokens, WAF bypass values).
    # Fuzzers only set User-Agent/Referer per request, so these survive the merge.
    if for_target:
        op_headers, op_cookies = conf["operation"]
        session.headers.update(op_headers)
        session.cookies.update(op_cookies)
    if for_target and conf.get("headers"):
        session.headers.update(conf["headers"])
    if for_target and conf.get("cookies"):
        session.cookies.update(conf["cookies"])

    return session
