import logging
import threading
import time
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.exceptions import NewConnectionError

from . import engine, runstate

log = logging.getLogger(__name__)

# Status codes that mean "slow down" rather than "broken"
BACKOFF_STATUSES = (429, 503)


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

    def _interval(self, host):
        return self.min_interval + self.penalty.get(host, 0.0)

    def acquire(self, host):
        """
            Block until this thread is allowed to send to host
        """
        interval = self._interval(host)
        if interval <= 0.0:
            return

        with self.lock:
            now = time.monotonic()
            start = max(now, self.next_free.get(host, 0.0))
            self.next_free[host] = start + self._interval(host)
            wait = start - now

        if wait > 0:
            time.sleep(wait)

    def penalise(self, host, seconds):
        """
            Add an adaptive delay for a host after it asked us to back off
        """
        seconds = min(self.penalty_cap, max(0.0, float(seconds or 0.0)))
        with self.lock:
            self.penalty[host] = min(self.penalty_cap, max(self.penalty.get(host, 0.0), seconds))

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
        except Exception:
            pass


def set_audit_log(path):
    """
        Start (or stop, with None) a JSONL audit log of every request.
    """
    audit = engine.current().audit
    with audit["lock"]:
        if audit["fh"] is not None:
            try:
                audit["fh"].close()
            except Exception:
                pass
            audit["fh"] = None
        if path:
            try:
                audit["fh"] = open(path, "a", encoding="utf-8")
            except Exception:
                audit["fh"] = None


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
    try:
        return response.elapsed.total_seconds() * 1000.0
    except Exception:
        return 0.0


class ThrottledHTTPAdapter(HTTPAdapter):
    """
        HTTPAdapter that spaces requests, retries transient network errors
        and honours 429/503 back off. Mounted on every session so the whole
        tool is throttled in one place.
    """

    def __init__(self, *args, limiter=None, stats=None, retries=0, backoff=0.3, honor_retry_after=True, **kwargs):
        self.limiter = limiter if limiter is not None else globals()["limiter"]()
        self.stats = stats if stats is not None else globals()["stats"]()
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

            t0 = time.perf_counter()
            try:
                response = super().send(request, **kwargs)
            except requests.exceptions.ConnectionError as e:
                # Covers connect timeouts too, but not read timeouts
                if attempt < self.retries and _safe_to_resend(request, e):
                    attempt += 1
                    self.stats.add_retry()
                    time.sleep(self.backoff * (2 ** (attempt - 1)))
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
            try:
                response.net_elapsed_ms = net_ms
            except Exception:
                pass

            self.stats.add_request()
            _audit_write(request.method, request.url, response.status_code, net_ms)

            if response.status_code in BACKOFF_STATUSES and attempt < self.retries and resendable:
                retry_after = _retry_after_seconds(response) if self.honor_retry_after else None
                # A target can ask for an hour. Do not hang that long, and do
                # not push on sooner than asked either: give this request up.
                if retry_after is not None and retry_after > self.limiter.penalty_cap:
                    runstate.problem(f"{host} asked for a {int(retry_after)}s pause (Retry-After), longer than the "
                                     f"{int(self.limiter.penalty_cap)}s this tool waits, so some requests were not tested")
                    self.limiter.penalise(host, retry_after)
                    self.stats.add_throttled()
                    self.stats.add_refused()
                    return response
                wait = retry_after if retry_after is not None else self.backoff * (2 ** attempt)
                self.limiter.penalise(host, retry_after if retry_after is not None else wait)
                self.stats.add_throttled()
                attempt += 1
                if wait > 0:
                    time.sleep(wait)
                continue

            if response.status_code in BACKOFF_STATUSES:
                # Out of retries, or a POST: the target still wants a slower pace
                if not resendable:
                    asked = _retry_after_seconds(response) if self.honor_retry_after else None
                    self.limiter.penalise(host, asked if asked is not None else self.backoff)
                    self.stats.add_throttled()
                self.stats.add_refused()
            # A 403 or 404 is a normal answer too: the target is keeping up
            if response.status_code < 500 and response.status_code != 429:
                self.limiter.relax(host)
            return response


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
    conf["user_agent"] = ((cfg or {}).get("http", {}) or {}).get("user_agent")
    conf["cookies"] = dict(cookies or {})
    conf["operation"] = ({}, {})

    http = (cfg or {}).get("http", {}) or {}
    proxy = http.get("proxy")
    conf["proxies"] = {"http": proxy, "https": proxy} if proxy else None
    conf["verify"] = bool(http.get("verify_tls", True))

    # Quieten the noisy per-request warning when the user opts out of TLS checks
    if not conf["verify"]:
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:
            pass

    try:
        conf["pool_size"] = int(cfg["concurrency"]["max_workers"])
    except Exception:
        pass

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


def scope_redirect_guard(scope):
    """
        Redirect policy for a run: a hop is followed only if it stays on the
        host that sent it and the destination passes the scope gate (--scope,
        --exclude and the built-in denylist). Each hop is checked against the
        one before it, so a chain can never leave the host it started on.
        Another port is another service, and https to http would send the
        session in clear, so of those only plain http:80 to https:443 is fine.
    """
    def origin(url):
        parts = urlparse(url or "")
        scheme = parts.scheme.lower()
        return scheme, (parts.hostname or "").lower(), parts.port or {"http": 80, "https": 443}.get(scheme)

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
        if (method or "").upper() == "POST" and isinstance(kwargs.get("data"), dict):
            self._refresh_csrf_tokens(url, kwargs["data"], kwargs.get("headers"))
        return super().request(method, url, **kwargs)

    def _refresh_csrf_tokens(self, url, data, headers):
        from ..core.utility import fresh_tokens_from_html, get_cfg, token_fields
        if not get_cfg().get("csrf", {}).get("refresh", True):
            return
        fields = token_fields(data.keys())
        if not fields:
            return
        # The page the form was found on first, else the action itself
        source = (_conf().get("form_pages") or {}).get(url.split("#", 1)[0])
        for page_url in dict.fromkeys(u for u in (source, url) if u):
            try:
                timeout = get_cfg()["http"]["timeout_get_seconds"]
                page = super().request("GET", page_url, headers=headers, timeout=timeout, allow_redirects=True)
            except Exception:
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
        limiter=limiter(),
        stats=stats(),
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
        try:
            session.cookies.update(conf["cookies"])
        except Exception:
            pass

    return session
