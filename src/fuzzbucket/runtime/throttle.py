import logging
import threading
import time
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter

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

    def snapshot(self):
        with self.lock:
            return {
                "requests": self.requests,
                "retries": self.retries,
                "throttled": self.throttled,
                "errors": self.errors,
                "timeouts": self.timeouts,
            }


# Run wide singletons. configure() rebuilds them from the merged config.
LIMITER = RateLimiter()
STATS = Stats()

# Optional JSONL audit log of every request (time, method, URL, status).
_AUDIT = {"fh": None, "lock": threading.Lock()}


def _audit_write(method, url, status, ms):
    fh = _AUDIT["fh"]
    if fh is None:
        return
    import json as _json
    now = time.time()
    line = _json.dumps({
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(now)) + ".%03d" % int((now % 1) * 1000),
        "t": round(now, 3),
        "method": method,
        "url": url,
        "status": status,
        "ms": round(ms, 1),
    })
    with _AUDIT["lock"]:
        try:
            fh.write(line + "\n")
            fh.flush()
        except Exception:
            pass


def set_audit_log(path):
    """
        Start (or stop, with None) a JSONL audit log of every request.
    """
    with _AUDIT["lock"]:
        if _AUDIT["fh"] is not None:
            try:
                _AUDIT["fh"].close()
            except Exception:
                pass
            _AUDIT["fh"] = None
        if path:
            try:
                _AUDIT["fh"] = open(path, "a", encoding="utf-8")
            except Exception:
                _AUDIT["fh"] = None

_CONFIG = {
    "redirect_guard": None,
    "retries": 0,
    "backoff": 0.3,
    "honor_retry_after": True,
    "pool_size": 10,
    "headers": {},
    "cookies": {},
    "proxies": None,
    "verify": True,
}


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
        self.limiter = limiter if limiter is not None else LIMITER
        self.stats = stats if stats is not None else STATS
        self.retries = max(0, int(retries))
        self.backoff = max(0.0, float(backoff))
        self.honor_retry_after = bool(honor_retry_after)
        super().__init__(*args, **kwargs)

    def send(self, request, **kwargs):
        host = urlparse(request.url).netloc
        attempt = 0

        while True:
            # Space out before every real network hit, retries included
            self.limiter.acquire(host)

            t0 = time.perf_counter()
            try:
                response = super().send(request, **kwargs)
            except requests.exceptions.ConnectionError as e:
                # Covers connect timeouts too, but not read timeouts
                if attempt < self.retries:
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

            if response.status_code in BACKOFF_STATUSES and attempt < self.retries:
                retry_after = _retry_after_seconds(response) if self.honor_retry_after else None
                wait = retry_after if retry_after is not None else self.backoff * (2 ** attempt)
                self.limiter.penalise(host, retry_after if retry_after is not None else wait)
                self.stats.add_throttled()
                attempt += 1
                if wait > 0:
                    time.sleep(wait)
                continue

            if response.status_code < 400:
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
    global LIMITER, STATS

    rate = (cfg or {}).get("rate", {}) or {}

    interval = float(rate.get("min_interval_seconds", 0.0) or 0.0)
    max_rps = float(rate.get("max_rps", 0.0) or 0.0)
    if max_rps > 0.0:
        interval = max(interval, 1.0 / max_rps)

    penalty_cap = float(rate.get("penalty_cap_seconds", 30.0) or 30.0)

    LIMITER = RateLimiter(min_interval=interval, penalty_cap=penalty_cap)
    STATS = Stats()

    # A new run starts with no redirect policy until the controller sets one
    _CONFIG["redirect_guard"] = None
    _CONFIG["retries"] = max(0, int(rate.get("retries", 0) or 0))
    _CONFIG["backoff"] = max(0.0, float(rate.get("retry_backoff_seconds", 0.3) or 0.3))
    _CONFIG["honor_retry_after"] = bool(rate.get("honor_retry_after", True))
    _CONFIG["headers"] = dict(headers or {})
    _CONFIG["user_agent"] = ((cfg or {}).get("http", {}) or {}).get("user_agent")
    _CONFIG["cookies"] = dict(cookies or {})

    http = (cfg or {}).get("http", {}) or {}
    proxy = http.get("proxy")
    _CONFIG["proxies"] = {"http": proxy, "https": proxy} if proxy else None
    _CONFIG["verify"] = bool(http.get("verify_tls", True))

    # Quieten the noisy per-request warning when the user opts out of TLS checks
    if not _CONFIG["verify"]:
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:
            pass

    try:
        _CONFIG["pool_size"] = int(cfg["concurrency"]["max_workers"])
    except Exception:
        pass

    log.debug("throttle configured: interval=%.3fs retries=%d backoff=%.2fs",
              interval, _CONFIG["retries"], _CONFIG["backoff"])

    return LIMITER


def scope_redirect_guard(scope):
    """
        Redirect policy for a run: a hop is followed only if it stays on the
        host that sent it and the destination passes the scope gate (--scope,
        --exclude and the built-in denylist). Each hop is checked against the
        one before it, so a chain can never leave the host it started on.
    """
    def allow(source_url, target_url):
        src = (urlparse(source_url or "").hostname or "").lower()
        dst = (urlparse(target_url or "").hostname or "").lower()
        if not dst or dst != src:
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
    _CONFIG["redirect_guard"] = guard


def redirect_allowed(source_url, target_url):
    """
        Whether the run's redirect policy lets a hop from source_url go to
        target_url. With no policy installed every hop is allowed.
    """
    guard = _CONFIG.get("redirect_guard")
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


def build_session(pool_size=None, block=False):
    """
        Create a requests Session with the throttled adapter mounted.

        Replaces the duplicated adapter setup in the fuzzers, crawlers and
        the session pool so every session shares the run wide limiter.
    """
    size = int(pool_size or _CONFIG.get("pool_size", 10) or 10)
    size = max(1, size)

    session = ScopedSession()
    adapter = ThrottledHTTPAdapter(
        pool_connections=size,
        pool_maxsize=size,
        max_retries=0,
        pool_block=block,
        limiter=LIMITER,
        stats=STATS,
        retries=_CONFIG["retries"],
        backoff=_CONFIG["backoff"],
        honor_retry_after=_CONFIG["honor_retry_after"],
    )
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.trust_env = False

    # Route through a proxy (e.g. Burp) and honour the TLS verify setting
    if _CONFIG.get("proxies"):
        session.proxies.update(_CONFIG["proxies"])
    session.verify = _CONFIG.get("verify", True)

    # Every request identifies the scanner the same way (active checks, OOB,
    # the browser proxy...), unless a fuzzer or -H sets its own
    if _CONFIG.get("user_agent"):
        session.headers["User-Agent"] = _CONFIG["user_agent"]

    # Run wide extra headers/cookies (e.g. auth tokens, WAF bypass values).
    # Fuzzers only set User-Agent/Referer per request, so these survive the merge.
    if _CONFIG.get("headers"):
        session.headers.update(_CONFIG["headers"])
    if _CONFIG.get("cookies"):
        try:
            session.cookies.update(_CONFIG["cookies"])
        except Exception:
            pass

    return session
