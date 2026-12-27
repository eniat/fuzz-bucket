"""
    Tests for the shared request throttle: pacing, adaptive 429 back off,
    transient-error retries, accurate network timing and the run stats.

    A tiny local HTTP server stands in for a target so nothing leaves the host.
"""
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from fuzzbucket.runtime import throttle
from fuzzbucket.runtime.throttle import RateLimiter

# ---------------------------------------------------------------------------
# Local test server
# ---------------------------------------------------------------------------

class _State:
    def __init__(self):
        self.lock = threading.Lock()
        self.hits = {}
        self.flap_left = 0
        self.last_headers = {}

    def hit(self, path):
        with self.lock:
            self.hits[path] = self.hits.get(path, 0) + 1
            return self.hits[path]


STATE = _State()


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _count(self):
        STATE.hit(self.path)
        STATE.last_headers = {k.lower(): v for k, v in self.headers.items()}

    def do_GET(self):
        self._count()

        if self.path.startswith("/flap"):
            # 429 a fixed number of times, then 200
            with STATE.lock:
                flapping = STATE.flap_left > 0
                if flapping:
                    STATE.flap_left -= 1
            if flapping:
                self.send_response(429)
                self.send_header("Retry-After", "0")
                self.end_headers()
                self.wfile.write(b"slow down")
                return

        if self.path.startswith("/always429"):
            self.send_response(429)
            self.send_header("Retry-After", "0")
            self.end_headers()
            self.wfile.write(b"nope")
            return

        if self.path.startswith("/slow"):
            time.sleep(0.2)

        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")


@pytest.fixture(scope="module")
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    host, port = srv.server_address
    yield f"http://{host}:{port}"
    srv.shutdown()


def _cfg(**rate):
    return {"concurrency": {"max_workers": 10}, "rate": rate}


# ---------------------------------------------------------------------------
# RateLimiter unit tests (no network)
# ---------------------------------------------------------------------------

def test_rate_limiter_spaces_sequential_acquires():
    rl = RateLimiter(min_interval=0.05)
    start = time.monotonic()
    for _ in range(5):
        rl.acquire("host")
    elapsed = time.monotonic() - start
    # 5 acquires means 4 enforced gaps of 0.05s
    assert elapsed >= 0.18


def test_rate_limiter_zero_interval_is_noop():
    rl = RateLimiter(min_interval=0.0)
    start = time.monotonic()
    for _ in range(50):
        rl.acquire("host")
    assert (time.monotonic() - start) < 0.05


def test_rate_limiter_penalty_and_relax():
    rl = RateLimiter(min_interval=0.0, penalty_cap=5.0)
    rl.penalise("h", 2.0)
    assert rl._interval("h") == 2.0
    rl.penalise("h", 10.0)  # capped
    assert rl._interval("h") == 5.0
    rl.relax("h")
    assert rl._interval("h") == 2.5


# ---------------------------------------------------------------------------
# Adapter / build_session integration tests (local server)
# ---------------------------------------------------------------------------

def test_net_elapsed_ms_is_set_and_excludes_throttle_wait(server):
    throttle.configure(_cfg(min_interval_seconds=0.2))
    sess = throttle.build_session()
    # The per-request 0.2s spacing must not land in net_elapsed_ms
    sess.get(server + "/ok")  # warm the limiter slot
    res = sess.get(server + "/ok")
    assert hasattr(res, "net_elapsed_ms")
    assert res.net_elapsed_ms < 150  # a local request is milliseconds, not 200ms+


def test_requests_are_counted(server):
    throttle.configure(_cfg())
    sess = throttle.build_session()
    for _ in range(3):
        sess.get(server + "/ok")
    assert throttle.stats().snapshot()["requests"] == 3


def test_retry_on_429_then_success(server):
    throttle.configure(_cfg(retries=3))
    with STATE.lock:
        STATE.flap_left = 2  # first two hits 429, third 200
        STATE.hits.pop("/flap", None)
    sess = throttle.build_session()
    res = sess.get(server + "/flap")
    assert res.status_code == 200
    assert STATE.hits["/flap"] == 3
    snap = throttle.stats().snapshot()
    assert snap["throttled"] >= 2


def test_no_retry_when_retries_zero(server):
    throttle.configure(_cfg(retries=0))
    sess = throttle.build_session()
    res = sess.get(server + "/always429")
    assert res.status_code == 429
    assert throttle.stats().snapshot()["requests"] == 1


def test_global_rate_limit_serialises_across_threads(server):
    throttle.configure(_cfg(min_interval_seconds=0.1))
    sess = throttle.build_session()

    def worker():
        sess.get(server + "/ok")

    start = time.monotonic()
    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = time.monotonic() - start
    # 6 requests to one host, spaced 0.1s apart, even though fired concurrently
    assert elapsed >= 0.45


def test_max_rps_is_converted_to_interval():
    throttle.configure(_cfg(max_rps=4.0))
    # 4 req/s per host means a 0.25s minimum interval
    assert throttle.limiter().min_interval == pytest.approx(0.25)


def test_custom_headers_and_cookies_applied(server):
    throttle.configure(_cfg(), headers={"X-Forwarded-For": "10.0.0.9"}, cookies={"sid": "abc123"})
    sess = throttle.build_session()
    sess.get(server + "/ok")
    assert STATE.last_headers.get("x-forwarded-for") == "10.0.0.9"
    assert "sid=abc123" in STATE.last_headers.get("cookie", "")


def test_retry_after_beyond_the_cap_is_not_waited_for(monkeypatch):
    # An hour long Retry-After used to hang the scan for an hour
    slept, runs = [], []
    throttle.configure(_cfg(retries=2, penalty_cap_seconds=30.0))
    monkeypatch.setattr(throttle.time, "sleep", slept.append)
    monkeypatch.setattr(throttle.runstate, "problem", runs.append)

    def send(self, request, **kw):
        res = throttle.requests.Response()
        res.status_code, res.url, res.request = 429, request.url, request
        res.headers["Retry-After"] = "3600"
        return res
    monkeypatch.setattr(throttle.HTTPAdapter, "send", send)

    assert throttle.build_session().get("http://t.test/").status_code == 429
    assert sum(slept) < 31
    assert throttle.stats().snapshot()["requests"] == 1     # and it is not pushed again early
    assert runs and "3600s" in runs[0]


@pytest.mark.parametrize("method,sent", [("GET", 3), ("POST", 1)])
def test_only_safe_methods_are_resent_after_a_dropped_connection(monkeypatch, method, sent):
    tries = []
    throttle.configure(_cfg(retries=2, retry_backoff_seconds=0.001))

    def drop(self, request, **kw):
        tries.append(request.method)
        raise throttle.requests.exceptions.ConnectionError("connection reset")
    monkeypatch.setattr(throttle.HTTPAdapter, "send", drop)

    with pytest.raises(throttle.requests.exceptions.ConnectionError):
        throttle.build_session().request(method, "http://t.test/")
    assert len(tries) == sent


def test_post_that_never_left_is_resent():
    # Nothing listens on the port, so the target cannot have acted on it
    throttle.configure(_cfg(retries=2, retry_backoff_seconds=0.001))
    with pytest.raises(throttle.requests.exceptions.ConnectionError):
        throttle.build_session().post("http://127.0.0.1:9/")
    assert throttle.stats().snapshot()["retries"] == 2


def test_session_for_another_host_has_no_target_credentials():
    throttle.configure(_cfg(), headers={"Authorization": "Bearer x"}, cookies={"sid": "abc"})
    sess = throttle.build_session(for_target=False)
    assert "Authorization" not in sess.headers and not sess.cookies


def test_operation_headers_never_replace_the_operators_own():
    throttle.configure(_cfg(), headers={"X-Api-Key": "real"})
    throttle.set_operation({"x-api-key": "example", "X-Tenant": "acme"}, {"lang": "en"})
    sess = throttle.build_session()
    assert sess.headers["X-Api-Key"] == "real" and sess.headers["X-Tenant"] == "acme"
    assert sess.cookies.get("lang") == "en"
    throttle.configure(_cfg())
    assert "X-Tenant" not in throttle.build_session().headers


def test_retry_after_holds_back_every_thread(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(throttle.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(throttle.time, "sleep", lambda s: now.__setitem__(0, now[0] + s))
    for interval in (0.0, 0.1):
        rl = throttle.RateLimiter(min_interval=interval)
        rl.acquire("h")
        rl.penalise("h", 5, pause=True)
        told = now[0]
        rl.acquire("h")
        assert now[0] - told >= 5
        rl.acquire("other")         # another host is not held back
        assert now[0] - told < 5.5


def test_a_thread_already_waiting_still_honours_a_new_pause(monkeypatch):
    now, rl = [0.0], throttle.RateLimiter(min_interval=1.0)
    monkeypatch.setattr(throttle.time, "monotonic", lambda: now[0])

    def sleep(seconds):
        if now[0] == 0.0:
            rl.penalise("h", 10, pause=True)        # told by another thread meanwhile
        now[0] += seconds

    monkeypatch.setattr(throttle.time, "sleep", sleep)
    rl.acquire("h")
    rl.acquire("h")
    assert now[0] >= 10
