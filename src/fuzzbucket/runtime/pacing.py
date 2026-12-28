"""
    How fast a run may go, and the counters for its summary
"""
import threading
import time

from . import engine


def pause(seconds: float) -> None:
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

    def __init__(self, min_interval: float = 0.0, penalty_cap: float = 30.0) -> None:
        self.min_interval = max(0.0, float(min_interval or 0.0))
        self.penalty_cap = float(penalty_cap)
        self.lock = threading.Lock()
        self.next_free: dict[str, float] = {}
        self.penalty: dict[str, float] = {}
        self.paused_until: dict[str, float] = {}      # host -> when its Retry-After has passed

    def _interval(self, host: str) -> float:
        return self.min_interval + self.penalty.get(host, 0.0)

    def acquire(self, host: str) -> None:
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
            pause(wait)
            if engine.current().stop.is_set():
                return

            # Another thread may have been told to back off during the sleep
            with self.lock:
                if self.paused_until.get(host, 0.0) <= time.monotonic():
                    return

    def penalise(self, host: str, seconds: float, pause: bool = False) -> None:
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

    def relax(self, host: str) -> None:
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


def limiter() -> RateLimiter:
    """
        The active run's rate limiter. configure() builds one per run; outside
        a run the engine's default is used.
    """
    cur = engine.current()
    if cur.limiter is None:
        cur.limiter = RateLimiter()
    return cur.limiter


class Stats:
    """
        Counters for the end of run summary. "refused" is still 429/503 after
        the retries: never tested.
    """

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.counts = dict.fromkeys(("requests", "retries", "throttled", "errors", "timeouts", "refused"), 0)

    def add(self, name: str, n: int = 1) -> None:
        with self.lock:
            self.counts[name] += n

    def snapshot(self) -> dict[str, int]:
        with self.lock:
            return dict(self.counts)


def stats() -> Stats:
    """The active run's counters (see limiter())."""
    cur = engine.current()
    if cur.stats is None:
        cur.stats = Stats()
    return cur.stats
