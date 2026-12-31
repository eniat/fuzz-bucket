"""
    The hard limits of a run: --max-requests, --max-time and Ctrl-C
"""
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager

import requests

from . import engine, runstate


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

    def __init__(self, max_requests: int = 0, max_seconds: float = 0.0) -> None:
        self.max_requests = max(0, int(max_requests or 0))
        self.max_seconds = max(0.0, float(max_seconds or 0.0))
        self.start = time.monotonic()
        self.sent = 0
        self.reason: str | None = None
        self.lock = threading.Lock()

    def out_of_time(self) -> bool:
        """Whether --max-time has passed (for a tunnel that is already open)."""
        return bool(self.max_seconds) and (time.monotonic() - self.start) >= self.max_seconds

    def take(self) -> str | None:
        """
            Reserve one request. Returns None if it may go, or a reason string
            once a limit is reached (the same reason from then on).
        """
        with self.lock:
            if self.reason:
                return self.reason
            if self.out_of_time():
                self.reason = f"the --max-time limit of {int(self.max_seconds)}s was reached"
            elif self.max_requests and self.sent >= self.max_requests:
                self.reason = f"the --max-requests limit of {self.max_requests} was reached"
            else:
                self.sent += 1
            return self.reason


def set_budget(max_requests: int = 0, max_seconds: float = 0.0) -> Budget | None:
    """
        Install a hard request/time ceiling for the active run, or clear it with
        no limits. Returns the Budget (or None).
    """
    cur = engine.current()
    cur.budget = Budget(max_requests, max_seconds) if (max_requests or max_seconds) else None
    return cur.budget


@contextmanager
def clock_stopped() -> Iterator[None]:
    """
        The time spent in here does not count towards --max-time (a prompt the
        operator has yet to answer)
    """
    asked = time.monotonic()
    try:
        yield
    finally:
        cap = budget()
        if cap is not None:
            cap.start += time.monotonic() - asked


def budget() -> Budget | None:
    return engine.current().budget


def take_budget() -> str | None:
    """
        Reserve one request against the run's hard limits. Returns None if it
        may go, or the reason once a limit is reached (recorded once, exit 2).
    """
    cap = engine.current().budget
    reason = cap.take() if cap is not None else None
    if reason and runstate.once("budget-stop"):
        runstate.problem(reason + ", so the scan was stopped early and some checks did not run")
    return reason


def stop_if_over() -> None:
    """
        Raise when the run ended (Ctrl-C, --max-time) while this thread waited
        for its turn or for a slow page
    """
    if engine.current().stop.is_set():
        raise BudgetExceeded("the run was interrupted")
    cap = budget()
    if cap is not None and cap.out_of_time():
        raise BudgetExceeded(take_budget() or "the --max-time limit was reached")
