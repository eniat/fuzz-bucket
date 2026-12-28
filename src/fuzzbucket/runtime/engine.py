"""
    One run's mutable state, owned by a single Engine instead of scattered
    module globals.

    The rate limiter, the stats counters, the throttle settings, the request
    audit log, the run's problems and findings and the merged config all used
    to be module-level singletons.
    A second run in the same process inherited the first run's counters and
    settings unless every module remembered to reset, and the adapters reached
    out to module globals instead of being handed what they need.

    They now live on an Engine. run() activates a fresh one for the duration of
    the scan and restores the previous one afterwards (activate()), so a run
    starts clean and leaves nothing behind. The modules keep their old function
    names (pacing.stats(), runstate.problem(), get_cfg()...) but read them off
    the active engine.

    One run at a time per process still holds: the active engine is process
    wide, and the worker threads of a run share it. Two scans at once want two
    processes. What this removes is the stale state that leaked between runs and
    the hidden global dependencies of the adapter.
"""
from __future__ import annotations

import contextlib
import threading
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..core.reporting import Finding
    from ..core.targeting import RequestSpec
    from .budget import Budget
    from .pacing import RateLimiter, Stats
    from .resume import Resume


def default_throttle_config() -> dict[str, Any]:
    return {
        "redirect_guard": None,
        "retries": 0,
        "backoff": 0.3,
        "honor_retry_after": True,
        "pool_size": 10,
        "max_response_mb": 10,
        "headers": {},
        "cookies": {},
        "operation": ({}, {}),
        "proxies": None,
        "verify": True,
        "user_agent": None,
    }


def default_session_state() -> dict[str, Any]:
    """What session_guard.py knows about the run's login."""
    return {
        "enabled": False,
        "login_path": None,
        "start_url": None,
        "username": None,
        "password": None,
        "cooldown": 5.0,
        "lock": threading.Lock(),
        "last_relogin": {},
        "relogins": 0,
        "dead": False,
        "warned_dead": False,
        "logins": {},
        "login_form": None,
    }


class Engine:
    """
        Everything one scan mutates. Created fresh per run; never shared
        between two runs.
    """

    def __init__(self) -> None:
        self.lock = threading.Lock()

        # Request pacing and counters (pacing.py), and the log of requests (audit.py)
        self.limiter: RateLimiter | None = None
        self.stats: Stats | None = None
        self.throttle_config = default_throttle_config()
        self.audit: dict[str, Any] = {"fh": None, "lock": threading.Lock()}

        # Run bookkeeping (runstate.py)
        self.problems: list[str] = []
        self.findings: list[Finding] = []
        self.notes: set[str] = set()
        self.unanswered: dict[tuple[str, str], int] = {}        # (method, page) -> test requests the network lost

        # Merged config, filled lazily by utility.get_cfg (utility.py)
        self.cfg: dict[str, Any] | None = None

        # Hard limits and resume, filled by the controller when asked for
        self.budget: Budget | None = None
        self.resume: Resume | None = None

        # The parsed -r file, and which out-of-band token went where
        self.request_spec: RequestSpec | None = None
        self.crawled: tuple[list, list] | None = None         # (endpoints, forms) when only a crawl was asked for
        self.oob_correlation: list[dict[str, Any]] = []

        # --dry-run: list the plan, send nothing
        self.dry_run = False

        # The login and whether it still holds (session_guard.py). The password
        # goes when the run does.
        self.session = default_session_state()

        # --no-redact turns this off (core/report.py)
        self.redact = True

        # Set by Ctrl-C: every thread stops sending
        self.stop = threading.Event()


# The engine every module reads when no run has been activated: unit tests that
# call throttle.configure() or runstate.problem() directly still work, and all
# share this one default.
_default = Engine()
_current = _default
_swap_lock = threading.Lock()


def current() -> Engine:
    """The active run's engine, or the shared default outside a run."""
    return _current


def settings() -> dict[str, Any]:
    """The active run's throttle settings"""
    return _current.throttle_config


@contextlib.contextmanager
def activate(engine: Engine | None = None) -> Iterator[Engine]:
    """
        Make `engine` (a fresh one by default) the active engine for the body,
        then restore whatever was active before. run() wraps the whole scan in
        this, so each scan is isolated and leaves no state behind.
    """
    global _current
    engine = engine or Engine()
    with _swap_lock:
        previous = _current
        _current = engine
    try:
        yield engine
    finally:
        with _swap_lock:
            _current = previous
