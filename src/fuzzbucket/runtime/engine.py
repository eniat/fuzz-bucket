"""
    One run's mutable state, owned by a single Engine instead of scattered
    module globals.

    The rate limiter, the stats counters, the throttle settings, the request
    audit log, the run's problems and findings and the merged config all used
    to be module-level singletons in throttle.py, runstate.py and utility.py.
    A second run in the same process inherited the first run's counters and
    settings unless every module remembered to reset, and the adapters reached
    out to module globals instead of being handed what they need.

    They now live on an Engine. run() activates a fresh one for the duration of
    the scan and restores the previous one afterwards (activate()), so a run
    starts clean and leaves nothing behind. The modules keep their old function
    names (throttle.stats(), runstate.problem(), get_cfg()...) but read them off
    the active engine.

    One run at a time per process still holds: the active engine is process
    wide, and the worker threads of a run share it. Two scans at once want two
    processes. What this removes is the stale state that leaked between runs and
    the hidden global dependencies of the adapter.
"""
import contextlib
import threading


def default_throttle_config():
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


def default_session_state():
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

    def __init__(self):
        self.lock = threading.Lock()

        # Request pacing and counters (throttle.py)
        self.limiter = None
        self.stats = None
        self.throttle_config = default_throttle_config()
        self.audit = {"fh": None, "lock": threading.Lock()}

        # Run bookkeeping (runstate.py)
        self.problems = []
        self.findings = []
        self.notes = set()

        # Merged config, filled lazily by utility.get_cfg (utility.py)
        self.cfg = None

        # Hard limits and resume, filled by the controller when asked for
        self.budget = None
        self.resume = None

        # The parsed -r file, and which out-of-band token went where
        self.request_spec = None
        self.crawled = None         # (endpoints, forms) when only a crawl was asked for
        self.oob_correlation = []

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


def current():
    """The active run's engine, or the shared default outside a run."""
    return _current


@contextlib.contextmanager
def activate(engine=None):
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
