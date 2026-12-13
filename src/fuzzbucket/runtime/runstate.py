import threading

# Run-wide bookkeeping shared by every phase:
# - problems: reasons the scan did not run as asked (target unreachable, a
#   browser that would not start, a lost session...). Any problem makes the run
#   exit 2 so CI never reads an incomplete scan as clean.
# - findings: every finding as soon as it is produced, so an interrupted run
#   (Ctrl-C) can still report what it found so far.

_LOCK = threading.Lock()
_STATE = {"problems": [], "findings": [], "notes": set()}


def reset():
    with _LOCK:
        _STATE["problems"] = []
        _STATE["findings"] = []
        _STATE["notes"] = set()


def problem(msg):
    with _LOCK:
        if msg not in _STATE["problems"]:
            _STATE["problems"].append(msg)


def problems():
    with _LOCK:
        return list(_STATE["problems"])


def add_findings(items):
    if not items:
        return
    with _LOCK:
        for f in items:
            if f is not None and not any(f is g for g in _STATE["findings"]):
                _STATE["findings"].append(f)


def findings():
    with _LOCK:
        return list(_STATE["findings"])


def once(key):
    """
        True the first time a key is seen in this run (for one-off notices).
    """
    with _LOCK:
        if key in _STATE["notes"]:
            return False
        _STATE["notes"].add(key)
        return True
