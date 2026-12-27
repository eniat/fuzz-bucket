"""
    Run-wide bookkeeping, held on the active Engine (see engine.py):

    - problems: reasons the scan did not run as asked (target unreachable, a
      browser that would not start, a lost session...). Any problem makes the
      run exit 2 so CI never reads an incomplete scan as clean.
    - findings: every finding as soon as it is produced, so an interrupted run
      (Ctrl-C) can still report what it found so far.
    - notes: keys for one-off notices (once()).

    The functions keep their old names and signatures; they now read and write
    the active engine's state instead of a module global, so a new run starts
    clean without each caller remembering to reset.
"""
from . import engine


def reset():
    e = engine.current()
    with e.lock:
        e.problems = []
        e.findings = []
        e.notes = set()


def problem(msg):
    e = engine.current()
    if e.stop.is_set():
        return      # what fails after Ctrl-C fails because of it
    with e.lock:
        if msg not in e.problems:
            e.problems.append(msg)


def problems():
    e = engine.current()
    with e.lock:
        return list(e.problems)


def add_findings(items):
    if not items:
        return
    e = engine.current()
    with e.lock:
        for f in items:
            if f is not None and not any(f is g for g in e.findings):
                e.findings.append(f)


def findings():
    e = engine.current()
    with e.lock:
        return list(e.findings)


def once(key):
    """
        True the first time a key is seen in this run (for one-off notices).
    """
    e = engine.current()
    with e.lock:
        if key in e.notes:
            return False
        e.notes.add(key)
        return True
