"""
    Run-wide bookkeeping, held on the active Engine (see engine.py):

    - problems: reasons the scan did not run as asked (target unreachable, a
      browser that would not start, a lost session...). Any problem makes the
      run exit 2 so CI never reads an incomplete scan as clean.
    - findings: every finding as soon as it is produced, so an interrupted run
      (Ctrl-C) can still report what it found so far.
    - notes: keys for one-off notices (once()).
    - unanswered: test requests that got no answer. What they carried was not
      tested, so the run reports them at the end.

    The functions keep their old names and signatures; they now read and write
    the active engine's state instead of a module global, so a new run starts
    clean without each caller remembering to reset.
"""
from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

from . import engine

if TYPE_CHECKING:
    from ..core.reporting import Finding


def reset() -> None:
    e = engine.current()
    with e.lock:
        e.problems = []
        e.findings = []
        e.notes = set()
        e.unanswered = {}


def _page(method: str | None, url: str | None) -> tuple[str, str]:
    return (method or "GET").upper(), (url or "").split("?", 1)[0]


def add_unanswered(method: str | None, url: str | None) -> None:
    """A payload, probe or page that got no answer, counted per page."""
    e = engine.current()
    key = _page(method, url)
    with e.lock:
        e.unanswered[key] = e.unanswered.get(key, 0) + 1


def unanswered(method: str | None = None, url: str | None = None) -> Any:
    """The count of one page, or {(method, page): count} for the whole run."""
    e = engine.current()
    with e.lock:
        return e.unanswered.get(_page(method, url), 0) if url else dict(e.unanswered)


def problem(msg: str) -> None:
    e = engine.current()
    if e.stop.is_set():
        return      # what fails after Ctrl-C fails because of it
    with e.lock:
        if msg not in e.problems:
            e.problems.append(msg)


def problems() -> list[str]:
    e = engine.current()
    with e.lock:
        return list(e.problems)


def add_findings(items: Iterable[Finding | None] | None) -> None:
    if not items:
        return
    e = engine.current()
    with e.lock:
        for f in items:
            if f is not None and not any(f is g for g in e.findings):
                e.findings.append(f)


def findings() -> list[Finding]:
    e = engine.current()
    with e.lock:
        return list(e.findings)


def once(key: str) -> bool:
    """
        True the first time a key is seen in this run (for one-off notices).
    """
    e = engine.current()
    with e.lock:
        if key in e.notes:
            return False
        e.notes.add(key)
        return True
