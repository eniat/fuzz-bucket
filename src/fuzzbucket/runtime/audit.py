"""
    requests.jsonl, one line for every request of the run
"""
import json
import logging
import time

from . import engine, runstate
from .private import open_private

log = logging.getLogger(__name__)


def set_audit_log(path: str | None) -> None:
    """
        Start (or stop, with None) a JSONL audit log of every request. Raises
        OSError when the file cannot be opened.
    """
    audit = engine.current().audit
    with audit["lock"]:
        if audit["fh"] is not None:
            try:
                audit["fh"].close()
            except OSError:
                log.debug("closing the request log failed", exc_info=True)
            audit["fh"] = None
        if path:
            audit["fh"] = open_private(path, "a")


def write_entry(method: str | None, url: str | None, status: int | str, ms: float) -> None:
    audit = engine.current().audit
    fh = audit["fh"]
    if fh is None:
        return
    from ..core.report import redact_url
    url = redact_url(url)
    now = time.time()
    line = json.dumps({
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(now)) + ".%03d" % int((now % 1) * 1000),
        "t": round(now, 3),
        "method": method,
        "url": url,
        "status": status,
        "ms": round(ms, 1),
    })
    with audit["lock"]:
        try:
            fh.write(line + "\n")
            fh.flush()
        except (OSError, ValueError) as e:      # disk full, or closed as the run ends
            log.debug("request log write failed", exc_info=True)
            if isinstance(e, OSError) and runstate.once("audit-write"):
                runstate.problem(f"the request log could not be written ({e.__class__.__name__}), so it is incomplete")
