"""
    Ctrl-C has to stop the traffic, not only the main thread.
"""
import contextlib
import signal
import threading
from collections.abc import Iterator
from typing import Any

from . import engine


@contextlib.contextmanager
def stop_on_interrupt() -> Iterator[None]:
    """
        On Ctrl-C, tell every worker to stop sending before KeyboardInterrupt is
        raised. The thread pools wait for their queue on the way out, so without
        this the scan ran on until every request in it had been sent.
    """
    if threading.current_thread() is not threading.main_thread():
        yield       # signals only reach the main thread
        return

    stop = engine.current().stop

    def interrupted(signum: int, frame: Any) -> None:
        stop.set()
        raise KeyboardInterrupt

    previous = signal.signal(signal.SIGINT, interrupted)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, previous)
