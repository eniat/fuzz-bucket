"""
    Reads a response up to the size and the time a run allows
"""
import time
from collections.abc import Iterator

import requests
import urllib3

from . import engine, runstate
from .budget import stop_if_over


def _pieces(response: requests.Response) -> Iterator[bytes]:
    """
        The body as it comes in. iter_content only hands over full blocks, and
        a page that sends a byte now and then would hold the thread for hours.
    """
    read = getattr(response.raw, "read1", None)
    if read is None:
        yield from response.iter_content(65536)
        return
    try:
        while piece := read(65536, decode_content=True):
            yield piece
    except urllib3.exceptions.ProtocolError as e:
        raise requests.exceptions.ChunkedEncodingError(e) from e
    except urllib3.exceptions.DecodeError as e:
        raise requests.exceptions.ContentDecodingError(e) from e
    except urllib3.exceptions.ReadTimeoutError as e:
        raise requests.exceptions.ConnectionError(e) from e


def size_cap() -> int:
    """http.max_response_mb in bytes, 0 for no limit"""
    return int(float(engine.settings().get("max_response_mb") or 0) * 1024 * 1024)


def read_capped(response: requests.Response) -> None:
    """
        Read the body here, up to http.max_response_mb once unpacked and for up
        to http.max_body_seconds. An endless or compressed-to-nothing page would
        otherwise fill the memory, and one that trickles would hold the run.
    """
    if response._content is not False or response.raw is None:
        return
    cap = size_cap()
    seconds = float(engine.settings().get("max_body_seconds") or 0)
    started = time.monotonic()
    chunks: list[bytes] = []
    size = 0
    try:
        for chunk in _pieces(response):
            chunks.append(chunk)
            size += len(chunk)
            stop_if_over()
            if 0 < cap < size:
                response.close()
                note_too_large(response.url, cap)
                break
            if 0 < seconds < time.monotonic() - started:
                response.close()
                runstate.problem(f"{(response.url or '').split('?', 1)[0]} was still sending after {seconds:g}s, "
                                 "and only the start of it was checked (http.max_body_seconds)")
                break
    except requests.exceptions.RequestException:
        response.close()
        raise
    body = b"".join(chunks)
    response._content = body[:cap] if cap > 0 else body
    response._content_consumed = True


def note_too_large(url: str | None, cap: int) -> None:
    """A page that was cut short was only checked in part, so say so."""
    runstate.problem(f"{(url or '').split('?', 1)[0]} answered with more than {cap // (1024 * 1024)} MB, "
                     "and only the start of it was checked (http.max_response_mb)")
