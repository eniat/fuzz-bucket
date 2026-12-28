"""
    --max-time, Ctrl-C and slow pages, over real sockets.
"""
import gzip
import socket
import threading
import time

import pytest

from fuzzbucket.runtime import budget, engine, runstate, sessions, throttle


@pytest.fixture
def server():
    """Answers each connection with the pieces in .pieces, .gap seconds apart"""
    listener = socket.create_server(("127.0.0.1", 0))
    state = type("S", (), {"pieces": [], "gap": 0, "hits": 0, "over": False})()
    state.url = f"http://127.0.0.1:{listener.getsockname()[1]}/page"

    def answer(conn):
        with conn:
            conn.recv(65536)
            state.hits += 1
            try:
                for piece in state.pieces:
                    conn.sendall(piece)
                    if state.gap and not state.over:
                        time.sleep(state.gap)
            except OSError:
                pass

    def loop():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=answer, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    yield state
    state.over = True
    listener.close()


HEAD = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n"


def _trickle(server, seconds):
    server.pieces = [HEAD + b"\r\n<p>"] + [b"x"] * int(seconds * 20)
    server.gap = 0.05


def _get(server, **config):
    throttle.configure(config)
    return sessions.build_session().get(server.url, timeout=5)


def _timed(call):
    started = time.monotonic()
    with pytest.raises(budget.BudgetExceeded):
        call()
    return time.monotonic() - started


def test_nothing_leaves_after_max_time(server):
    server.pieces = [HEAD + b"\r\nok"]
    with engine.activate():
        throttle.configure({"rate": {"min_interval_seconds": 1.0}})
        budget.set_budget(max_seconds=0.5)
        session = sessions.build_session()
        session.get(server.url, timeout=5)
        # Its turn comes a second later, when the time is up
        _timed(lambda: session.get(server.url, timeout=5))
        assert server.hits == 1 and any("--max-time" in why for why in runstate.problems())


def test_a_page_that_trickles_does_not_outlive_max_time(server):
    _trickle(server, 8)
    with engine.activate():
        throttle.configure({})
        budget.set_budget(max_seconds=0.5)
        assert _timed(lambda: sessions.build_session().get(server.url, timeout=5)) < 3


def test_a_page_that_trickles_does_not_outlive_ctrl_c(server):
    _trickle(server, 8)
    with engine.activate() as run:
        run = run or engine.current()
        throttle.configure({})
        threading.Timer(0.5, run.stop.set).start()
        assert _timed(lambda: sessions.build_session().get(server.url, timeout=5)) < 3


def test_a_page_that_never_ends_is_cut_and_reported(server):
    _trickle(server, 8)
    with engine.activate():
        started = time.monotonic()
        res = _get(server, http={"max_body_seconds": 0.5})
        assert time.monotonic() - started < 3
        assert res.text.startswith("<p>x") and any("still sending" in why for why in runstate.problems())


@pytest.mark.parametrize("pieces", [
    [HEAD + b"Content-Length: 9\r\n\r\n<p>", b"hi", b"</p>"],
    [HEAD + b"Transfer-Encoding: chunked\r\n\r\n3\r\n<p>\r\n", b"2\r\nhi\r\n", b"4\r\n</p>\r\n0\r\n\r\n"],
    [HEAD + b"Content-Encoding: gzip\r\n\r\n", gzip.compress(b"<p>hi</p>")[:12], gzip.compress(b"<p>hi</p>")[12:]],
])
def test_a_body_is_read_whole_however_it_is_sent(server, pieces):
    server.pieces, server.gap = pieces, 0.05
    with engine.activate():
        assert _get(server).text == "<p>hi</p>"
        assert runstate.problems() == []


@pytest.mark.parametrize("pieces", [
    [HEAD + b"Content-Length: 900\r\n\r\n<p>"],
    [HEAD + b"Transfer-Encoding: chunked\r\n\r\n30\r\n<p>"],
    [HEAD + b"Content-Encoding: gzip\r\n\r\nnot gzip"],
])
def test_a_body_that_breaks_off_is_an_error(server, pieces):
    server.pieces = pieces
    with engine.activate(), pytest.raises(throttle.SEND_ERRORS):
        _get(server)
