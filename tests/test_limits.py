"""
    Hard ceilings on a run: --max-requests and --max-time. Once either is hit no
    more requests leave and the run exits 2 (it did not finish as asked).
"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from fuzzbucket.core import controller
from fuzzbucket.core.cli import build_parser
from fuzzbucket.core.controller.options import parse_duration
from fuzzbucket.runtime import engine, throttle

# --- Budget unit ------------------------------------------------------------

def test_budget_counts_requests():
    b = throttle.Budget(max_requests=3)
    assert [b.take() for _ in range(5)] == [None, None, None,
                                            "the --max-requests limit of 3 was reached",
                                            "the --max-requests limit of 3 was reached"]
    assert b.sent == 3


def test_budget_watches_the_clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(throttle.time, "monotonic", lambda: now[0])
    b = throttle.Budget(max_seconds=10)
    assert b.take() is None
    now[0] += 10
    assert b.take() == "the --max-time limit of 10s was reached"
    # and it stays stopped
    now[0] -= 100
    assert b.take() == "the --max-time limit of 10s was reached"


def test_no_budget_when_no_limit():
    with engine.activate():
        assert throttle.set_budget(0, 0.0) is None
        assert throttle.budget() is None


@pytest.mark.parametrize("text,seconds", [
    (None, 0.0), ("90", 90.0), ("30s", 30.0), ("15m", 900.0), ("2h", 7200.0), ("1.5m", 90.0),
])
def test_parse_duration(text, seconds):
    assert parse_duration(text) == seconds


@pytest.mark.parametrize("bad", ["soon", "10x", "", "-5"])
def test_parse_duration_rejects_junk(bad):
    with pytest.raises(ValueError):
        parse_duration(bad)


# --- end to end -------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        with self.server.lock:
            self.server.hits += 1
        links = "".join(f"<a href='/p{i}?q=1&n=2'>{i}</a>" for i in range(40))
        body = f"<html><body>{links}</body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.hits, srv.lock = 0, threading.Lock()
    srv.url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _run(argv):
    return controller.run(build_parser().parse_args(
        [*argv, "--no-banner", "--no-progress", "--no-color", "--max-rps", "0", "--retries", "0"]))


def test_max_requests_caps_traffic_and_exits_2(site, capsys):
    code = _run([site.url, "--use-crawler", "-m", "static", "--checks", "xss,sqli", "--max-requests", "8"])
    assert code == 2
    # The server never saw more than the cap (a couple may be in flight behind
    # the lock, but far fewer than the 40-link crawl would send uncapped)
    assert site.hits <= 8
    assert "--max-requests limit of 8" in capsys.readouterr().out


def test_bad_max_time_exits_2_without_sending(site, capsys):
    assert _run([f"{site.url}/?id=1", "--checks", "xss", "--max-time", "soon"]) == 2
    assert site.hits == 0
    assert "--max-time" in capsys.readouterr().out


@pytest.mark.parametrize("limit", [["--max-requests", "0"], ["--max-requests", "-5"], ["--max-time", "0"],
                                   ["--max-time", "nan"], ["--max-time", "inf"], ["--max-rps", "-1"],
                                   ["--rate-limit", "nan"]])
def test_a_limit_that_limits_nothing_is_refused(site, capsys, limit):
    assert controller.run(build_parser().parse_args(
        [f"{site.url}/?id=1", "--checks", "xss", "--no-banner", *limit])) == 2
    assert site.hits == 0
    assert limit[0] in capsys.readouterr().out
