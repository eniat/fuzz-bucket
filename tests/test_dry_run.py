"""
    --dry-run lists what would be tested and sends nothing. A server is started
    only to prove it is never contacted.
"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from fuzzbucket.core import controller
from fuzzbucket.core.cli import build_parser


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.server.hits += 1
        self.send_response(200)
        self.end_headers()


@pytest.fixture
def site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.hits = 0
    srv.url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _run(argv, capsys):
    code = controller.run(build_parser().parse_args(
        [*argv, "--dry-run", "--no-banner", "--no-progress", "--no-color"]))
    return code, capsys.readouterr().out


def test_targeted_dry_run_lists_points_and_sends_nothing(site, capsys):
    code, out = _run([f"{site.url}/item?id=1&cat=2", "--data", "name=a&token=b",
                      "-X", "POST", "--checks", "sqli,xss"], capsys)
    assert code == 0
    assert site.hits == 0
    assert "No requests will be sent" in out
    assert "id, cat" in out              # query params listed
    assert "name, token" in out          # body fields listed
    assert "sqli" in out and "xss" in out


def test_json_and_injected_header_cookie_are_listed(site, capsys):
    _code, out = _run([f"{site.url}/api", "--data", '{"user":"x","opts":{"id":1}}',
                       "--inject-header", "X-Api", "--inject-cookie", "sid", "--checks", "sqli"], capsys)
    assert "user" in out and "opts.id" in out
    assert "X-Api" in out and "sid" in out


def test_crawl_dry_run_describes_and_sends_nothing(site, capsys):
    code, out = _run([site.url, "--use-crawler", "-m", "static", "--checks", "xss", "--max-pages", "7"], capsys)
    assert code == 0
    assert site.hits == 0
    assert "crawl from" in out and "up to 7 pages" in out


def test_dry_run_shows_scope_and_budget(site, capsys):
    _code, out = _run([f"{site.url}/item?id=1", "--checks", "xss", "--scope", "/item",
                       "--safe", "--max-requests", "50"], capsys)
    assert "only /item" in out
    assert "--safe" in out
    assert "at most 50 requests" in out


def test_dry_run_exits_2_when_the_scan_would_not_start(site, capsys):
    for argv in ([f"{site.url}/reset?id=1"], [f"{site.url}/a?new_password=1"],
                 [f"{site.url}/a?id=1", "--scope", "http://other.test"],
                 [f"{site.url}/reset", "--use-crawler", "-m", "static"],
                 [f"{site.url}/a", "--data", "q=1", "--safe"]):
        code, out = _run([*argv, "--checks", "xss"], capsys)
        assert code == 2 and "would not start" in out
    assert site.hits == 0
