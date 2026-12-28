"""
    --config: settings without a flag of their own. What the file asks for is
    used, and anything it gets wrong stops the run before it sends a request.
"""
import re
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from fuzzbucket.core import config_file, utility
from fuzzbucket.runtime import engine
from offline import install, run_cli, scan

URL = "http://t.test/item?id=1"


def _ok(req):
    return 200, {}, "<html>ok</html>"


@pytest.fixture
def config(tmp_path):
    def write(text):
        path = tmp_path / "fuzz.yaml"
        path.write_text(text, encoding="utf-8")
        return str(path)
    return write


@pytest.mark.parametrize("text,why", [
    ("active:\n  cmdi_timing_enable: true\n", "unknown setting active.cmdi_timing_enable"),
    ("actve:\n  cmdi_timing_enabled: true\n", "unknown setting actve"),
    ("active: true\n", "active is a group of settings"),
    ("active:\n  cmdi_timing_enabled: 1\n", "expected true or false"),
    ("http:\n  timeout_get_seconds: fast\n", "expected a number"),
    ("http:\n  timeout_get_seconds: 0\n", "give more than 0"),
    ("http:\n  timeout_get_seconds: .nan\n", "expected a number"),
    ("rate:\n  max_rps: -1\n", "expected a number"),
    ("concurrency:\n  max_workers: 2.5\n", "give a whole number"),
    ("active:\n  cmdi_timing_delay: 0.5\n", "give a whole number"),
    ("sqli:\n  blind_time: 1.5\n", "give a whole number"),
    ("sqli:\n  timing_payload_trials: 2.5\n", "give a whole number"),
    ("crawler:\n  max_pages_default: 2.5\n", "give a whole number"),
    ("sqli:\n  error_signatures: oops\n", "expected a list"),
    ("sqli:\n  error_signatures: [1]\n", "expected a list"),
    ("http:\n  user_agent:\n", "expected a text"),
    ("- http\n", "expected settings"),
    ("", "expected settings"),
    ("http: [\n", "Cannot use the --config file"),
])
def test_a_wrong_config_file_stops_the_run(monkeypatch, capsys, config, text, why):
    sent = install(monkeypatch, _ok)
    assert run_cli([URL, "--checks", "sqli", "--config", config(text)]) == 2
    assert why in capsys.readouterr().out and sent == []


def test_a_missing_config_file_stops_the_run(monkeypatch, capsys):
    sent = install(monkeypatch, _ok)
    assert run_cli([URL, "--checks", "sqli", "--config", "/nope.yaml"]) == 2
    assert "Cannot use the --config file" in capsys.readouterr().out and sent == []


def test_the_file_is_used_and_a_flag_wins_over_it(monkeypatch, tmp_path, config):
    path = config("http:\n  user_agent: from-file\n")
    run = scan(monkeypatch, tmp_path, _ok, [URL, "--checks", "xss", "--config", path])
    assert {r.headers["User-Agent"] for r in run.sent} == {"from-file"}
    run = scan(monkeypatch, tmp_path, _ok, [URL, "--checks", "xss", "--config", path, "--user-agent", "from-flag"])
    assert {r.headers["User-Agent"] for r in run.sent} == {"from-flag"}
    # and it is gone in the next run
    run = scan(monkeypatch, tmp_path, _ok, [URL, "--checks", "xss"])
    assert not {r.headers["User-Agent"] for r in run.sent} & {"from-file", "from-flag"}


def _endless(req):
    """Every page links to the next one"""
    number = int(req.url.rpartition("/")[2] or 0)
    return 200, {}, f"<a href='/{number + 1}'>next</a>"


@pytest.mark.parametrize("extra,pages", [([], 3), (["-n", "5"], 5)])
def test_the_page_limit_of_the_file_is_used(monkeypatch, tmp_path, config, extra, pages):
    path = config("crawler:\n  max_pages_default: 3\n  rate_limit_default: 0\n")
    run = scan(monkeypatch, tmp_path, _endless,
               ["http://t.test/", "--use-crawler", "-m", "static", "--config", path, *extra])
    assert len(run.sent) == pages


@pytest.mark.parametrize("text,extra,headless", [
    ("", [], True), ("false", [], False), ("true", [], True), ("true", ["--no-headless"], False)])
def test_the_window_setting_of_the_file_is_used(monkeypatch, tmp_path, config, text, extra, headless):
    seen = []
    monkeypatch.setattr("fuzzbucket.runtime.browser.start_browser",
                        lambda ctx, headless=True, **k: seen.append(headless))
    monkeypatch.setattr("importlib.util.find_spec", lambda name: object())
    if text:
        extra = [*extra, "--config", config(f"crawler:\n  headless_default: {text}\n")]
    scan(monkeypatch, tmp_path, _ok, [URL, "--checks", "xss-dom", *extra])
    scan(monkeypatch, tmp_path, _ok, [URL, "--use-crawler", "-m", "dynamic", *extra])
    assert seen and set(seen) == {headless}


def test_the_defaults_are_a_valid_config_file(tmp_path):
    from pathlib import Path
    with engine.activate():
        cfg = utility.get_cfg()
        before = dict(cfg)
        config_file.load_config(cfg, Path(utility.__file__).parent.parent / "config" / "defaults.yaml")
        assert dict(cfg) == before


# --- blind command injection -----------------------------------------------------

class _Ping(BaseHTTPRequestHandler):
    """/ping hands host to a shell and never shows the output, /safe does not"""

    def log_message(self, *a):
        pass

    def do_GET(self):
        url = urlparse(self.path)
        host = parse_qs(url.query).get("host", [""])[0]
        # Only the sleep of the payload is run, never the payload itself
        delay = re.fullmatch(r"[;|&` $(]*sleep (\d+)[`)]*", host)
        if url.path == "/ping" and delay:
            subprocess.run(["sleep", delay[1]], check=False)
        self.send_response(200)
        self.send_header("Content-Length", "4")
        self.end_headers()
        self.wfile.write(b"done")


@pytest.fixture
def site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Ping)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


@pytest.mark.parametrize("page,code", [("/ping", 1), ("/safe", 0)])
def test_blind_command_injection_timing_can_be_switched_on(site, config, page, code):
    # The timeout is shorter than the sleep, as it is by default
    path = config("active:\n  cmdi_timing_enabled: true\n  cmdi_timing_delay: 1\nhttp:\n  timeout_get_seconds: 0.9\n")
    assert run_cli([f"{site}{page}?host=a", "--checks", "cmdi", "--config", path]) == code


def test_blind_command_injection_timing_is_off_by_default(site):
    assert run_cli([f"{site}/ping?host=a", "--checks", "cmdi"]) == 0
