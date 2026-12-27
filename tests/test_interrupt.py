"""
    Ctrl-C ends the scan at once: nothing still queued is sent, and what was
    found so far is reported.
"""
import json
import os
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

SRC = str(Path(__file__).resolve().parent.parent / "src")


class _Slow(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.server.hits += 1
        time.sleep(0.1)
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        try:
            self.wfile.write(f"<p>{self.path}</p>".encode())
        except OSError:
            pass


@pytest.mark.skipif(os.name == "nt", reason="sends SIGINT")
def test_ctrl_c_stops_the_traffic_and_keeps_the_report(tmp_path):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Slow)
    srv.hits = 0
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        run = subprocess.Popen(
            [sys.executable, "-c", "from fuzzbucket.core.cli import main; main()",
             f"http://127.0.0.1:{srv.server_address[1]}/?a=1&b=2&c=3",
             "--checks", "traversal-params,sqli", "--out", str(tmp_path), "--no-banner", "--no-progress",
             "--max-rps", "0"],
            env={**os.environ, "PYTHONPATH": SRC}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        end = time.monotonic() + 20
        while srv.hits < 15 and time.monotonic() < end:
            time.sleep(0.02)
        run.send_signal(signal.SIGINT)
        at_interrupt = srv.hits
        out, _ = run.communicate(timeout=20)
        assert run.returncode == 130, out.decode()
        assert srv.hits - at_interrupt <= 20        # only what was in flight
        [report] = tmp_path.glob("*/findings.json")
        assert json.loads(report.read_text())["summary"]["interrupted"] is True
    finally:
        srv.shutdown()
        srv.server_close()
