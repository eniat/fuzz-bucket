"""
    A page that opens a dialog (often a payload stored earlier in the same run)
    is still tested, and does not pass for a Chrome that died. Real Chrome.
"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

pytest.importorskip("selenium")

from fuzzbucket.core import controller  # noqa: E402
from fuzzbucket.core.cli import build_parser  # noqa: E402
from fuzzbucket.runtime import runstate  # noqa: E402

PAGE = b"""<html><body><script>alert(1)</script>
<script>document.write(decodeURIComponent(location.search))</script>
<script>alert(2); setTimeout(() => alert(3), 50)</script></body></html>"""


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)


def test_a_page_with_dialogs_is_still_tested(tmp_path):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    words = tmp_path / "xss.txt"
    words.write_text("<img src=x onerror=alert(1)>\n<b>nothing</b>\n")
    try:
        code = controller.run(build_parser().parse_args(
            [f"http://127.0.0.1:{srv.server_address[1]}/?q=1", "--checks", "xss-dom", "--xwordlist", str(words),
             "--max-rps", "0", "--no-banner", "--no-progress", "--no-color"]))
    finally:
        srv.shutdown()
        srv.server_close()
    if any("Chrome could not be started" in p for p in runstate.problems()):
        pytest.skip("Chrome is not available")
    assert runstate.problems() == []
    assert code == 1
