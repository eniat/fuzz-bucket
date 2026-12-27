"""
    A small web app on a local port. app.pages maps a path to a page (or to
    (status, page)), app.log keeps the requests it was sent.
"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import pytest


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _handle(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        self.server.log.append((self.command, self.path, raw))
        page = self.server.pages.get(urlparse(self.path).path, "<p>ok</p>")
        code, body = page if isinstance(page, tuple) else (200, page)
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_DELETE = do_HEAD = _handle


@pytest.fixture
def app():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.url = f"http://127.0.0.1:{srv.server_address[1]}"
    srv.log, srv.pages = [], {}
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()
