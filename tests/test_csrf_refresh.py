"""
    A form guarded by a single-use anti-CSRF token. The crawl captures one
    token; without a refresh every payload after the first is rejected and the
    bug is missed. The fuzzer refetches a fresh token before each submit.
"""
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import parse_qs

import pytest

from fuzzbucket.core import controller
from fuzzbucket.core.utility import fresh_tokens_from_html, token_fields


def test_token_fields_matches_the_usual_names():
    names = ["q", "csrf_token", "authenticity_token", "__RequestVerificationToken",
             "nonce", "user", "_token", "viewstate", "password"]
    assert token_fields(names) == ["csrf_token", "authenticity_token",
                                   "__RequestVerificationToken", "nonce", "_token", "viewstate"]


def test_fresh_tokens_reads_the_current_value():
    html = "<form><input name='csrf_token' value='abc123'><input name='q'></form>"
    assert fresh_tokens_from_html(html, ["csrf_token", "missing"]) == {"csrf_token": "abc123"}


class _Guestbook(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body):
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _form(self):
        srv = self.server
        with srv.lock:
            srv.token = uuid.uuid4().hex   # a new single-use token every view
            srv.live.add(srv.token)
        return (f"<html><body><form method='post' action='/post'>"
                f"<input type='hidden' name='csrf' value='{srv.token}'>"
                f"<input name='msg'></form>{''.join(srv.entries)}</body></html>")

    def do_GET(self):
        self._send(self._form())

    def do_POST(self):
        srv = self.server
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        token = form.get("csrf", "")
        with srv.lock:
            ok = token in srv.live
            srv.live.discard(token)   # single use
        if not ok:
            self.send_response(403)
            self.end_headers()
            return
        # Vulnerable: the message is stored and reflected unescaped
        srv.entries.append(form.get("msg", ""))
        self._send(self._form())


@pytest.fixture
def guestbook():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Guestbook)
    srv.lock, srv.entries, srv.live, srv.token = threading.Lock(), [], set(), ""
    srv.url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _fuzz(url, tmp_path, refresh=True):
    words = tmp_path / "xss.txt"
    words.write_text("<script>alert(1)</script>\n<svg/onload=alert(2)>\n<img src=x onerror=alert(3)>\n")
    ctx = controller.build_ctx(SimpleNamespace())
    ctx.cfg.setdefault("csrf", {})["refresh"] = refresh
    fuzzer = ctx.fuzz.create("xss_form", base_url=url, wordlist_path=str(words),
                             token=f"XSSCanary-{uuid.uuid4().hex[:8]}", ctx=ctx)
    return fuzzer.run({"forms": [{"url": url, "method": "POST",
                                  "form_fields": ["msg", "csrf"],
                                  "values": {"csrf": "stale-token-from-crawl"}}]})


def test_single_use_token_is_refreshed_so_payloads_land(guestbook, tmp_path):
    from fuzzbucket.runtime import engine
    with engine.activate():
        found = _fuzz(f"{guestbook.url}/post", tmp_path, refresh=True)
    # Every message was accepted (403 would store nothing), so the stored
    # payloads are present and reflected
    assert len(guestbook.entries) >= 3
    assert found, "a reflected/stored XSS should be found once the token refreshes"


def test_without_refresh_the_stale_token_is_rejected(guestbook, tmp_path):
    from fuzzbucket.runtime import engine
    with engine.activate():
        _fuzz(f"{guestbook.url}/post", tmp_path, refresh=False)
    # The captured token is single-use and already spent, so nothing is stored
    assert guestbook.entries == []
