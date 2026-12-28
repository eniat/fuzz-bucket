"""
    DOM XSS in a real Chrome: the #fragment is tested in the same page load as
    the query, and a page that never finishes loading cannot stall the scan.
"""
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import urlparse

import pytest

pytest.importorskip("selenium")

from fuzzbucket.core import controller  # noqa: E402
from fuzzbucket.core.scope import Scope  # noqa: E402
from fuzzbucket.fuzzers.xss_dom import DomXSSFuzzer  # noqa: E402
from fuzzbucket.runtime import runstate, throttle  # noqa: E402

SINK = "<div id=o></div><script>o.innerHTML = decodeURIComponent({});</script>"
PAGES = {
    "/hash": SINK.format("location.hash.slice(1)"),
    "/query": SINK.format("location.search.slice(3)"),
    # Only ?page=search has the sink
    "/routed": "<div id=o></div><script>const p = new URLSearchParams(location.search);"
               "if (p.get('page') === 'search') o.innerHTML = p.get('q');</script>",
    "/safe": "<div id=o></div><script>o.textContent = decodeURIComponent(location.href);</script>",
    # reloads itself for ever, like window.location = '' does
    "/loop": "<script>window.location = '';</script>" + "<p>x</p>" * 50,
}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        data = PAGES.get(urlparse(self.path).path, "<p>home</p>").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    runstate.reset()
    throttle.configure({"rate": {}})
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def _scan(site, page, params=("q",), values=None, **http):
    ctx = controller.build_ctx(SimpleNamespace())
    ctx.scope = Scope()
    ctx.cfg["http"].update(http)
    found = DomXSSFuzzer(site + "/", ctx=ctx).run({"forms": [], "endpoints": [
        {"url": page, "params": list(params), "values": values or {}}]})
    if any("Chrome could not be started" in p for p in runstate.problems()):
        pytest.skip("Chrome is not available")
    return found


@pytest.mark.parametrize("page,param", [("/hash", "#fragment"), ("/query", "q")])
def test_the_part_of_the_url_that_fired_is_reported(site, page, param):
    assert {f.param for f in _scan(site, page)} == {param}


def test_a_sink_behind_a_routing_parameter_is_found(site):
    found = _scan(site, "/routed", params=["page", "q"], values={"page": "search"})
    assert {f.param for f in found} == {"q"}


def test_text_sink_is_not_dom_xss(site):
    assert _scan(site, "/safe") == []


def test_page_that_never_finishes_loading_is_given_up(site):
    # Chrome waits 5 minutes by default, once per payload
    start = time.monotonic()
    assert _scan(site, "/loop", timeout_page_seconds=1) == []
    assert time.monotonic() - start < 60
