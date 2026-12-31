"""
    What the static crawler hands to the fuzzers and how often it asks: query
    values are kept, a form is submitted once, failed pages use up --max-pages.
"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import urlparse

import pytest

from fuzzbucket.core import controller
from fuzzbucket.core.controller.active import _crawl_injection_points
from fuzzbucket.core.scope import Scope
from fuzzbucket.crawler.both_crawler import BothCrawler
from fuzzbucket.crawler.static_crawler import StaticCrawler
from fuzzbucket.runtime import engine, runstate, sessions, throttle
from offline import install, path

SEARCH = "<form method='post' action='/find?site=3'><input type='hidden' name='csrf' value='{}'><input name='q'></form>"


class _Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _handle(self):
        srv, path = self.server, urlparse(self.path).path
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        srv.log.append((self.command, self.path))
        body, code = "<p>ok</p>", 200
        if path in ("/", "/a", "/b", "/c"):
            body = ("<a href='/a'>a</a><a href='/b'>b</a><a href='/c'>c</a><a href='/item?id=5&lang=en&debug='>i</a>"
                    + SEARCH.format(len(srv.log)))
        elif path.startswith("/gone"):
            n = int(path[5:] or 0)
            body, code = "", 404
            if n == 0:
                body, code = "".join(f"<a href='/gone{i}'>x</a>" for i in range(1, 60)), 200
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _handle


@pytest.fixture
def site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    srv.url, srv.log = f"http://127.0.0.1:{srv.server_address[1]}", []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    throttle.configure({"rate": {}})
    yield srv
    srv.shutdown()
    srv.server_close()


def _crawl(url, **kw):
    ctx = controller.build_ctx(SimpleNamespace())
    ctx.scope = Scope()
    return ctx, *StaticCrawler(ctx=ctx, rate_limit=0, **kw).run(url)


def test_query_values_reach_the_checks(site):
    ctx, endpoints, _forms = _crawl(site.url + "/")
    item = next(e for e in endpoints if e["url"] == "/item")
    assert item["params"] == ["debug", "id", "lang"]
    assert item["values"] == {"id": "5", "lang": "en", "debug": ""}

    site.log.clear()
    points = _crawl_injection_points(ctx, [item], sessions.build_session(), site.url)
    next(p for p in points if p.param == "id").send("X")
    assert site.log == [("GET", "/item?id=X&lang=en&debug=")]


def test_merged_crawl_keeps_the_values(monkeypatch):
    ctx = controller.build_ctx(SimpleNamespace())
    both = BothCrawler(ctx=ctx)
    both.static.run = lambda u, c=None: ([{"url": "/i", "method": "GET", "params": ["id"], "values": {"id": "5"}}], [])
    both.dynamic.run = lambda u, c=None: ([{"url": "/i", "method": "GET", "params": ["b"], "values": {"b": "2"}}], [])
    endpoints, _forms = both.run("http://t/")
    assert endpoints == [{"url": "/i", "method": "GET", "params": ["b", "id"], "values": {"id": "5", "b": "2"}}]


def test_same_form_on_every_page_is_submitted_once(site):
    _ctx, _endpoints, forms = _crawl(site.url + "/")
    assert [r for r in site.log if r[0] == "POST"] == [("POST", "/find?site=3")]
    # and the action's query string stays with it
    assert [f["url"] for f in forms if f["method"] == "POST"] == [f"{site.url}/find?site=3"]


def test_failed_pages_count_towards_max_pages(site):
    _crawl(site.url + "/gone", max_pages=5)
    assert len(site.log) == 5


@pytest.mark.parametrize("name,kept", [("format-type", True), ("song-id", True), ("mat-input-0", False)])
def test_ui_noise_is_a_prefix(name, kept):
    from fuzzbucket.core.utility import extract_identifier
    assert (extract_identifier({"name": name}) is not None) is kept


def test_active_checks_visit_each_page_a_parameter_routes_to(site):
    ctx = controller.build_ctx(SimpleNamespace())
    seen = [{"url": "/p", "method": "GET", "params": ["page", "q"], "values": {"page": page, "q": q}}
            for page, q in (("a", "1"), ("b", "1"), ("b", "2"))]
    points = _crawl_injection_points(ctx, seen, sessions.build_session(), site.url)
    for point in points:
        if point.param == "q":
            point.send("X")
    assert site.log == [("GET", "/p?page=a&q=X"), ("GET", "/p?page=b&q=X")]


@pytest.mark.parametrize("page,action,url", [
    ("https://t.test/a", "http://t.test/save", None),
    ("https://t.test/a", "https://t.test/save", "https://t.test/save"),
    ("https://t.test/a", "/save", "https://t.test/save"),
    ("http://t.test/a", "http://t.test/save", "http://t.test/save"),
])
def test_a_form_that_leaves_https_is_not_sent(page, action, url):
    with engine.activate():
        crawler = StaticCrawler(ctx=controller.build_ctx(SimpleNamespace()))
        assert crawler.form_address(action, "POST", page, "t.test") == url
        assert bool(runstate.problems()) == (url is None)


def _links_and_forms(monkeypatch, page):
    """Where a crawl of http://t.test/dir/ finds the link to view, and its forms"""
    sent = install(monkeypatch, lambda r: (200, {}, page if path(r) == "/dir/" else "<p>x</p>"))
    _ctx, _endpoints, forms = _crawl("http://t.test/dir/")
    return [path(r) for r in sent if path(r).endswith("view")], [f["url"] for f in forms]


@pytest.mark.parametrize("base,links,forms", [
    ("<base href='/app/'>", ["/app/view"], ["http://t.test/app/save", "http://t.test/dir/"]),
    ("<base target='_top'><base href='/app/'><base href='/no/'>", ["/app/view"],
     ["http://t.test/app/save", "http://t.test/dir/"]),
    ("<base href='http://other.test/'>", [], ["http://t.test/dir/"]),
    ("<base href='javascript:x'>", ["/dir/view"], ["http://t.test/dir/save", "http://t.test/dir/"]),
    ("<base href='http://[x'>", ["/dir/view"], ["http://t.test/dir/save", "http://t.test/dir/"]),
], ids=["path", "first with an address", "other host", "no address", "broken"])
def test_the_base_of_a_page_is_where_its_links_start(monkeypatch, base, links, forms):
    # A form without an action is still sent to the page itself
    found = _links_and_forms(monkeypatch, base + "<a href='view'>v</a><form method=post action=save><input name=q></form>"
                                                 "<form method=post><input name=r></form>")
    assert found == (links, forms)


@pytest.mark.parametrize("answers,params", [
    ({"/start": (200, {}, "<p>x</p>")}, {"/start": ["name"]}),
    ({"/start": (200, {"Content-Type": "application/json"}, "{}")}, {"/start": ["name"]}),
    ({"/start": (302, {"Location": "/home?tab=2"}, ""), "/home": (200, {}, "<p>x</p>")},
     {"/start": ["name"], "/home": ["tab"]}),
], ids=["page", "json", "redirect"])
def test_the_parameters_of_the_start_url_are_tested(monkeypatch, answers, params):
    # No page has to link to it
    install(monkeypatch, lambda r: answers[path(r)])
    _ctx, endpoints, _forms = _crawl("http://t.test/start?name=bob")
    assert {e["url"]: e["params"] for e in endpoints} == params
    assert endpoints[0]["values"] == {"name": "bob"}
