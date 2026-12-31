"""
    A run on https never goes on over plain http by itself: the -H headers and
    the cookies would be sent in the clear.
"""
import pytest

from fuzzbucket.core.scope import Scope
from fuzzbucket.runtime import engine, runstate
from fuzzbucket.runtime.browser_proxy import BrowserProxy
from offline import path, scan

ARGS = ["https://t.test/", "-c", "-m", "static", "-H", "X-Api-Key: k", "--cookie", "sid=1"]


def _crawl(monkeypatch, tmp_path, first, *extra, others=None):
    def app(req):
        if req.url == "https://t.test/":
            return first
        return (others or {}).get(path(req), (200, {}, "<p>x</p>"))
    res = scan(monkeypatch, tmp_path, app, [*ARGS, *extra])
    return res, [r.url for r in res.sent]


def test_a_link_to_http_is_opened_over_https(monkeypatch, tmp_path):
    res, sent = _crawl(monkeypatch, tmp_path, (200, {}, "<a href='http://t.test/plain?x=1'>v</a>"))
    assert sent == ["https://t.test/", "https://t.test/plain?x=1"]
    assert res.incomplete == []


@pytest.mark.parametrize("target", ["http://t.test/plain", "http://t.test:8080/"])
def test_a_redirect_to_http_is_not_followed_and_said(monkeypatch, tmp_path, capsys, target):
    res, sent = _crawl(monkeypatch, tmp_path, (302, {"Location": target}, ""))
    assert sent == ["https://t.test/"]
    if target.endswith("plain"):
        assert res.code == 2 and "redirects to http" in capsys.readouterr().out


def test_a_redirect_from_http_to_https_is_still_followed(monkeypatch, tmp_path):
    def app(req):
        if req.url.startswith("http://"):
            return 301, {"Location": "https://t.test/"}, ""
        return 200, {}, "<a href='/a'>a</a>"
    res = scan(monkeypatch, tmp_path, app, ["http://t.test/", *ARGS[1:]])
    assert [r.url for r in res.sent] == ["http://t.test/", "https://t.test/", "https://t.test/a"]


@pytest.mark.parametrize("page", [
    "<script src='http://t.test/a.js'></script><script>fetch('http://t.test/api?id=1')</script>",
    "<base href='http://t.test/'><a href='b'>b</a><script src='a.js'></script><script>fetch('api?id=1')</script>",
], ids=["address", "base"])
def test_mining_stays_on_https(monkeypatch, tmp_path, page):
    _res, sent = _crawl(monkeypatch, tmp_path, (200, {}, page), "--mine", "--checks", "traversal-params",
                        others={"/a.js": (200, {}, "fetch('http://t.test/two?id=1')")})
    assert "https://t.test/a.js" in sent
    assert any(u.startswith("https://t.test/api?id=") for u in sent)
    assert any(u.startswith("https://t.test/two?id=") for u in sent)
    assert not [u for u in sent if u.startswith("http://")]


@pytest.mark.parametrize("https,allowed", [(True, False), (False, True)])
def test_the_browser_does_not_leave_https_for_http(https, allowed):
    # Inside HTTPS the proxy sees no redirect, only the request that follows it
    with engine.activate():
        scope = Scope()
        scope.target_host, scope.home_https = "t.test", https
        proxy = BrowserProxy(scope=scope)
        try:
            assert proxy._allowed("http://t.test/plain") is allowed
            assert proxy._allowed("https://t.test/")
        finally:
            proxy.close()
        assert bool(runstate.problems()) is not allowed


def test_a_run_tells_the_scope_that_its_target_is_https(monkeypatch, tmp_path):
    from fuzzbucket.crawler.static_crawler import StaticCrawler
    seen = []
    monkeypatch.setattr(StaticCrawler, "run", lambda self, *a: seen.append(self.ctx.scope.home_https) or ([], []))
    for scheme in ("https", "http"):
        scan(monkeypatch, tmp_path, lambda r: (200, {}, ""), [f"{scheme}://t.test/", *ARGS[1:]])
    assert seen == [True, False]
