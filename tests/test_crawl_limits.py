"""
    The crawler stops where it was told to, and leaves no browser behind.
"""
from types import SimpleNamespace

import pytest

from fuzzbucket.crawler.dynamic_crawler import DynamicCrawler
from fuzzbucket.runtime import engine, runstate
from offline import path, scan


def test_downloads_count_as_pages(monkeypatch, tmp_path):
    def endless(req):
        n = int(path(req).strip("/f") or 0)
        if n:
            return 200, {"Content-Type": "application/pdf"}, "%PDF"
        return 200, {}, "".join(f'<a href="/f{i}">{i}</a>' for i in range(1, 200))

    run = scan(monkeypatch, tmp_path, endless, ["http://t.test/", "--use-crawler", "-m", "static", "--max-pages", "10"])
    assert len(run.sent) == 10


def test_images_and_scripts_do_not_use_up_the_pages(monkeypatch, tmp_path):
    def app(req):
        if path(req) == "/":
            return 200, {}, ("".join(f'<img src="/i{i}.png"><script src="/s{i}.js?v=1"></script>' for i in range(20))
                             + '<a href="/a">a</a><a href="/b">b</a>')
        return 200, {}, "<p>page</p>"

    run = scan(monkeypatch, tmp_path, app, ["http://t.test/", "--use-crawler", "-m", "static", "--max-pages", "3"])
    assert [path(r) for r in run.sent] == ["/", "/a", "/b"]


@pytest.mark.parametrize("step", ["add_run_cookies", "login"])
def test_chrome_is_closed_when_the_crawl_fails_before_the_first_page(monkeypatch, step):
    pytest.importorskip("selenium")
    closed = []

    def broken(*args, **kwargs):
        raise RuntimeError("no page")

    browser = SimpleNamespace(driver=SimpleNamespace(), close=lambda: closed.append(True))
    monkeypatch.setattr("fuzzbucket.runtime.browser.start_browser", lambda *a, **k: browser)
    monkeypatch.setattr("fuzzbucket.crawler.dynamic_crawler.add_run_cookies",
                        broken if step == "add_run_cookies" else lambda *a: None)
    ctx = SimpleNamespace(auth=SimpleNamespace(selenium_login=broken), util=SimpleNamespace(status=lambda *a: None))
    with engine.activate():
        crawler = DynamicCrawler(ctx=ctx, auth=True, login_username="bob", login_password="pw")
        assert crawler.run("http://t.test/") == ([], [])
        assert closed and any("stopped early" in why for why in runstate.problems())
