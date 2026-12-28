"""
    The dynamic (Selenium) crawler, driven by a fake WebDriver over a small
    in-memory site: links, GET and POST forms, inputs outside any <form>,
    same-domain and scope limits, and the page cap.
"""
from types import SimpleNamespace

import pytest

pytest.importorskip("selenium")

from selenium.common.exceptions import NoSuchElementException  # noqa: E402
from selenium.webdriver.common.by import By  # noqa: E402

from fuzzbucket.core import controller  # noqa: E402
from fuzzbucket.core.scope import Scope  # noqa: E402
from fuzzbucket.crawler.dynamic_crawler import DynamicCrawler  # noqa: E402
from fuzzbucket.runtime import browser as browser_mod  # noqa: E402

ORIGIN = "http://app.test"

SITE = {
    "/": {
        "links": ["/search?q=a&page=1", "/about", "/logout", "https://other.example/x",
                  "javascript:void(0)", "mailto:a@b.c", "/about#team"],
        "forms": [{"action": "/search", "method": "get",
                   "inputs": [("input", "q", "text"), ("input", "go", "submit")]}],
        "free": [("input", "email", "text")],
    },
    "/about": {
        "links": ["/"],
        "forms": [{"action": "/contact", "method": "post",
                   "inputs": [("input", "name", "text"), ("textarea", "msg", None)]},
                  {"action": "https://other.example/collect", "method": "post",
                   "inputs": [("input", "x", "text")]}],
        "free": [],
    },
    "/search": {"links": [], "forms": [], "free": []},
}


class _El:
    def __init__(self, attrs=None, children=None, in_form=True):
        self.attrs = attrs or {}
        self.children = children or {}
        self.in_form = in_form

    def get_attribute(self, name):
        return self.attrs.get(name)

    def find_elements(self, by, tag):
        return self.children.get(tag, [])

    def find_element(self, by, value):
        if by == By.XPATH and value == "ancestor::form" and self.in_form:
            return _El()
        raise NoSuchElementException(value)

    def click(self):
        pass


class _Driver:
    def __init__(self):
        self.visited = []
        self.current_url = ORIGIN + "/"

    def get(self, url):
        self.visited.append(url)
        self.current_url = url

    def _page(self):
        from urllib.parse import urlparse
        return SITE.get(urlparse(self.current_url).path, {"links": [], "forms": [], "free": []})

    def find_element(self, by, value):
        if by == By.TAG_NAME and value == "body":
            return _El()
        raise NoSuchElementException(value)     # no burger menu on this site

    def find_elements(self, by, tag):
        page = self._page()
        if tag == "a":
            return [_El({"href": h if h.startswith(("http", "javascript", "mailto")) else ORIGIN + h})
                    for h in page["links"]]
        if tag == "form":
            out = []
            for f in page["forms"]:
                kids = {}
                for t, name, typ in f["inputs"]:
                    kids.setdefault(t, []).append(_El({"name": name, "type": typ}))
                action = f["action"] if f["action"].startswith("http") else ORIGIN + f["action"]
                out.append(_El({"action": action, "method": f["method"]}, kids))
            return out
        return [_El({"name": n, "type": typ}, in_form=False)
                for t, n, typ in page["free"] if t == tag]

    def get_cookies(self):
        return []


class _Browser:
    def __init__(self):
        self.driver = _Driver()
        self.closed = False

    def forget(self):
        pass

    def note_blocked(self, page):
        pass

    def close(self):
        self.closed = True


def _crawl(monkeypatch, max_pages=10):
    fake = _Browser()
    monkeypatch.setattr(browser_mod, "start_browser", lambda *a, **k: fake)
    ctx = controller.build_ctx(SimpleNamespace())
    ctx.scope = Scope()
    crawler = DynamicCrawler(max_pages=max_pages, rate_limit=0, headless=True, ctx=ctx)
    endpoints, forms = crawler.run(ORIGIN + "/")
    return endpoints, forms, fake


def test_crawl_finds_endpoints_with_params(monkeypatch):
    endpoints, _forms, fake = _crawl(monkeypatch)
    eps = {(e["url"], e["method"]): e["params"] for e in endpoints}
    assert eps[("/search", "GET")] == ["page", "q"]
    assert ("/about", "GET") in eps
    assert not any("#" in url for url, _m in eps)   # fragments are not routes
    assert fake.closed


def test_crawl_stays_on_domain_and_never_follows_logout(monkeypatch):
    endpoints, _forms, fake = _crawl(monkeypatch)
    assert not any("logout" in u for u in fake.driver.visited)
    assert not any("other.example" in u for u in fake.driver.visited)
    assert not any(e["url"].startswith(("javascript", "mailto")) for e in endpoints)


def test_crawl_collects_forms_submit_fields_and_free_inputs(monkeypatch):
    _endpoints, forms, _fake = _crawl(monkeypatch)
    by_key = {(f["url"], f["method"]): f for f in forms}
    search = by_key[(ORIGIN + "/search", "GET")]
    assert search["form_fields"] == ["go", "q"]
    assert search["submit_fields"] == ["go"]
    contact = by_key[(ORIGIN + "/contact", "POST")]
    assert contact["form_fields"] == ["msg", "name"]
    # inputs outside any <form> become a POST form on the page they sit on
    assert by_key[(ORIGIN + "/", "POST")]["form_fields"] == ["email"]
    # an off-site form action is dropped
    assert not any("other.example" in f["url"] for f in forms)


def test_crawl_respects_page_cap(monkeypatch):
    _endpoints, _forms, fake = _crawl(monkeypatch, max_pages=1)
    assert fake.driver.visited == [ORIGIN + "/"]


def test_dynamic_crawler_preserves_control_values(monkeypatch):
    fake = _Browser()
    monkeypatch.setattr(browser_mod, "start_browser", lambda *a, **k: fake)
    ctx = controller.build_ctx(SimpleNamespace())
    ctx.scope = Scope()

    class ValueDriver(_Driver):
        def find_elements(self, by, tag):
            if tag == "form":
                csrf = _El({"name": "csrf", "type": "hidden", "value": "csrf-abc"})
                name = _El({"name": "name", "type": "text", "value": "Alice"})
                return [_El({"action": ORIGIN + "/contact", "method": "post"},
                            {"input": [csrf, name]})]
            return super().find_elements(by, tag)

    fake.driver = ValueDriver()
    crawler = DynamicCrawler(max_pages=1, rate_limit=0, headless=True, ctx=ctx)
    _endpoints, forms = crawler.run(ORIGIN + "/")
    contact = next(f for f in forms if f["url"] == ORIGIN + "/contact")
    assert contact["values"] == {"csrf": "csrf-abc", "name": "Alice"}


def test_dynamic_crawler_keeps_unchecked_and_disabled_controls_as_targets(monkeypatch):
    fake = _Browser()
    monkeypatch.setattr(browser_mod, "start_browser", lambda *a, **k: fake)
    ctx = controller.build_ctx(SimpleNamespace())
    ctx.scope = Scope()

    class ValueDriver(_Driver):
        def find_elements(self, by, tag):
            if tag == "form":
                asc = _El({"name": "sort", "type": "radio", "value": "asc"})
                desc = _El({"name": "sort", "type": "radio", "value": "desc"})
                page = _El({"name": "page", "type": "text", "value": "2", "disabled": "true"})
                return [_El({"action": ORIGIN + "/list", "method": "get"},
                            {"input": [asc, desc, page]})]
            return super().find_elements(by, tag)

    fake.driver = ValueDriver()
    crawler = DynamicCrawler(max_pages=1, rate_limit=0, headless=True, ctx=ctx)
    _endpoints, forms = crawler.run(ORIGIN + "/")
    listing = next(f for f in forms if f["url"] == ORIGIN + "/list")
    assert listing["form_fields"] == ["page", "sort"]
    assert listing["values"] == {"sort": "asc", "page": "2"}
