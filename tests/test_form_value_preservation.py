from types import SimpleNamespace

from fuzzbucket.crawler.both_crawler import BothCrawler


def test_both_crawler_merges_form_values_without_losing_original_fields():
    both = object.__new__(BothCrawler)
    both.ctx = None
    both.static = SimpleNamespace(run=lambda *_: ([], [{
        "url": "http://app.test/save", "method": "POST",
        "form_fields": ["csrf", "name"], "submit_fields": ["save"],
        "values": {"csrf": "token-123", "name": "Alice"},
    }]))
    both.dynamic = SimpleNamespace(run=lambda *_: ([], [{
        "url": "http://app.test/save", "method": "POST",
        "form_fields": ["name", "tenant"], "submit_fields": ["save"],
        "values": {"name": "Dynamic Alice", "tenant": "tenant-7"},
    }]))

    _endpoints, forms = both.run("http://app.test/")
    assert len(forms) == 1
    form = forms[0]
    assert form["form_fields"] == ["csrf", "name", "tenant"]
    assert form["submit_fields"] == ["save"]
    # First crawler's values are retained; second crawler fills missing values.
    assert "inactive" not in form["form_fields"]
    assert form["values"] == {
        "csrf": "token-123", "name": "Alice", "tenant": "tenant-7"
    }


def test_static_crawler_preserves_hidden_textarea_and_select_values():
    from types import SimpleNamespace

    from fuzzbucket.core import controller
    from fuzzbucket.core.scope import Scope
    from fuzzbucket.crawler.static_crawler import StaticCrawler

    html = """<html><body><form method='get' action='/search'>
      <input type='hidden' name='csrf' value='token-xyz'>
      <input type='text' name='query' value='original query'>
      <textarea name='description'>original description</textarea>
      <select name='region'><option value='uk'>UK</option><option value='au' selected>Australia</option></select>
      <input type='checkbox' name='active' value='yes' checked>
      <input type='checkbox' name='active' value='also-yes' checked>
      <input type='checkbox' name='inactive' value='no'>
      <input type='submit' name='submit' value='Search'>
      <button name='action' value='apply'>Apply</button>
    </form></body></html>"""
    ctx = controller.build_ctx(SimpleNamespace())
    ctx.scope = Scope()
    crawler = StaticCrawler(max_pages=1, rate_limit=0, ctx=ctx)

    class Response:
        status_code = 200
        url = "http://app.test/"
        text = html
        headers = {"Content-Type": "text/html"}

    class Session:
        def get(self, *args, **kwargs):
            return Response()

    crawler.session = Session()
    _endpoints, forms = crawler.run("http://app.test/")
    form = next(f for f in forms if f["url"] == "http://app.test/search")
    # An unchecked checkbox is still a fuzz target, sent with its own value
    assert "inactive" in form["form_fields"]
    assert form["values"] == {
        "csrf": "token-xyz", "query": "original query",
        "description": "original description", "region": "au", "active": ["yes", "also-yes"],
        "submit": "Search", "inactive": "no",
    }
    # A browser sends the one button that was clicked
    assert form["submit_fields"] == ["submit"] and "action" not in form["form_fields"]


def test_active_form_injection_keeps_unmodified_captured_values():
    from types import SimpleNamespace

    from fuzzbucket.core import controller
    from fuzzbucket.core.controller.active import _form_injection_points

    ctx = controller.build_ctx(SimpleNamespace())

    class Session:
        def __init__(self):
            self.calls = []

        def post(self, url, **kwargs):
            self.calls.append((url, kwargs))
            return SimpleNamespace(status_code=200)

    session = Session()
    forms = [{
        "url": "http://app.test/profile", "method": "POST",
        "form_fields": ["csrf", "display_name", "tenant", "save"],
        "submit_fields": ["save"],
        "values": {"csrf": "csrf-token", "display_name": "Alice", "tenant": "tenant-9", "save": "Update"},
    }]
    points = _form_injection_points(ctx, forms, session)
    point = next(p for p in points if p.param == "display_name")
    point.send("FUZZ")
    sent = session.calls[0][1]["data"]
    assert sent == {"csrf": "csrf-token", "display_name": "FUZZ", "tenant": "tenant-9", "save": "Update"}


def test_dynamic_crawler_preserves_form_values_without_selenium_install(monkeypatch):
    import sys
    import types
    from types import SimpleNamespace

    from fuzzbucket.core import controller
    from fuzzbucket.core.scope import Scope
    from fuzzbucket.crawler.dynamic_crawler import DynamicCrawler
    from fuzzbucket.runtime import browser as browser_mod

    class By:
        TAG_NAME = "tag name"
        CSS_SELECTOR = "css selector"
        XPATH = "xpath"

    selenium = types.ModuleType("selenium")
    webdriver = types.ModuleType("selenium.webdriver")
    common = types.ModuleType("selenium.webdriver.common")
    by = types.ModuleType("selenium.webdriver.common.by")
    by.By = By
    support = types.ModuleType("selenium.webdriver.support")
    expected = types.ModuleType("selenium.webdriver.support.expected_conditions")
    expected.presence_of_element_located = lambda _locator: (lambda _driver: True)
    ui = types.ModuleType("selenium.webdriver.support.ui")

    class Wait:
        def __init__(self, _driver, _timeout):
            pass

        def until(self, condition):
            return condition(None) if callable(condition) else True

    ui.WebDriverWait = Wait
    support.expected_conditions = expected
    support.ui = ui
    modules = {
        "selenium": selenium, "selenium.webdriver": webdriver,
        "selenium.webdriver.common": common, "selenium.webdriver.common.by": by,
        "selenium.webdriver.support": support,
        "selenium.webdriver.support.expected_conditions": expected,
        "selenium.webdriver.support.ui": ui,
    }
    monkeypatch.setitem(sys.modules, "selenium", selenium)
    for name, module in modules.items():
        monkeypatch.setitem(sys.modules, name, module)

    class Element:
        def __init__(self, attrs=None, children=None):
            self.attrs = attrs or {}
            self.children = children or {}
            self.text = ""

        def get_attribute(self, name):
            return self.attrs.get(name)

        def find_elements(self, _by, tag):
            return self.children.get(tag, [])

        def find_element(self, _by, _value):
            raise browser_mod.NoSuchElementException("not inside form")

        def click(self):
            pass

    controls = [
        Element({"name": "csrf", "type": "hidden", "value": "token-dyn"}),
        Element({"name": "display_name", "type": "text", "value": "Alice"}),
        Element({"name": "save", "type": "submit", "value": "Update"}),
    ]
    form = Element({"action": "http://app.test/profile", "method": "post"}, {"input": controls})

    class Driver:
        current_url = "http://app.test/"

        def get(self, url):
            self.current_url = url

        def find_element(self, _by, _value):
            raise browser_mod.NoSuchElementException("no menu")

        def find_elements(self, _by, tag):
            if tag == "a":
                return []
            if tag == "form":
                return [form]
            return []

        def get_cookies(self):
            return []

    class Browser:
        driver = Driver()

        def forget(self):
            pass

        def note_blocked(self, page):
            pass

        def close(self):
            pass

    monkeypatch.setattr(browser_mod, "start_browser", lambda *_a, **_k: Browser())
    ctx = controller.build_ctx(SimpleNamespace())
    ctx.scope = Scope()
    crawler = DynamicCrawler(max_pages=1, rate_limit=0, headless=True, ctx=ctx)
    _endpoints, forms = crawler.run("http://app.test/")
    found = next(f for f in forms if f["url"] == "http://app.test/profile")
    assert found["values"] == {"csrf": "token-dyn", "display_name": "Alice", "save": "Update"}


def test_static_crawler_keeps_unchecked_radio_and_disabled_fields_as_targets():
    from types import SimpleNamespace

    from fuzzbucket.core import controller
    from fuzzbucket.core.scope import Scope
    from fuzzbucket.crawler.static_crawler import StaticCrawler

    html = """<html><body><form method='get' action='/list'>
      <input type='radio' name='sort' value='asc'>
      <input type='radio' name='sort' value='desc'>
      <input type='text' name='page' value='2' disabled>
      <input type='file' name='upload'>
    </form></body></html>"""
    ctx = controller.build_ctx(SimpleNamespace())
    ctx.scope = Scope()
    crawler = StaticCrawler(max_pages=1, rate_limit=0, ctx=ctx)

    class Response:
        status_code = 200
        url = "http://app.test/"
        text = html
        headers = {"Content-Type": "text/html"}

    class Session:
        def get(self, *args, **kwargs):
            return Response()

    crawler.session = Session()
    _endpoints, forms = crawler.run("http://app.test/")
    form = next(f for f in forms if f["url"] == "http://app.test/list")
    assert form["form_fields"] == ["page", "sort"]
    # First radio's value stands in for the group; file inputs are never targets
    assert form["values"] == {"sort": "asc", "page": "2"}
