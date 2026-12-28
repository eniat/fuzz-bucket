"""
    DOM XSS must not carry a canary from one page to the next through
    localStorage/sessionStorage. A fake Chrome models one origin whose storage
    persists across page loads: /vuln runs the injected script, /safe only
    reflects it HTML-escaped (serialised the way Chrome does, quotes restored).
"""
import re
import threading
from types import SimpleNamespace
from urllib.parse import parse_qs, unquote, urlparse

import pytest

pytest.importorskip("selenium")

from selenium.common.exceptions import (  # noqa: E402
    UnexpectedAlertPresentException,
    WebDriverException,
)

from fuzzbucket.core import probes  # noqa: E402
from fuzzbucket.fuzzers import detection  # noqa: E402
from fuzzbucket.fuzzers.xss_dom import _STORAGE_PROOF_JS, DomXSSFuzzer  # noqa: E402
from fuzzbucket.runtime import browser, engine, runstate  # noqa: E402


class _FakeDriver:
    def __init__(self, store_raw_param=False):
        self.local, self.session = {}, {}      # persist across page loads (one origin)
        self.flag = ""                         # window.__XSS_CANARY__ for this load
        self.page_source = ""
        self.store_raw_param = store_raw_param

    def get(self, url):
        u = urlparse(url)
        value = unquote((parse_qs(u.query).get("q") or [""])[0]) or unquote(u.fragment or "")
        self.flag = ""
        if u.path.endswith("/vuln") and value:
            # the injected script runs
            m = re.search(r"__XSS_CANARY__\s*=\s*[\"']([^\"']+)", value)
            if m:
                self.flag = m.group(1)
            m = re.search(r"localStorage\.setItem\(\"x\",\"([^\"]+)\"\)", value)
            if m:
                self.local["x"] = m.group(1)
            m = re.search(r"sessionStorage\.setItem\(\"y\",\"([^\"]+)\"\)", value)
            if m:
                self.session["y"] = m.group(1)
        if u.path == "/remember" and value:
            # benign: the app saves the raw search term to storage, runs nothing
            self.local["last"] = value
        escaped = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        self.page_source = "<html><body>you said: %s</body></html>" % escaped

    def execute_script(self, script, *args):
        t = (args[0] if args else "").lower()
        if script == _STORAGE_PROOF_JS:
            return (self.local.get("x", "").lower() == t) or (self.session.get("y", "").lower() == t)
        if "x-canary" in script:                # probes.probe_dom
            ls = " ".join(self.local.values()).lower()
            ss = " ".join(self.session.values()).lower()
            return {"gflag": t in self.flag.lower(), "ls": t in ls, "ss": t in ss, "el": False}
        return None

    def add_cookie(self, c):
        pass


def _run(monkeypatch, paths, driver, **options):
    browser = SimpleNamespace(driver=driver, close=lambda: None, forget=lambda: None,
                              note_blocked=lambda page: None)
    monkeypatch.setattr("fuzzbucket.runtime.browser.start_browser", lambda *a, **k: browser)
    ctx = SimpleNamespace(
        prob=SimpleNamespace(probe_dom=probes.probe_dom),
        dete=SimpleNamespace(detect_xss=detection.detect_xss),
        util=SimpleNamespace(status=lambda *a, **k: None),
        auth=None,
    )
    fz = DomXSSFuzzer(base_url="http://bench.local/", ctx=ctx, **options)
    fz.cfg["xss"]["dom_delay_seconds"] = 0
    eps = [{"url": "http://bench.local" + p, "params": ["q"]} for p in paths]
    return fz.run({"endpoints": eps, "forms": []})


def test_storage_canary_does_not_leak_to_later_pages(monkeypatch):
    found = _run(monkeypatch, ["/vuln", "/safe"], _FakeDriver())
    pages = {urlparse(f.url).path for f in found}
    assert "/vuln" in pages
    assert "/safe" not in pages, f"stored canary leaked onto the safe page: {found}"


def test_each_test_gets_its_own_canary(monkeypatch):
    fz = DomXSSFuzzer(base_url="http://bench.local/", ctx=SimpleNamespace())
    fz.prepare({"endpoints": [{"url": "/a", "params": ["q"]}, {"url": "/b", "params": ["q"]}]})
    toks = [tok for c in fz.candidates for _label, tok in c[2]]
    assert len(toks) == len(set(toks))


def test_app_saving_raw_param_to_storage_is_not_dom_xss(monkeypatch):
    found = _run(monkeypatch, ["/remember"], _FakeDriver())
    assert not found, f"saving the raw parameter is not script execution: {found}"


def test_real_storage_write_still_confirmed(monkeypatch):
    found = _run(monkeypatch, ["/vuln"], _FakeDriver())
    assert found and all(urlparse(f.url).path == "/vuln" for f in found)


@pytest.mark.parametrize("indicator,tier", [("dom_global_flag", "confirmed"), ("dom_element_ctx", "firm")])
def test_dom_xss_is_confirmed_only_when_a_script_ran(monkeypatch, indicator, tier):
    monkeypatch.setattr(DomXSSFuzzer, "_fired", lambda self, driver, tok: indicator)
    found = _run(monkeypatch, ["/vuln"], _FakeDriver())
    assert found and {f.confidence for f in found} == {tier}


# --- pages that were not tested, and what the report shows ----------------------

class _DyingDriver(_FakeDriver):
    """Chrome that fails on some page loads, and may never come back"""
    def __init__(self, fails, dies=False):
        super().__init__()
        self.fails, self.dies, self.loads, self.dead = fails, dies, 0, False

    @property
    def current_url(self):
        if self.dead:
            raise WebDriverException("disconnected")
        return "http://bench.local/"

    def get(self, url):
        self.loads += 1
        if self.loads in self.fails or self.dead:
            self.dead = self.dies
            raise WebDriverException("unknown error")
        super().get(url)


@pytest.fixture
def problems():
    with engine.activate():
        yield runstate.problems


def test_chrome_dying_is_a_problem_and_ends_the_check(monkeypatch, problems):
    driver = _DyingDriver({4}, dies=True)
    _run(monkeypatch, ["/safe", "/other"], driver)
    assert driver.loads == 4
    assert any("Chrome stopped" in why and "not tested" in why for why in problems())


def test_an_open_dialog_is_not_a_dead_chrome():
    class Page:
        @property
        def current_url(self):
            raise UnexpectedAlertPresentException("alert open")

    assert browser.is_alive(Page())


def test_a_page_that_fails_to_load_is_a_problem_but_the_rest_is_tested(monkeypatch, problems):
    driver = _DyingDriver({2, 3})
    found = _run(monkeypatch, ["/safe", "/vuln"], driver)
    assert found and driver.loads > 10
    assert any(why.startswith("2 of ") for why in problems())


def test_bail_on_hit_goes_on_with_the_next_page(monkeypatch):
    found = _run(monkeypatch, ["/vuln", "/vuln?page=2", "/safe"], _FakeDriver(), bail_event=threading.Event())
    one = len(found)
    both = {urlparse(f.url).path for f in _run(monkeypatch, ["/vuln", "/sub/../vuln"], _FakeDriver(),
                                               bail_event=threading.Event())}
    assert one == 1 and both == {"/vuln", "/sub/../vuln"}


def test_dom_evidence_leaves_secrets_out(monkeypatch):
    class Page(_FakeDriver):
        def get(self, url):
            super().get(url)
            self.page_source += '<input type="hidden" name="csrf_token" value="s3cret-token">'

    found = _run(monkeypatch, ["/vuln?api_key=s3cret-key"], Page())
    assert found and "s3cret" not in str(found[0].evidence)
