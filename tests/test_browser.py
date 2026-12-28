"""
    start_browser(): Chrome is always routed through the filtering proxy, and a
    browser that cannot start is reported (run exits 2) instead of skipped.
    Selenium's webdriver.Chrome is replaced by a fake, so no Chrome is needed.
"""
import builtins
import sys
from types import SimpleNamespace

import pytest

pytest.importorskip("selenium")

from selenium import webdriver  # noqa: E402

from fuzzbucket.core.scope import Scope  # noqa: E402
from fuzzbucket.runtime import browser, runstate  # noqa: E402


class _FakeChrome:
    instances = []

    def __init__(self, options=None, service=None):
        self.args = list(options.arguments)
        self.service = service
        self.cdp = []
        self.quit_called = False
        _FakeChrome.instances.append(self)

    def execute_cdp_cmd(self, cmd, params):
        self.cdp.append((cmd, params))

    def set_page_load_timeout(self, seconds):
        self.page_timeout = seconds

    def get_log(self, kind):
        return []

    def quit(self):
        self.quit_called = True


def _ctx(scope=None, **http):
    cfg = {"http": {"timeout_get_seconds": 3, "user_agent": "FuzzBucket/test", "verify_tls": True, **http}}
    return SimpleNamespace(scope=scope, cfg=cfg, util=SimpleNamespace(status=lambda m: None))


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    _FakeChrome.instances.clear()
    runstate.reset()
    monkeypatch.setattr(webdriver, "Chrome", _FakeChrome)
    monkeypatch.setattr(browser.shutil, "which", lambda name: None)
    yield
    runstate.reset()


def test_chrome_is_forced_through_the_filtering_proxy():
    b = browser.start_browser(_ctx(Scope()), headless=True)
    try:
        args = _FakeChrome.instances[0].args
        assert f"--proxy-server={b.proxy.address}" in args
        assert "--proxy-bypass-list=<-loopback>" in args   # loopback too
        assert "--headless=new" in args
        assert "--user-agent=FuzzBucket/test" in args
        assert "--ignore-certificate-errors" not in args
    finally:
        b.close()
    assert _FakeChrome.instances[0].quit_called


def test_denylist_is_also_blocked_inside_chrome():
    b = browser.start_browser(_ctx(Scope()))
    try:
        cdp = dict(_FakeChrome.instances[0].cdp)
        assert "Network.enable" in cdp
        urls = cdp["Network.setBlockedURLs"]["urls"]
        # Chrome minds the case here
        for word in ("logout", "Logout", "LogOut", "logOut", "LOGOUT", "Delete", "DELETE", "Sign-Out"):
            assert f"https://*/*{word}*" in urls
    finally:
        b.close()


def test_allow_only_lifts_its_own_word_inside_chrome():
    # One --allow used to switch the whole Chrome-side denylist off
    b = browser.start_browser(_ctx(Scope(allow=[r"/admin/delete"])))
    try:
        urls = dict(_FakeChrome.instances[0].cdp)["Network.setBlockedURLs"]["urls"]
        assert not [u for u in urls if "delete" in u.lower()]
        assert "https://*/*logout*" in urls
    finally:
        b.close()


def test_insecure_and_headful_flags():
    b = browser.start_browser(_ctx(None, verify_tls=False), headless=False)
    try:
        args = _FakeChrome.instances[0].args
        assert "--ignore-certificate-errors" in args
        assert "--headless=new" not in args
    finally:
        b.close()


def test_local_chromedriver_is_used_directly(monkeypatch):
    monkeypatch.setattr(browser.shutil, "which", lambda name: "/usr/bin/chromedriver")
    b = browser.start_browser(_ctx())
    try:
        svc = _FakeChrome.instances[0].service
        assert svc is not None and svc.path == "/usr/bin/chromedriver"
    finally:
        b.close()


def test_chrome_start_failure_is_a_problem_not_a_silent_skip(monkeypatch):
    def boom(**kw):
        raise RuntimeError("session not created: This version of ChromeDriver only supports 120\nmore")

    monkeypatch.setattr(webdriver, "Chrome", boom)
    said = []
    ctx = _ctx()
    monkeypatch.setattr(ctx.util, "status", said.append)
    assert browser.start_browser(ctx, purpose="DOM XSS") is None
    assert any("Chrome could not be started for DOM XSS" in p for p in runstate.problems())
    assert said and "only supports 120" in said[0] and "more" not in said[0]


def test_missing_selenium_is_reported(monkeypatch):
    real_import = builtins.__import__

    def no_selenium(name, *a, **kw):
        if name.startswith("selenium"):
            raise ImportError(name)
        return real_import(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", no_selenium)
    monkeypatch.delitem(sys.modules, "selenium.webdriver.chrome.options", raising=False)
    assert browser.start_browser(_ctx()) is None
    assert any("Selenium is not installed" in p for p in runstate.problems())
