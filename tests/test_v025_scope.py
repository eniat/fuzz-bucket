"""
    Regression tests for the 0.2.5 fixes to what may be touched: lookalike hosts,
    encoded paths, the authorisation prompt, the proxy check, --mine and the
    crawler's form submits.
"""
import json
import socket
from types import SimpleNamespace

import pytest

from fuzzbucket.core import openapi
from fuzzbucket.core.controller import discovery, gates, options, orchestrate
from fuzzbucket.core.scope import Scope
from fuzzbucket.runtime import engine, runstate


def _scope(target="", **kw):
    s = Scope(**kw)
    s.target_host = target
    return s


@pytest.mark.parametrize("host,local", [
    ("10.example.com", False), ("127.0.0.1.example.com", False), ("192.168.example.com", False),
    ("172.16.evil.example", False), ("169.254.169.254", False), ("metadata.google.internal", False),
    ("::ffff:10.0.0.1", True), ("fd00::1", True), ("2001:4860:4860::8888", False), ("127.0.0.2", True),
])
def test_lookalike_hosts_are_not_local(host, local):
    assert options.is_local_host(host) is local


@pytest.mark.parametrize("url,ok", [
    ("https://target.example/app", True), ("https://target.example:8443/app", True),
    ("https://target.example.evil.test/", False), ("https://evil.test/target.example/", False),
    ("https://nottarget.example/", False), ("https://target.example@evil.test/", False),
    ("https://evil.test\\@target.example/", False),
])
def test_a_host_pattern_matches_the_whole_host(url, ok):
    assert _scope("start.test", scope=[r"target\.example"]).allows_url(url) is ok


def test_a_wildcard_cannot_reach_into_the_path_for_the_host():
    s = _scope("start.test", scope=[r".*\.target\.example"])
    assert s.allows_url("https://api.target.example/a")
    assert not s.allows_url("https://evil.test/x.target.example")
    s = _scope("start.test", scope=[".*"])
    assert s.allows_url("https://start.test/a") and not s.allows_url("https://evil.test/a")


def test_a_path_pattern_only_counts_on_the_target():
    s = _scope("target.example", scope=["/api/"])
    assert s.allows_url("https://target.example/api/users")
    assert not s.allows_url("https://evil.test/api/users")
    assert not s.names_host("https://evil.test/api/users")


def test_part_of_the_target_host_is_enough_for_the_target():
    assert _scope("www.example.com", scope=[r"example\.com"]).allows_url("https://www.example.com/a")


@pytest.mark.parametrize("path", ["/%6cogout", "/%256cogout", "/user/%64elete", "/account?do=%64elete", "/p%61y"])
def test_percent_encoding_does_not_beat_the_denylist(path):
    assert not Scope().allows_url("http://t.test" + path)


def test_encoded_dot_segments_are_resolved_before_the_scope_check():
    s = _scope("t.test", scope=["/public"])
    assert s.allows_url("http://t.test/public/a")
    assert not s.allows_url("http://t.test/public/%2e%2e/admin")


def test_exclude_sees_the_decoded_path():
    assert not Scope(exclude=["/admin"]).allows_url("http://t.test/%61dmin")


def test_a_lookalike_of_this_machine_is_not_expected_in_a_spec():
    assert openapi.host_is_expected("http://127.0.0.1:5000/a")
    assert not openapi.host_is_expected("http://127.0.0.1.evil.test/a")


def _openapi_run(tmp_path, monkeypatch, answer):
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps({"openapi": "3.0.0", "servers": [{"url": "https://api.public.example"}], "paths": {
        "/s": {"get": {"parameters": [{"name": "q", "in": "query", "schema": {"type": "string"}}]}}}}))
    ran, asked = [], []
    monkeypatch.setattr(orchestrate, "run_targeted_spec", lambda c, a, s, *r, **k: ran.append(s.url) or [])
    monkeypatch.setattr(gates.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda text: asked.append(text) or answer)
    ctx = SimpleNamespace(util=SimpleNamespace(status=lambda *a: None),
                          scope=_scope(scope=[r"api\.public\.example"]))
    args = SimpleNamespace(openapi=str(spec), openapi_methods=None, base_url=None, start_url=str(spec),
                           param=None, yes=False, scope=[r"api\.public\.example"])
    with engine.activate():
        orchestrate.run_openapi(ctx, args, (None, None, None))
        return ran, asked, runstate.problems()


def test_a_public_server_in_a_spec_is_confirmed_first(tmp_path, monkeypatch):
    ran, asked, problems = _openapi_run(tmp_path, monkeypatch, "no")
    assert ran == [] and "api.public.example" in asked[0]
    assert any("authorisation" in p for p in problems)
    ran, _asked, _problems = _openapi_run(tmp_path, monkeypatch, "api.public.example")
    assert ran == ["https://api.public.example/s"]


def test_the_proxy_check_only_contacts_the_proxy(monkeypatch):
    dialled = []
    monkeypatch.setattr(socket, "create_connection",
                        lambda addr, **k: dialled.append(addr) or SimpleNamespace(close=lambda: None))
    ctx = SimpleNamespace(util=SimpleNamespace(status=lambda *a: None),
                          cfg={"http": {"proxy": "http://127.0.0.1:8080", "timeout_get_seconds": 1}})
    assert options.preflight_proxy(ctx, SimpleNamespace(start_url="http://target.test/logout"))
    assert dialled == [("127.0.0.1", 8080)]


def test_mining_does_not_fetch_a_root_outside_the_scope(monkeypatch):
    got = []
    session = SimpleNamespace(get=lambda url, **k: got.append(url) or SimpleNamespace(text="", url=url),
                              close=lambda: None)
    monkeypatch.setattr("fuzzbucket.runtime.throttle.build_session", lambda **k: session)
    ctx = SimpleNamespace(cfg={"http": {"timeout_get_seconds": 1}}, scope=_scope("t.test", scope=["/app"]),
                          util=SimpleNamespace(status=lambda *a: None))
    discovery.run_mining(ctx, SimpleNamespace(), [{"url": "http://t.test/app/a", "params": []}], "http://t.test/")
    assert got == ["http://t.test/app/a"]


def test_the_crawler_submits_a_form_once_with_the_selected_option():
    from bs4 import BeautifulSoup

    from fuzzbucket.crawler.static_crawler import StaticCrawler
    html = ("<form method=post action=/go><input name=q value=1><select name=c>"
            + "".join(f"<option value={n}{' selected' if n == 5 else ''}>{n}</option>" for n in range(1, 80))
            + "</select></form>")
    sent = []
    crawler = StaticCrawler.__new__(StaticCrawler)
    crawler.ctx = SimpleNamespace(scope=None, cfg={"http": {"crawl_post": 1}, "crawler": {}})
    crawler._request_scoped = lambda *a, **k: sent.append(k["data"]) or SimpleNamespace(status_code=500)
    crawler._submit_and_discover(BeautifulSoup(html, "html.parser").form, "http://t.test/go", "POST", ["q", "c"],
                                 "http://t.test/", "t.test", {}, {}, set(), [], set())
    assert sent == [{"q": "1", "c": "5"}]
