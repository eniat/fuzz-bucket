"""
    A public target needs one confirmation that it is in scope before any live
    traffic. Loopback/private/lab hosts are taken as authorised; --yes skips the
    prompt; with no terminal and no --yes the run refuses instead of hanging.
"""
from types import SimpleNamespace

import pytest

from fuzzbucket.core.controller import gates
from fuzzbucket.core.controller.options import (
    hosts_needing_authorisation,
    is_local_host,
)
from fuzzbucket.core.run_options import Options
from fuzzbucket.runtime import budget, engine, runstate


@pytest.mark.parametrize("host,local", [
    ("127.0.0.1", True), ("localhost", True), ("::1", True), ("10.0.0.5", True),
    ("192.168.1.9", True), ("172.16.4.2", True), ("172.31.0.1", True), ("dvwa.local", True),
    ("app.test", True), ("172.32.0.1", False), ("example.com", False),
    ("203.0.113.9", False), ("api.target.tld", False),
])
def test_is_local_host(host, local):
    assert is_local_host(host) is local


def test_only_public_hosts_need_confirming():
    assert hosts_needing_authorisation(Options(
        start_url="http://127.0.0.1:8080/a", base_url=None, openapi=None)) == []
    assert hosts_needing_authorisation(Options(
        start_url="https://shop.example.com/a?x=1", base_url=None, openapi=None)) == ["shop.example.com"]
    # target plus a spec on another public host, de-duplicated and ordered
    assert hosts_needing_authorisation(Options(
        start_url="https://a.example/x", base_url=None,
        openapi="https://docs.example/openapi.json")) == ["a.example", "docs.example"]


def _ctx():
    out = []
    return SimpleNamespace(util=SimpleNamespace(status=out.append)), out


def _args(**kw):
    base = dict(start_url="https://shop.example.com/?id=1", base_url=None, openapi=None, yes=False)
    base.update(kw)
    return Options(**base)


def test_local_target_never_prompts():
    ctx, _out = _ctx()
    with engine.activate():
        assert gates.confirm_authorisation(ctx, _args(start_url="http://127.0.0.1/?id=1")) is True


def test_yes_flag_authorises_a_public_target():
    ctx, _out = _ctx()
    with engine.activate():
        assert gates.confirm_authorisation(ctx, _args(yes=True)) is True


def test_no_terminal_refuses_and_is_a_problem(monkeypatch):
    monkeypatch.setattr(gates.sys.stdin, "isatty", lambda: False)
    ctx, out = _ctx()
    with engine.activate():
        assert gates.confirm_authorisation(ctx, _args()) is False
        assert any("authorisation for shop.example.com" in p for p in runstate.problems())
    assert any("--yes" in line for line in out)


def test_typing_the_host_confirms(monkeypatch):
    monkeypatch.setattr(gates.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *a: "shop.example.com")
    ctx, _out = _ctx()
    with engine.activate():
        assert gates.confirm_authorisation(ctx, _args()) is True


def test_wrong_answer_aborts(monkeypatch):
    monkeypatch.setattr(gates.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *a: "no")
    ctx, _out = _ctx()
    with engine.activate():
        assert gates.confirm_authorisation(ctx, _args()) is False


@pytest.mark.parametrize("typed,ok", [
    (["a.example", "docs.example"], True), (["a.example", "no"], False), (["a.example", "a.example"], False),
    (["no"], False)])
def test_every_public_host_is_confirmed(monkeypatch, typed, ok):
    # The first one stood in for all of them
    answers, asked = iter(typed), []
    monkeypatch.setattr(gates.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda text: asked.append(text) or next(answers))
    ctx, _out = _ctx()
    with engine.activate():
        assert gates.confirm_hosts(ctx, _args(), ["a.example", "docs.example"]) is ok
        assert bool(runstate.problems()) is not ok
    assert len(asked) == len(typed)
    assert "a.example" in asked[0] and all("docs.example" in text for text in asked[1:])


def test_waiting_at_the_prompt_does_not_use_up_max_time(monkeypatch):
    now = [100.0]

    def slow_answer(_text):
        now[0] += 60
        return "shop.example.com"

    monkeypatch.setattr(budget.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(gates.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", slow_answer)
    ctx, _out = _ctx()
    with engine.activate():
        budget.set_budget(max_seconds=30)
        now[0] += 10
        assert gates.confirm_authorisation(ctx, _args())
        assert budget.take_budget() is None
        now[0] += 20        # 30 seconds without the prompt
        assert "--max-time" in budget.take_budget()
