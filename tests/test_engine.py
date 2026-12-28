"""
    All per-run mutable state lives on one Engine (runtime/engine.py), activated
    for the life of a scan. These tests pin the two things that used to go wrong
    with the old module globals: state leaking from one run into the next, and
    the config/stats being a process-wide singleton.
"""
from fuzzbucket.core.utility import get_cfg, reset_cfg
from fuzzbucket.runtime import engine, pacing, runstate, throttle


def test_each_activation_starts_clean():
    with engine.activate():
        throttle.configure({"rate": {"retries": 3}})
        pacing.stats().add("requests", 7)
        runstate.problem("ran out of scope")
        get_cfg()["http"]["timeout_get_seconds"] = 99
        assert pacing.stats().snapshot()["requests"] == 7
        assert runstate.problems() == ["ran out of scope"]

    with engine.activate():
        # A fresh engine: nothing from the previous run is visible
        assert pacing.stats().snapshot()["requests"] == 0
        assert runstate.problems() == []
        assert engine.settings()["retries"] == 0
        reset_cfg()
        assert get_cfg()["http"]["timeout_get_seconds"] != 99


def test_activation_restores_the_previous_engine():
    outer = engine.current()
    with engine.activate() as inner:
        assert engine.current() is inner
        assert inner is not outer
    assert engine.current() is outer


def test_config_proxy_follows_the_active_engine():
    # Modules bind `cfg = get_cfg()` once at import; the same object must read
    # whichever engine is active.
    cfg = get_cfg()
    with engine.activate():
        cfg["http"]["timeout_get_seconds"] = 11
        assert cfg["http"]["timeout_get_seconds"] == 11
    with engine.activate():
        reset_cfg()
        assert cfg["http"]["timeout_get_seconds"] != 11


def test_stats_and_limiter_are_the_engines_own():
    with engine.activate() as e:
        throttle.configure({"rate": {"max_rps": 4.0}})
        assert pacing.stats() is e.stats
        assert pacing.limiter() is e.limiter
        assert pacing.limiter().min_interval == 0.25
