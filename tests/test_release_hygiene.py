"""
    Release hygiene: one version source, a run() that leaves no config behind
    for the next run, and a dynamic crawl that never swallows its own errors.
"""
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import fuzzbucket
from fuzzbucket.core import controller, utility
from fuzzbucket.core.cli import build_parser
from fuzzbucket.runtime import runstate

if sys.version_info >= (3, 11):
    import tomllib
else:  # Python 3.10
    import tomli as tomllib

ROOT = Path(__file__).resolve().parent.parent


# --- single version source -------------------------------------------------

def test_pyproject_reads_version_from_package():
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert "version" not in meta["project"], "version must live only in fuzzbucket/__init__.py"
    assert "version" in meta["project"]["dynamic"]
    assert meta["tool"]["setuptools"]["dynamic"]["version"] == {"attr": "fuzzbucket.__version__"}


def test_cli_version_is_package_version(capsys):
    with pytest.raises(SystemExit):
        build_parser().parse_args(["--version"])
    assert capsys.readouterr().out.strip() == f"FuzzBucket {fuzzbucket.__version__}"


def test_changelog_has_no_release_newer_than_version():
    released = re.findall(r"^## \[(\d+\.\d+\.\d+)\]", (ROOT / "CHANGELOG.md").read_text(), re.M)
    assert released, "CHANGELOG has no released sections"
    newest = max(released, key=lambda v: tuple(map(int, v.split("."))))
    assert newest == fuzzbucket.__version__, (
        f"CHANGELOG's newest release is {newest} but __version__ is {fuzzbucket.__version__}")


# --- reentrant run() --------------------------------------------------------

def _run(tmp_path, argv):
    argv = list(argv) + ["--out", str(tmp_path / "out"), "--no-banner",
                         "--no-progress", "--no-color", "--retries", "0"]
    return controller.run(build_parser().parse_args(argv))


def test_second_run_does_not_inherit_first_runs_overrides(tmp_path):
    defaults = utility._load_defaults()
    # Nothing listens on port 1, so each run stops at the preflight, after
    # the overrides have been applied.
    _run(tmp_path, ["http://127.0.0.1:1/?id=1", "--checks", "sqli", "--timeout", "3",
                    "--insecure", "--user-agent", "first-run", "--fuzz-all-fields",
                    "--tamper", "randomcase"])
    cfg = utility.get_cfg()
    assert cfg["http"]["timeout_get_seconds"] == 3
    assert cfg["http"]["verify_tls"] is False
    assert cfg["fuzz"]["fuzz_all_fields"] is True
    assert "mutate" in cfg

    _run(tmp_path, ["http://127.0.0.1:1/?id=1", "--checks", "sqli"])
    cfg = utility.get_cfg()
    assert cfg["http"]["timeout_get_seconds"] == defaults["http"]["timeout_get_seconds"]
    assert cfg["http"]["verify_tls"] == defaults["http"].get("verify_tls", True)
    assert cfg["http"]["user_agent"] != "first-run"
    assert cfg["fuzz"].get("fuzz_all_fields") == defaults["fuzz"].get("fuzz_all_fields")
    assert "mutate" not in cfg


def test_reset_cfg_keeps_the_same_object():
    # Modules bind cfg = get_cfg() at import time; a reset must update that
    # object in place rather than hand out a new one.
    before = utility.get_cfg()
    before["http"]["timeout_get_seconds"] = 999
    after = utility.reset_cfg()
    assert after is before
    assert after["http"]["timeout_get_seconds"] != 999


def test_defaults_cache_is_never_mutated():
    utility.get_cfg()["http"]["timeout_get_seconds"] = 999
    try:
        assert utility._load_defaults()["http"]["timeout_get_seconds"] != 999
    finally:
        utility.reset_cfg()


# --- dynamic crawl errors ---------------------------------------------------

class _Browser:
    def __init__(self, exc):
        self.closed = False
        self.driver = SimpleNamespace(get=self._get, get_cookies=lambda: [])
        self._exc = exc

    def _get(self, url):
        raise self._exc

    def close(self):
        self.closed = True


def _crawler(monkeypatch, exc):
    pytest.importorskip("selenium")
    from fuzzbucket.crawler.dynamic_crawler import DynamicCrawler
    from fuzzbucket.runtime import browser as browser_mod

    fake = _Browser(exc)
    monkeypatch.setattr(browser_mod, "start_browser", lambda *a, **k: fake)
    ctx = controller.build_ctx(SimpleNamespace())
    return DynamicCrawler(max_pages=5, rate_limit=0, headless=True, ctx=ctx), fake


def test_dynamic_crawl_error_is_reported_not_swallowed(monkeypatch):
    runstate.reset()
    crawler, fake = _crawler(monkeypatch, RuntimeError("chrome went away"))
    endpoints, forms = crawler.run("http://127.0.0.1:1/")
    assert (endpoints, forms) == ([], [])
    assert fake.closed
    assert any("dynamic crawl stopped early" in p for p in runstate.problems())
    runstate.reset()


def test_ctrl_c_during_dynamic_crawl_propagates(monkeypatch):
    # A return inside finally used to eat KeyboardInterrupt here
    crawler, fake = _crawler(monkeypatch, KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        crawler.run("http://127.0.0.1:1/")
    assert fake.closed


# --- shared fuzzer login ------------------------------------------------------

def _fuzzer(ok=True):
    from fuzzbucket.fuzzers.sql_inj import InjSQLFuzzer
    calls, said = [], []
    ctx = controller.build_ctx(SimpleNamespace())
    ctx.auth = SimpleNamespace(http_login=lambda *a: calls.append(a) or ok)
    ctx.util = SimpleNamespace(status=said.append, load_wordlist=lambda p: [],
                               is_fuzzable_field=lambda f: True)
    return InjSQLFuzzer, ctx, calls, said


def test_use_login_logs_in_once_with_the_given_credentials():
    cls, ctx, calls, said = _fuzzer()
    f = cls("http://t/", auth=True, login_username="u", login_password="p",
            login_path="/login", ctx=ctx)
    assert (f.auth, f.login_username, f.login_path) == (True, "u", "/login")
    assert len(calls) == 1 and calls[0][1:] == ("http://t/", "u", "p", "/login")
    assert said == []


def test_use_login_reports_a_failed_login():
    cls, ctx, calls, said = _fuzzer(ok=False)
    cls("http://t/", auth=True, login_username="u", login_password="p", ctx=ctx)
    assert said == ["[!] HTTP login in SQLi Fuzzer failed"]


def test_use_login_skipped_without_credentials():
    cls, ctx, calls, _said = _fuzzer()
    cls("http://t/", auth=True, login_username="u", ctx=ctx)
    cls("http://t/", auth=False, login_username="u", login_password="p", ctx=ctx)
    assert calls == []
