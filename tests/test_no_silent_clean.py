"""
    Exit 0 means "ran as asked and found nothing". Runs that sent nothing, or
    skipped part of what was asked, exit 2 and say why.
"""
import json
from types import SimpleNamespace

import pytest
import requests

from fuzzbucket.core import controller
from fuzzbucket.core.controller import orchestrate, plan
from fuzzbucket.runtime import pacing, runstate, throttle
from offline import query, run_cli, scan


@pytest.mark.parametrize("argv,why", [
    (["{host}/item?id=1", "--checks", "sqli"], "not a full URL"),
    (["{url}/item?id=1", "--checks", "sqil"], "unknown --checks"),
    (["{url}/item?id=1", "--checks", "xss,sqil"], "unknown --checks"),
    (["{url}/item?id=1", "--checks", "xss", "-H", "Authorization Bearer x"], "malformed --header"),
    (["{url}/item?id=1", "--checks", "xss", "--cookie", "sid"], "malformed --cookie"),
    (["{url}/item?id=1", "--checks", "xss", "--auth"], "--auth needs"),
    (["{url}/item?id=1", "--checks", "sqli", "--tamper", "space2coment"], "unknown --tamper"),
    (["{url}/item?id=1", "--oob-host", "oob.test", "--oob-classes", "ssfr"], "unknown --oob-classes"),
    (["{url}/", "--use-crawler", "--checks", "xss", "-p", "id"], "no effect with --use-crawler"),
    (["{url}/", "--use-crawler", "--checks", "sqli", "--inject-header", "X-Api"], "--inject-header: only for a targeted"),
    (["{url}/", "--use-crawler", "--checks", "sqli", "--inject-cookie", "sid"], "--inject-cookie: only for a targeted"),
    (["{url}/", "--use-crawler", "--checks", "sqli", "--data", "a=1", "-X", "PUT"], "--data, -X/--method: only for"),
    (["{url}/api", "--data", '{"a": 1', "--checks", "sqli"], "does not parse"),
    (["{url}/item", "--checks", "sqli"], "no request was sent"),
    (["{url}/item?id=1", "--checks", "sqli", "-p", "idd"], "no such parameter"),
    (["{url}/login", "--data", "username=a&password=b", "--checks", "xss"], "safety denylist"),
    (["{url}/logout", "--use-crawler", "-m", "static", "--checks", "xss"], "safety denylist"),
    (["{url}/logout", "-c", "-m", "static"], "safety denylist"),
    (["{url}/item?id=FUZZ", "--checks", "cmdi"], "not supported with a FUZZ marker"),
    (["{url}/FUZZ", "--checks", "xss"], "need FUZZ in the query"),
])
def test_nothing_sent_is_never_clean(app, capsys, argv, why):
    code = run_cli([a.replace("{url}", app.url).replace("{host}", app.url[7:]) for a in argv])
    assert code == 2
    assert why in capsys.readouterr().out
    assert app.log == []


def test_partly_wrong_param_names_are_reported(app):
    assert run_cli([f"{app.url}/item?id=1", "--checks", "xss", "-p", "id,typo"]) == 2
    assert app.log      # id was still tested


@pytest.mark.parametrize("extra", [
    ["--checks", "cmdi"],
    ["--checks", "sqli,redirect"],
    ["--checks", "traversal"],
    ["--checks", "sqli", "--oob-host", "oob.test"],
])
@pytest.mark.parametrize("flag", ["--inject-header", "--inject-cookie"])
def test_a_check_that_cannot_test_a_header_is_reported(app, capsys, flag, extra):
    # It was one line on the console and exit 0
    assert run_cli([f"{app.url}/item?id=1", flag, "X-Api", *extra]) == 2
    assert "cannot test --inject-header/--inject-cookie" in capsys.readouterr().out


def test_every_check_with_a_header_runs_what_applies(app, monkeypatch):
    monkeypatch.setattr("fuzzbucket.phases.dom.DomXSSPhase.run", lambda self, ctx: [])
    monkeypatch.setattr("fuzzbucket.fuzzers.sql_iblind.BlindSQLiFuzzer.run", lambda self, ctx: [])
    assert run_cli([f"{app.url}/item?id=1", "--inject-header", "X-Api", "--checks", "all"]) == 0


def test_clean_run_still_exits_0(app):
    assert run_cli([f"{app.url}/item?id=1", "--checks", "xss,sqli"]) == 0


def test_start_page_outside_scope_is_not_fetched(app):
    assert run_cli([f"{app.url}/", "--use-crawler", "-m", "static", "--checks", "xss", "--scope", "/app"]) == 2
    assert app.log == []


def test_fuzz_marker_runs_every_check_that_supports_it(app):
    # xss returned early, so traversal-params next to it never ran
    assert run_cli([f"{app.url}/item?id=FUZZ", "--checks", "xss,traversal-params"]) == 0
    sent = " ".join(p for _m, p, _b in app.log)
    assert "XSSCanary" in sent and "etc%2Fpasswd" in sent


def test_mostly_failed_requests_are_a_problem(app, monkeypatch):
    def dispatch(args, app_ctx):
        pacing.stats().add("requests", 2)
        pacing.stats().add("errors", 12)
        return []
    monkeypatch.setattr(orchestrate, "_dispatch", dispatch)
    assert run_cli([f"{app.url}/item?id=1", "--checks", "xss"]) == 2


def test_rate_limited_requests_are_a_problem(app):
    app.pages["/item"] = (429, "slow down")
    assert run_cli([f"{app.url}/item?id=1", "--checks", "xss", "--retries", "0"]) == 2


def test_crashed_check_is_a_problem(app, monkeypatch):
    from fuzzbucket.fuzzers.xss_param import ParamXSSFuzzer
    monkeypatch.setattr(ParamXSSFuzzer, "run", lambda self, ctx=None: 1 / 0)
    assert run_cli([f"{app.url}/item?id=1", "--checks", "xss"]) == 2


# --- crawler mode without Selenium -------------------------------------------

@pytest.mark.parametrize("installed,mode", [(True, "both"), (False, "static")])
def test_default_crawler_needs_no_browser(monkeypatch, installed, mode):
    monkeypatch.setattr(plan.importlib.util, "find_spec", lambda name: object() if installed else None)
    ctx = SimpleNamespace(util=SimpleNamespace(status=lambda m: None))
    assert plan.crawler_mode(ctx, SimpleNamespace(crawler_mode=None)) == mode
    assert plan.crawler_mode(ctx, SimpleNamespace(crawler_mode="dynamic")) == "dynamic"


def test_asked_for_dynamic_crawl_without_selenium_is_a_problem(monkeypatch):
    import builtins

    from fuzzbucket.crawler.dynamic_crawler import DynamicCrawler
    real = builtins.__import__

    def no_selenium(name, *a, **k):
        if name.startswith("selenium"):
            raise ImportError(name)
        return real(name, *a, **k)

    runstate.reset()
    crawler = DynamicCrawler(ctx=controller.build_ctx(SimpleNamespace()))
    monkeypatch.setattr(builtins, "__import__", no_selenium)
    assert crawler.run("http://127.0.0.1:9/") == ([], [])
    assert any("Selenium is not installed" in p for p in runstate.problems())


# --- OpenAPI ------------------------------------------------------------------

def _spec(tmp_path, server, paths):
    path = tmp_path / "spec.json"
    path.write_text(json.dumps({"openapi": "3.0.0", "servers": [{"url": server}] if server else [], "paths": paths}))
    return str(path)


SEARCH = {"/search": {"get": {"parameters": [{"name": "q", "in": "query", "schema": {"type": "string"}}]}}}


def test_spec_cannot_pick_a_host_nobody_named(app, tmp_path, monkeypatch, capsys):
    sent = []
    monkeypatch.setattr(throttle.ThrottledHTTPAdapter, "send", lambda self, r, **k: sent.append(r.url) or 1 / 0)
    assert run_cli(["--openapi", _spec(tmp_path, "https://api.other.test", SEARCH), "--checks", "xss"]) == 2
    assert sent == []
    assert "api.other.test" in capsys.readouterr().out
    # named with --scope, it is the operator's choice
    run_cli(["--openapi", _spec(tmp_path, "https://api.other.test", SEARCH), "--checks", "xss",
          "--scope", "api.other.test"])
    assert sent and all(u.startswith("https://api.other.test/") for u in sent)


def test_relative_server_means_the_host_that_served_the_spec(app):
    app.pages["/v1/openapi.json"] = json.dumps({"openapi": "3.0.0", "servers": [{"url": "/api"}], "paths": SEARCH})
    assert run_cli(["--openapi", f"{app.url}/v1/openapi.json", "--checks", "xss"]) == 0
    assert [p for _m, p, _b in app.log if p.startswith("/api/search?q=")]


def test_relative_server_in_a_file_needs_a_base_url(app, tmp_path):
    spec = _spec(tmp_path, "/api", SEARCH)
    assert run_cli(["--openapi", spec, "--checks", "xss"]) == 2
    assert app.log == []
    assert run_cli(["--openapi", spec, "--base-url", app.url, "--checks", "xss"]) == 0


def test_skipped_operations_are_a_problem(app, tmp_path):
    paths = {**SEARCH, "/items": {"put": {"parameters": SEARCH["/search"]["get"]["parameters"]}}}
    spec = _spec(tmp_path, app.url, paths)
    assert run_cli(["--openapi", spec, "--checks", "xss", "--openapi-methods", "GET,PUT"]) == 2


def test_operations_without_parameters_send_nothing(app, tmp_path):
    spec = _spec(tmp_path, app.url, {"/ping": {"get": {}}})
    assert run_cli(["--openapi", spec, "--checks", "xss"]) == 2


# --- requests that got no answer ---------------------------------------------------

def _drops(when, error=requests.exceptions.ReadTimeout):
    """An app that answers, but not to the requests when() picks."""
    def app(req):
        if when(req):
            raise error("lost")
        return 200, {}, f"<html>{query(req).get('id', '')}</html>"
    return app


@pytest.mark.parametrize("check,part", [("xss", "<svg"), ("sqli", "UNION"), ("cmdi", "&& echo"),
                                        ("traversal-params", "....")])
def test_a_lost_payload_is_not_clean(monkeypatch, tmp_path, check, part):
    # Only when most requests failed was it a problem
    run = scan(monkeypatch, tmp_path, _drops(lambda req: part in query(req).get("id", "")),
               ["http://t.test/item?id=1", "--checks", check])
    assert run.code == 2
    assert any("got no answer" in why and "GET http://t.test/item" in why for why in run.incomplete)


def test_a_get_that_times_out_once_is_sent_again(monkeypatch, tmp_path):
    seen = set()

    def first_time(req):
        new = "script" in req.url and req.url not in seen and len(seen) < 2
        seen.update([req.url] if new else [])
        return new
    run = scan(monkeypatch, tmp_path, _drops(first_time), ["http://t.test/item?id=1", "--checks", "xss"])
    assert len(seen) == 2 and not run.incomplete


def test_a_page_that_keeps_timing_out_is_not_sent_everything_twice(monkeypatch, tmp_path):
    def payload(req):
        return "root" in req.url or "etc" in req.url or "win" in req.url
    run = scan(monkeypatch, tmp_path, _drops(payload), ["http://t.test/item?id=1", "--checks", "traversal-params",
                                                        "--max-workers", "1"])
    lost = [r.url for r in run.sent if payload(r)]
    assert run.code == 2 and len(lost) - len(set(lost)) <= 3


def test_a_post_that_times_out_is_not_sent_again(monkeypatch, tmp_path):
    run = scan(monkeypatch, tmp_path, _drops(lambda req: "script" in (req.body or "")),
               ["http://t.test/item", "--data", "id=1", "--checks", "sqli"])
    assert run.code == 0


def test_a_payload_that_fits_in_no_header_is_not_a_lost_request(monkeypatch, tmp_path):
    words = tmp_path / "w.txt"
    words.write_text(" ' OR 1=1\n'\n")
    run = scan(monkeypatch, tmp_path, _drops(lambda req: False),
               ["http://t.test/item?id=1", "--inject-header", "X-Id", "--checks", "sqli", "--swordlist", str(words)])
    assert run.code == 0


def test_the_request_limit_is_not_reported_as_lost_requests(monkeypatch, tmp_path):
    run = scan(monkeypatch, tmp_path, _drops(lambda req: False),
               ["http://t.test/item?id=1", "--checks", "sqli", "--max-requests", "5"])
    assert run.code == 2 and not any("got no answer" in why for why in run.incomplete)


@pytest.mark.parametrize("argv,pages", [
    (["http://t.test/files/FUZZ", "--checks", "traversal"], 3),     # and the directories above it
    (["--openapi", "{spec}", "--base-url", "http://t.test", "--checks", "sqli"], 1),
], ids=["path", "openapi"])
def test_a_page_that_hangs_is_not_asked_twice_for_every_payload(monkeypatch, tmp_path, argv, pages):
    # The payload is part of the path here, and each one counted as a page
    def app(req):
        if "etc" in req.url:
            raise requests.exceptions.ReadTimeout()
        return 200, {}, "<p>ok</p>"

    spec, words = tmp_path / "spec.json", tmp_path / "words.txt"
    spec.write_text(json.dumps({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {
        "/files/{name}": {"get": {"parameters": [{"name": "name", "in": "path", "required": True,
                                                  "schema": {"type": "string"}}], "responses": {}}}}}))
    words.write_text("".join(f"..%2fetc%2f{n}\n" for n in range(20)))
    run = scan(monkeypatch, tmp_path, app,
               [*(a.replace("{spec}", str(spec)) for a in argv), "-w", str(words), "--max-workers", "1"])
    lost = [r.url for r in run.sent if "etc" in r.url]
    assert run.code == 2 and len(set(lost)) == 20 * pages
    assert len(lost) - len(set(lost)) == throttle._SECOND_TRIES * pages
