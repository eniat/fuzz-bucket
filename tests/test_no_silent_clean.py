"""
    Exit 0 means "ran as asked and found nothing". Runs that sent nothing, or
    skipped part of what was asked, exit 2 and say why.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import urlparse

import pytest

from fuzzbucket.core import controller
from fuzzbucket.core.cli import build_parser
from fuzzbucket.core.controller import orchestrate, plan
from fuzzbucket.runtime import runstate, throttle


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _handle(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        self.server.log.append((self.command, self.path, raw))
        page = self.server.pages.get(urlparse(self.path).path, "<p>ok</p>")
        code, body = page if isinstance(page, tuple) else (200, page)
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_DELETE = do_HEAD = _handle


@pytest.fixture
def app():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.url = f"http://127.0.0.1:{srv.server_address[1]}"
    srv.log, srv.pages = [], {}
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _run(argv):
    return controller.run(build_parser().parse_args(
        [*argv, "--no-banner", "--no-progress", "--no-color", "--max-rps", "0"]))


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
    (["{url}/api", "--data", '{"a": 1', "--checks", "sqli"], "does not parse"),
    (["{url}/item", "--checks", "sqli"], "no request was sent"),
    (["{url}/item?id=1", "--checks", "sqli", "-p", "idd"], "no such parameter"),
    (["{url}/login", "--data", "username=a&password=b", "--checks", "xss"], "safety denylist"),
    (["{url}/logout", "--use-crawler", "-m", "static", "--checks", "xss"], "safety denylist"),
    (["{url}/logout", "-m", "static"], "safety denylist"),
    (["{url}/item?id=FUZZ", "--checks", "cmdi"], "not supported with a FUZZ marker"),
    (["{url}/FUZZ", "--checks", "xss"], "need FUZZ in the query"),
])
def test_nothing_sent_is_never_clean(app, capsys, argv, why):
    code = _run([a.replace("{url}", app.url).replace("{host}", app.url[7:]) for a in argv])
    assert code == 2
    assert why in capsys.readouterr().out
    assert app.log == []


def test_partly_wrong_param_names_are_reported(app):
    assert _run([f"{app.url}/item?id=1", "--checks", "xss", "-p", "id,typo"]) == 2
    assert app.log      # id was still tested


def test_clean_run_still_exits_0(app):
    assert _run([f"{app.url}/item?id=1", "--checks", "xss,sqli"]) == 0


def test_start_page_outside_scope_is_not_fetched(app):
    assert _run([f"{app.url}/", "--use-crawler", "-m", "static", "--checks", "xss", "--scope", "/app"]) == 2
    assert app.log == []


def test_fuzz_marker_runs_every_check_that_supports_it(app):
    # xss returned early, so traversal-params next to it never ran
    assert _run([f"{app.url}/item?id=FUZZ", "--checks", "xss,traversal-params"]) == 0
    sent = " ".join(p for _m, p, _b in app.log)
    assert "XSSCanary" in sent and "etc%2Fpasswd" in sent


def test_mostly_failed_requests_are_a_problem(app, monkeypatch):
    def dispatch(args, app_ctx):
        throttle.stats().add_request(2)
        throttle.stats().add_error(12)
        return []
    monkeypatch.setattr(orchestrate, "_dispatch", dispatch)
    assert _run([f"{app.url}/item?id=1", "--checks", "xss"]) == 2


def test_rate_limited_requests_are_a_problem(app):
    app.pages["/item"] = (429, "slow down")
    assert _run([f"{app.url}/item?id=1", "--checks", "xss", "--retries", "0"]) == 2


def test_crashed_check_is_a_problem(app, monkeypatch):
    from fuzzbucket.fuzzers.xss_param import ParamXSSFuzzer
    monkeypatch.setattr(ParamXSSFuzzer, "run", lambda self, ctx=None: 1 / 0)
    assert _run([f"{app.url}/item?id=1", "--checks", "xss"]) == 2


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
    assert _run(["--openapi", _spec(tmp_path, "https://api.other.test", SEARCH), "--checks", "xss"]) == 2
    assert sent == []
    assert "api.other.test" in capsys.readouterr().out
    # named with --scope, it is the operator's choice
    _run(["--openapi", _spec(tmp_path, "https://api.other.test", SEARCH), "--checks", "xss",
          "--scope", "api.other.test"])
    assert sent and all(u.startswith("https://api.other.test/") for u in sent)


def test_relative_server_means_the_host_that_served_the_spec(app):
    app.pages["/v1/openapi.json"] = json.dumps({"openapi": "3.0.0", "servers": [{"url": "/api"}], "paths": SEARCH})
    assert _run(["--openapi", f"{app.url}/v1/openapi.json", "--checks", "xss"]) == 0
    assert [p for _m, p, _b in app.log if p.startswith("/api/search?q=")]


def test_relative_server_in_a_file_needs_a_base_url(app, tmp_path):
    spec = _spec(tmp_path, "/api", SEARCH)
    assert _run(["--openapi", spec, "--checks", "xss"]) == 2
    assert app.log == []
    assert _run(["--openapi", spec, "--base-url", app.url, "--checks", "xss"]) == 0


def test_skipped_operations_are_a_problem(app, tmp_path):
    paths = {**SEARCH, "/items": {"put": {"parameters": SEARCH["/search"]["get"]["parameters"]}}}
    spec = _spec(tmp_path, app.url, paths)
    assert _run(["--openapi", spec, "--checks", "xss", "--openapi-methods", "GET,PUT"]) == 2


def test_operations_without_parameters_send_nothing(app, tmp_path):
    spec = _spec(tmp_path, app.url, {"/ping": {"get": {}}})
    assert _run(["--openapi", spec, "--checks", "xss"]) == 2
