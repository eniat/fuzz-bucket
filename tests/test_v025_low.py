"""
    Regression tests for the smaller 0.2.5 fixes: exit codes, terminal output,
    redirects, OpenAPI examples, browser cookies and tunnels, --resume errors.
"""
import io
import json
import logging
from types import SimpleNamespace

import pytest
import requests

from fuzzbucket.core import controller, openapi, report
from fuzzbucket.core.reporting import Finding
from fuzzbucket.fuzzers import xss_dom
from fuzzbucket.fuzzers.sql_iparam import ParamSQLFuzzer
from fuzzbucket.runtime import console, engine, runstate, throttle
from fuzzbucket.runtime.browser_proxy import BrowserProxy
from fuzzbucket.runtime.logging_setup import PlainFormatter
from fuzzbucket.runtime.resume import Resume
from test_no_silent_clean import _run, app  # noqa: F401


def test_dry_run_reports_malformed_json(app, capsys):  # noqa: F811
    assert _run([f"{app.url}/api", "--data", '{"a": 1', "--checks", "sqli", "--dry-run"]) == 2
    assert "does not parse" in capsys.readouterr().out


def test_control_characters_from_the_target_are_not_printed(capsys):
    evil = "http://t.test/\x1b]0;owned\x07\x1b[2J\r\x9b2Ka"
    out = io.StringIO()
    report.print_findings_table([Finding(type="path", url=evil, method="GET", param="p\x1b[2J\n", confidence="firm")],
                                stream=out)
    controller.build_ctx(SimpleNamespace()).util.status(f"[!] {evil} \x1b[31mred\x1b[0m")
    printed = capsys.readouterr().out
    for text in (out.getvalue(), printed):
        assert "http://t.test/" in text
        assert not any(c in text for c in ("\x1b]", "\x07", "\x1b[2J", "\r", "\x9b"))
    assert "\x1b[31mred\x1b[0m" in printed      # our own colours still work


def test_verbose_and_log_lines_are_filtered_too(monkeypatch):
    monkeypatch.setattr(console, "_VERBOSE", True)
    lines = []
    monkeypatch.setattr(console, "emit", lines.append)
    console.verbose("http://t.test/\x1b[2J\x1b[8mhidden")
    record = logging.LogRecord("x", logging.INFO, "f", 1, "http://t.test/\x1b[2J\x1b[8mhidden", None, None)
    lines.append(PlainFormatter().format(record))
    assert len(lines) == 2 and all("hidden" in line and "\x1b" not in line for line in lines)


def test_a_report_that_cannot_be_kept_is_exit_2(app, tmp_path, monkeypatch):  # noqa: F811
    taken = tmp_path / "file"
    taken.write_text("x")
    assert _run([f"{app.url}/item?id=1", "--checks", "ssti", "--out", str(taken)]) == 2
    assert app.log == []        # known before the scan, so nothing was sent

    monkeypatch.setattr(report, "write_reports", lambda *a, **k: 1 / 0)
    assert _run([f"{app.url}/item?id=1", "--checks", "ssti", "--out", str(tmp_path / "out")]) == 2


@pytest.mark.parametrize("src,dst,ok", [
    ("http://t.test/a", "http://t.test/b", True), ("http://t.test/a", "https://t.test/a", True),
    ("http://t.test:80/a", "http://t.test/b", True), ("https://t.test/a", "http://t.test/a", False),
    ("http://t.test/a", "http://t.test:8080/a", False), ("https://t.test/a", "https://t.test:9443/a", False),
    ("http://t.test/a", "http://u.test/a", False), ("http://t.test/a", "http://t.test:99999/", False),
])
def test_redirects_stay_on_the_same_service(src, dst, ok):
    assert throttle.scope_redirect_guard(None)(src, dst) is ok


def test_openapi_merges_all_of():
    spec = {"components": {"schemas": {"Base": {"type": "object", "properties": {"id": {"type": "integer"}}}}}}
    schema = {"allOf": [{"$ref": "#/components/schemas/Base"},
                        {"type": "object", "properties": {"name": {"type": "string"}}}],
              "properties": {"on": {"type": "boolean"}}}
    assert openapi._example_for(spec, schema) == {"id": 1, "name": "test", "on": True}
    assert openapi._example_for(spec, {"allOf": [{"type": "integer"}, {"description": "x"}]}) == 1


def test_openapi_uses_the_example_on_the_parameter():
    params = [{"name": "a", "in": "query", "example": "real", "schema": {"type": "string"}},
              {"name": "b", "in": "path", "examples": {"one": {"value": 42}}, "schema": {"type": "integer"}},
              {"name": "c", "in": "query", "schema": {"type": "string", "example": "own"}}]
    query, _headers, _cookies, path = openapi._collect_params({}, params)
    assert query == {"a": "real", "c": "own"} and path == {"b": 42}


@pytest.mark.parametrize("domain,host,expected", [
    ("localhost.local", "localhost", ""), ("127.0.0.1", "127.0.0.1", ""), ("", "t.test", ""),
    (".t.test", "www.t.test", "t.test"), ("t.test", "nott.test", None), ("other.test", "t.test", None),
])
def test_session_cookies_reach_the_browser(domain, host, expected):
    assert xss_dom._cookie_domain(domain, host) == expected


def test_a_sql_error_found_later_brings_its_own_payload():
    ctx = controller.build_ctx(SimpleNamespace())
    fuzzer = ParamSQLFuzzer(base_url="http://t.test/a", ctx=ctx, session=requests.Session())

    def answer(payload, status, text):
        res = SimpleNamespace(text=text, status_code=status, url="http://t.test/a")
        meta = {"base_text": "ok", "base_status": 200, "payload": payload, "method": "GET", "target": "id",
                "url": "http://t.test/a"}
        return fuzzer.analyze_response(res, meta)

    found = answer("first", 500, "oops")
    found.evidence = {"from": "first"}
    found = answer("second", 200, "you have an error in your sql syntax")
    assert (found.payload, found.status_code) == ("second", 200)
    assert "sql syntax" in found.response_snippet
    assert found.evidence is None       # captured again from this answer


@pytest.mark.parametrize("hostport,dialled", [("[::1]:8443", ("::1", 8443)), ("t.test:443", ("t.test", 443)),
                                              ("t.test:bad", None)])
def test_browser_tunnels_read_the_host_and_port(hostport, dialled, monkeypatch):
    dials, errors = [], []

    def dial(addr, **kw):
        dials.append(addr)
        raise OSError("offline")

    monkeypatch.setattr("socket.create_connection", dial)
    with engine.activate():
        throttle.configure({})
        BrowserProxy(scope=None)._connect(SimpleNamespace(path=hostport, command="CONNECT", headers={},
                                                          send_error=lambda code, *a: errors.append(code)))
    assert dials == ([dialled] if dialled else [])
    assert errors == [502 if dialled else 400]


def test_an_upstream_proxy_is_sent_the_host_that_was_checked(monkeypatch):
    sent = []

    class Upstream:
        def sendall(self, data):
            sent.append(data)
            raise OSError("offline")

    monkeypatch.setattr("socket.create_connection", lambda addr, **kw: Upstream())
    with engine.activate():
        throttle.configure({})
        monkeypatch.setitem(throttle._conf(), "proxies", {"https": "http://127.0.0.1:8080"})
        BrowserProxy(scope=None)._connect(SimpleNamespace(path="other.test@t.test:443/x", command="CONNECT", headers={},
                                                          send_error=lambda *a: None))
    assert sent == [b"CONNECT t.test:443 HTTP/1.1\r\nHost: t.test:443\r\n\r\n"]


def test_a_resume_file_that_cannot_be_used_stops_the_run(app, tmp_path, capsys):  # noqa: F811
    for bad in (tmp_path, tmp_path / "missing" / "state"):
        assert _run([f"{app.url}/item?id=1", "--checks", "ssti", "--resume", str(bad)]) == 2
        assert "Cannot use the --resume file" in capsys.readouterr().out
    assert app.log == []


def test_a_resume_file_that_stops_working_is_a_problem(tmp_path):
    with engine.activate():
        resume = Resume(str(tmp_path / "state"))
        resume.fh.close()
        resume.fh = SimpleNamespace(write=lambda text: (_ for _ in ()).throw(OSError("disk full")))
        resume.mark("a")
        assert any("--resume" in p for p in runstate.problems())


def test_a_404_lets_the_pace_recover(monkeypatch):
    def send(self, request, **kw):
        res = requests.Response()
        res.status_code, res.request, res.url, res._content = 404, request, request.url, b""
        return res

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    monkeypatch.setattr(throttle.time, "sleep", lambda s: None)
    with engine.activate():
        throttle.configure({})
        throttle.limiter().penalise("t.test", 8)
        before = dict(throttle.limiter().penalty)
        throttle.build_session().get("http://t.test/missing")
        assert throttle.limiter().penalty["t.test"] < before["t.test"]


def test_a_spec_with_all_of_still_loads(tmp_path):
    path = tmp_path / "s.json"
    path.write_text(json.dumps({"openapi": "3.0.0", "servers": [{"url": "http://t.test"}], "paths": {"/a": {"post": {
        "requestBody": {"content": {"application/json": {"schema": {"allOf": [
            {"properties": {"a": {"type": "string"}}}, {"properties": {"b": {"type": "string"}}}]}}}}}}}}))
    [(spec, _meta)] = openapi.specs_from_openapi(openapi.load_spec(str(path)), methods=("POST",))
    assert spec.json_body == {"a": "test", "b": "test"}
