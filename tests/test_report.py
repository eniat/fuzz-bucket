"""
    Tests for the reporting layer: confidence tiers, exit codes, the console
    table and the output folder.
"""
import io
import json
from types import SimpleNamespace

from fuzzbucket.core import report
from fuzzbucket.core.reporting import Finding


def _f(**kw):
    base = dict(type="xss_param", url="http://t/s", method="GET")
    base.update(kw)
    return Finding(**base)


def test_confidence_tiers():
    assert report.classify_confidence(_f(type="sqli_inj")) == "confirmed"
    assert report.classify_confidence(_f(type="sqli_potential")) == "firm"
    assert report.classify_confidence(_f(type="interesting_200")) == "tentative"


def test_exit_code_reflects_findings():
    assert report.exit_code([]) == 0
    assert report.exit_code([_f(type="interesting")]) == 0          # tentative only
    assert report.exit_code([_f(type="sqli_potential")]) == 1       # firm
    assert report.exit_code([_f(type="xss_dom")]) == 1              # confirmed


def test_table_hides_tentative_by_default():
    buf = io.StringIO()
    findings = [_f(type="xss_param", url="http://t/a"), _f(type="interesting", url="http://t/b")]
    report.print_findings_table(findings, show_tentative=False, stream=buf)
    out = buf.getvalue()
    assert "http://t/a" in out
    assert "http://t/b" not in out
    assert "tentative" in out.lower()  # summarised


def test_table_shows_tentative_when_asked():
    buf = io.StringIO()
    report.print_findings_table([_f(type="interesting", url="http://t/b")], show_tentative=True, stream=buf)
    assert "http://t/b" in buf.getvalue()


def test_write_reports_creates_files(tmp_path):
    findings = [_f(type="sqli_inj", param="id", payload="'", indicator="sql_error")]
    findings[0].confidence = report.classify_confidence(findings[0])
    folder = report.output_dir(tmp_path, "http://target.tld/app")
    report.write_reports(folder, "http://target.tld/app", findings, stats={"requests": 5})
    data = json.loads((folder / "findings.json").read_text())
    assert data["summary"]["findings"] == 1
    assert data["findings"][0]["confidence"] == "confirmed"
    assert (folder / "report.md").exists()
    assert "<html" in (folder / "report.html").read_text().lower()
    assert "target.tld" in folder.name


def test_build_curl_from_response():
    class _Req:
        method = "POST"
        url = "http://t/login"
        headers = {"Content-Type": "application/x-www-form-urlencoded", "Content-Length": "9"}
        body = "a=1&b=2"

    class _Resp:
        request = _Req()
        status_code = 200
        headers = {"Server": "x"}
        text = "ok"

    ev = report.build_evidence(_Resp())
    assert ev["request"]["method"] == "POST"
    assert ev["curl"].startswith("curl")
    assert "http://t/login" in ev["curl"]
    assert "Content-Length" not in ev["curl"]   # dropped from curl


def test_crawler_print_lists_endpoints_and_forms(capsys, tmp_path):
    from fuzzbucket.core.reporting import crawler_print
    eps = [{"method": "GET", "url": "/search", "params": ["q"]}]
    forms = [{"method": "POST", "url": "/contact", "form_fields": ["msg"]}]
    out_file = tmp_path / "sub" / "crawl.txt"
    crawler_print(eps, forms, output_to_file=True, filename=str(out_file))
    out = capsys.readouterr().out
    assert "1 endpoints discovered." in out and "GET /search (params: ['q'])" in out
    assert "POST /contact (fields: ['msg'])" in out
    assert "GET /search" in out_file.read_text()
    crawler_print([], [])
    out = capsys.readouterr().out
    assert "No endpoints discovered." in out and "No forms discovered." in out


def test_markdown_report_is_not_broken_by_payloads(tmp_path):
    f = _f(type="cmdi", param="a`b", payload="`id`\n# heading", indicator="<img src=x> [x](http://e)")
    report.write_reports(tmp_path, "http://t/", [f])
    lines = (tmp_path / "report.md").read_text().splitlines()
    assert "  - payload: ``  `id`\\n# heading ``".replace("``  `", "`` `") in lines
    assert not any(line.startswith("# heading") for line in lines)
    text = "\n".join(lines)
    assert "<img" not in text and "[x](http" not in text


def test_json_log_is_valid_json():
    import logging

    from fuzzbucket.runtime.logging_setup import JsonFormatter
    try:
        raise ValueError('bad "value"')
    except ValueError:
        import sys
        record = logging.LogRecord("fuzz", logging.WARNING, __file__, 1, 'got "%s"\nthen stopped', ("x",), sys.exc_info())
    entry = json.loads(JsonFormatter().format(record))
    assert entry["msg"] == 'got "x"\nthen stopped'
    assert "ValueError" in entry["exc"]


def test_replay_command_sends_a_body_that_starts_with_an_at_sign():
    # curl --data would read a file of that name instead
    req = SimpleNamespace(method="POST", url="http://t.test/a", headers={}, body="@note")
    assert "--data-raw @note" in report._curl(req)


def test_xss_is_only_confirmed_when_a_browser_ran_it():
    for kind in ("xss_param", "xss_form", "xss_stored"):
        assert report.classify_confidence(_f(type=kind)) == "firm"
    assert report.classify_confidence(_f(type="xss_dom")) == "confirmed"
    assert report.exit_code([_f(type="xss_param")]) == 1    # still a finding
