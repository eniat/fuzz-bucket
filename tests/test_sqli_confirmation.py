"""
    What a SQLi finding has to survive before it is reported. The safe apps here
    (a word search, a filter that answers 200, a slow page) react to a payload
    without a database behind them, the vulnerable ones use a real one.
"""
import re

import pytest
import requests

from fuzzbucket.core import baseline, utility
from fuzzbucket.fuzzers import sql_iblind, sqli_verify
from offline import form, query, scan, select

URL = "http://127.0.0.1/s?id=1"
PAGE = "<html>" + "product text " * 60 + "{}</html>"


def _value(req):
    return query(req).get("id") or form(req).get("id") or ""


def _proven(run):
    return [f for f in run.findings if f["type"].startswith("sqli") and f["confidence"] != "tentative"]


# --- safe apps -----------------------------------------------------------------

DOCS = [f"doc {n} " + " ".join(str(n * k % 10) for k in range(1, 4)) for n in range(40)]


def _any_word(req):
    """A search that lists every document holding one of the words"""
    words = set(re.findall(r"\w+", _value(req)))
    hits = [d for d in DOCS if words & set(d.split())]
    return 200, {}, "<table>" + "".join(f"<tr><td>{d}</td><td>open</td></tr>" for d in hits) + "</table>"


def _all_words(req):
    words = set(re.findall(r"\d+", _value(req)))
    hits = [d for d in DOCS if words <= set(d.split())]
    return 200, {}, "<ul>" + "".join(f"<li>{d}</li>" for d in hits) + "</ul>"


def _filter(pattern):
    def app(req):
        # Answers 200, as many filters do, so the status gives nothing away
        return 200, {}, "<html>Request blocked</html>" if re.search(pattern, _value(req), re.I) else PAGE.format("")
    return app


SAFE = {
    "search-any-word": _any_word,
    "search-all-words": _all_words,
    "filter-1=1": _filter(r"1\s*=\s*1"),
    "filter-any-tautology": _filter(r"\bor\b.*="),
    "filter-quotes": _filter(r"['\"]"),
    "filter-keywords": _filter(r"union|select|sleep"),
    "filter-comments": _filter(r"--|#|/\*"),
}


@pytest.mark.parametrize("app", SAFE.values(), ids=SAFE)
@pytest.mark.parametrize("checks", ["sqli", "sqli-blind"])
def test_a_safe_app_is_not_reported(monkeypatch, tmp_path, app, checks):
    monkeypatch.setattr(utility, "is_blind_payload", lambda p: False)      # timing has its own tests
    run = scan(monkeypatch, tmp_path, app, [URL, "--checks", checks])
    assert _proven(run) == []


# --- vulnerable ones ------------------------------------------------------------

def _string_context(req):
    rows = select(f"name='{_value(req)}'")
    return 200, {}, "<table>" + "".join(f"<tr><td>{r}</td><td>x</td></tr>" for r in rows or []) + "</table>"


def _number_context(req):
    rows = select(f"id={_value(req)}")
    return 200, {}, "<ul>" + "".join(f"<li>{r}</li>" for r in rows or []) + "</ul>"


def _hidden_errors(req):
    # No rows shown and no error text, but a broken query empties the page
    rows = select(f"name='{_value(req)}'")
    return 200, {}, "<html>oops</html>" if rows is None else PAGE.format("")


@pytest.mark.parametrize("app,checks", [
    (_string_context, "sqli"), (_number_context, "sqli-blind"), (_hidden_errors, "sqli"),
], ids=["rows", "boolean", "hidden-errors"])
@pytest.mark.parametrize("post", [False, True], ids=["get", "post"])
def test_a_real_injection_is_still_proven(monkeypatch, tmp_path, app, checks, post):
    monkeypatch.setattr(utility, "is_blind_payload", lambda p: False)
    argv = ["http://127.0.0.1/s", "--data", "id=1"] if post else [URL]
    assert _proven(scan(monkeypatch, tmp_path, app, [*argv, "--checks", checks]))


@pytest.mark.parametrize("payload,true,false", [
    ("' AND (1=1)-- ", "' AND (5=7-2)-- ", "' AND (7=5-2)-- "),
    (" AND (2>3)-- ", " AND (5=7-2)-- ", " AND (7=5-2)-- "),
    ("' OR '1'='1", "' OR '1'<'2", "' OR '2'<'1"),
])
def test_both_conditions_are_made_of_the_same_characters(payload, true, false):
    assert (sqli_verify.reworded(payload, True), sqli_verify.reworded(payload, False)) == (true, false)
    assert sorted(true) == sorted(false)


def test_a_payload_without_a_comparison_has_no_reworded_form():
    assert sqli_verify.reworded("' UNION SELECT 1-- ", True) is None


# --- timing ----------------------------------------------------------------------

def _timed(monkeypatch, tmp_path, ms, url=URL):
    """Scan an app that says how long it took: ms(value, seconds asked to sleep)"""
    def app(req):
        value = _value(req)
        asked = re.search(r"(?:SLEEP\(|DELAY '0:0:)(\d+)", value, re.I)
        return 200, {"X-Ms": str(ms(value, int(asked.group(1)) if asked else 0))}, PAGE.format("")

    for module in (sql_iblind, baseline):
        monkeypatch.setattr(module, "net_elapsed_ms", lambda res: float(res.headers["X-Ms"]))
    run = scan(monkeypatch, tmp_path, app, [url, "--checks", "sqli-blind"])
    return [f for f in run.findings if f["indicator"] == "blind_sql_timing"], run


@pytest.mark.parametrize("page_ms", [40, 1300, 4000])
def test_a_delay_is_found_however_slow_the_page_is(monkeypatch, tmp_path, page_ms):
    # It had to be twice the baseline, so a page above a second never was
    found, _run = _timed(monkeypatch, tmp_path, lambda value, asked: page_ms + 1000 * asked)
    assert [f["param"] for f in found] == ["id"]


def test_a_page_slow_for_another_reason_is_not_timing_sqli(monkeypatch, tmp_path):
    # Slow on odd input, whatever the delay asked for
    found, run = _timed(monkeypatch, tmp_path, lambda value, asked: 1500 if "'" in value or "SLEEP" in value else 50)
    assert found == [] and run.code == 0


def test_a_page_that_got_slower_is_not_timing_sqli(monkeypatch, tmp_path):
    seen = []
    found, _run = _timed(monkeypatch, tmp_path, lambda value, asked: seen.append(1) or 40 * len(seen))
    assert found == []


@pytest.mark.parametrize("payload,off,more", [
    ("' OR SLEEP(1)-- ", "' OR SLEEP(0)-- ", "' OR SLEEP(3)-- "),
    ("'; WAITFOR DELAY '0:0:1'-- ", "'; WAITFOR DELAY '0:0:0'-- ", "'; WAITFOR DELAY '0:0:3'-- "),
    ("1;SELECT pg_sleep(2)", "1;SELECT pg_sleep(0)", "1;SELECT pg_sleep(6)"),
    ("BENCHMARK(5000,MD5(1))", "BENCHMARK(0,MD5(1))", "BENCHMARK(15000,MD5(1))"),
])
def test_scale_delay_only_changes_the_delay(payload, off, more):
    assert (utility.scale_delay(payload, 0), utility.scale_delay(payload, 3)) == (off, more)
    assert utility.scale_delay("' OR 1=1", 3) is None


# --- no baseline -----------------------------------------------------------------

@pytest.mark.parametrize("argv", [
    [URL, "--checks", "sqli"],
    [URL, "--checks", "sqli-blind"],
    ["http://127.0.0.1/s", "--data", '{"id": "1"}', "--checks", "sqli"],
    [URL, "--inject-header", "X-Id", "--checks", "sqli"],
], ids=["sqli", "blind", "json", "header"])
def test_a_page_that_never_answers_normally_is_not_clean(monkeypatch, tmp_path, argv):
    def app(req):
        body = req.body.decode() if isinstance(req.body, bytes) else req.body
        text = f"{req.url} {body} {req.headers.get('X-Id')}"
        if not re.search(r"%27|'|%22|SLEEP", text):
            raise requests.exceptions.ReadTimeout("slow")
        return 200, {}, "<html>ok</html>"
    run = scan(monkeypatch, tmp_path, app, argv)
    assert run.code == 2
    assert any("did not answer without a payload" in why for why in run.incomplete)


def test_a_cookie_hit_is_verified_the_way_it_was_sent(monkeypatch, tmp_path):
    # The app decodes cookies, so only the encoded form carries the ; and '
    from urllib.parse import unquote

    def app(req):
        value = re.search(r"theme=([^;]*)", req.headers.get("Cookie") or "")
        value = value.group(1) if value else "1"
        rows = select(f"name='{unquote(value)}'") if "%" in value else []
        return 200, {}, "<table>" + "".join(f"<tr><td>{r}</td><td>x</td></tr>" for r in rows or []) + "</table>"
    run = scan(monkeypatch, tmp_path, app, ["http://127.0.0.1/s", "--inject-cookie", "theme", "--checks", "sqli"])
    assert _proven(run)


# --- the parameter's own value ----------------------------------------------------

def _only_item_7(req):
    """WHERE id = <value> with the SQL errors hidden behind a bare 500, and no item 1"""
    import json
    body = json.loads(req.body) if "json" in (req.headers.get("Content-Type") or "") else {}
    cookie = re.search(r"item=([^;]*)", req.headers.get("Cookie") or "")
    value = str(_value(req) or body.get("id") or req.headers.get("X-Item") or (cookie and cookie[1]) or "")
    found = re.fullmatch(r"(\d+)(?:-(\d+))?", value)
    if not found:
        return 500, {}, "Something went wrong"
    return (200, {}, "Item 7") if int(found[1]) - int(found[2] or 0) == 7 else (404, {}, "No such item")


@pytest.mark.parametrize("argv", [
    ["http://127.0.0.1/s?id=7"],
    ["http://127.0.0.1/s", "--data", "id=7"],
    ["http://127.0.0.1/s", "--data", '{"id": 7}'],
    ["http://127.0.0.1/s?id=7", "--data", "x=1", "-p", "id"],
    ["http://127.0.0.1/s", "-H", "X-Item: 7", "--inject-header", "x-item"],
    ["http://127.0.0.1/s", "--cookie", "item=7", "--inject-cookie", "item"],
], ids=["query", "body", "json", "query-of-a-post", "header", "cookie"])
def test_a_hidden_error_is_verified_with_the_captured_value(monkeypatch, tmp_path, argv):
    run = scan(monkeypatch, tmp_path, _only_item_7, [*argv, "--checks", "sqli"])
    assert run.code == 1, run.findings
    assert [f["indicator"] for f in _proven(run)] == ["server_error (numeric context: '8-1' was evaluated like 7)"]


# --- each payload once -----------------------------------------------------------

@pytest.mark.parametrize("checks", ["sqli", "all"])
def test_a_targeted_get_sends_each_sqli_payload_once(monkeypatch, tmp_path, checks):
    words = tmp_path / "words.txt"
    words.write_text("1 marker-a\n1 marker-b\n")
    empty = tmp_path / "empty.txt"
    empty.write_text("plain\n")
    others = ["--xwordlist", str(empty), "--pwordlist", str(empty)] if checks == "all" else []
    run = scan(monkeypatch, tmp_path, lambda req: (200, {}, PAGE.format("")),
               [URL, "--checks", checks, "--swordlist", str(words), *others])
    values = [_value(req) for req in run.sent]
    assert [values.count(f"1 marker-{x}") for x in "ab"] == [1, 1]


def test_the_timing_baseline_never_submits_an_empty_form(monkeypatch, tmp_path):
    # It used to, to look for the submit buttons, and followed a redirect
    # that the payloads it is compared with do not follow
    def app(req):
        if req.method == "GET":
            return 200, {}, "<p>saved</p>"
        return 302, {"Location": "/saved"}, '<form><input name="id"><input type="submit" name="go" value="Send"></form>'

    run = scan(monkeypatch, tmp_path, app, ["http://127.0.0.1/s", "--data", "id=1", "--checks", "sqli-blind"])
    assert run.code == 0, run.incomplete
    assert [r.method for r in run.sent if r.method != "POST"] == []
    assert all("id=" in (r.body or "") for r in run.sent)
    # the button is still sent along
    assert sum("go=Send" in r.body for r in run.sent) == len(run.sent) - 1
