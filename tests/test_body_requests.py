"""
    Requests with a body and a query string: every parameter is fuzzed in the
    request the operator gave, and a payload is sent the way it was meant.
"""
import json

import pytest

from fuzzbucket.core import targeting
from offline import form, query, scan, select

FORM = ["http://t.test/save?id=5", "--data", "note=hello"]
JSON = ["http://t.test/save?id=5", "--data", '{"note": "hello"}']


def _only_with_its_body(answer):
    """An app that knows nothing about a plain GET, or a POST without its body"""
    def app(req):
        body = req.body.decode() if isinstance(req.body, bytes) else req.body or ""
        if req.method != "POST" or "note" not in body:
            return 405, {}, "<p>POST a note here</p>"
        return answer(query(req).get("id", ""))
    return app


def _sql(value):
    rows = select(f"id={value}")
    return (500, {}, "You have an error in your SQL syntax") if rows is None else (200, {}, f"<p>{len(rows)}</p>")


@pytest.mark.parametrize("target", [FORM, JSON])
@pytest.mark.parametrize("check,answer,kind", [
    ("sqli", _sql, "sqli_potential"),
    ("xss", lambda v: (200, {}, f"<p>saved {v}</p>"), "xss_param"),
    ("traversal-params", lambda v: (200, {}, "root:x:0:0:root:/root:/bin/sh" if "etc/passwd" in v else "ok"), "param"),
])
def test_the_query_of_a_body_request_is_fuzzed_with_the_body(monkeypatch, tmp_path, target, check, answer, kind):
    run = scan(monkeypatch, tmp_path, _only_with_its_body(answer), [*target, "--checks", check])
    hits = [f for f in run.findings if f["type"] == kind and f["param"] == "id"]
    assert hits and {f["method"] for f in hits} == {"POST"}
    assert hits[0]["evidence"]["request"]["method"] == "POST"


@pytest.mark.parametrize("target", [FORM, JSON])
def test_a_check_that_cannot_test_the_query_says_so(monkeypatch, tmp_path, target):
    run = scan(monkeypatch, tmp_path, _only_with_its_body(_sql), [*target, "--checks", "sqli-blind"])
    assert run.code == 2 and any("id was not checked" in why for why in run.incomplete)


def test_p_keeps_the_query_out(monkeypatch, tmp_path):
    run = scan(monkeypatch, tmp_path, _only_with_its_body(_sql), [*FORM, "--checks", "sqli", "-p", "note"])
    assert {query(r).get("id") for r in run.sent if r.method == "POST"} == {"5"}


# --- anti-CSRF tokens ----------------------------------------------------------

def _token_page(req):
    return 200, {}, '<form method="post" action="/save"><input name="token" value="FRESH"><input name="q"></form>'


@pytest.mark.parametrize("argv", [
    ["http://t.test/save", "--data", "token=a1b2c3d4&q=x"],
    ["http://t.test/", "--use-crawler", "-m", "static"],
])
def test_an_active_payload_in_a_token_field_is_not_refreshed_away(monkeypatch, tmp_path, argv):
    run = scan(monkeypatch, tmp_path, _token_page, [*argv, "--checks", "redirect", "--fuzz-all-fields"])
    posts = [form(r) for r in run.sent if r.method == "POST"]

    def redirects(field, values):
        # Without the random end that tells two payloads apart
        return {p[field][:-8] for p in values if "redirect.example" in p.get(field, "")}

    in_q = redirects("q", posts)
    assert len(in_q) > 2 and redirects("token", posts) == in_q
    # The token still goes out fresh with every payload in another field
    assert {p["token"] for p in posts if "redirect.example" in p["q"]} == {"FRESH"}


# --- request files -------------------------------------------------------------

def test_every_cookie_line_of_a_request_file_is_kept():
    spec = targeting.parse_raw_request(
        "GET /p?id=1 HTTP/2\nHost: t.test\ncookie: session=abc\ncookie: security=low; lang=en\nCookie: a=1\n"
        "X-Forwarded-For: 10.0.0.1\nx-forwarded-for: 10.0.0.2\nContent-Type: text/a\nContent-Type: text/b\n\n")
    assert spec.cookies == {"session": "abc", "security": "low", "lang": "en", "a": "1"}
    assert spec.headers == {"X-Forwarded-For": "10.0.0.1, 10.0.0.2"}
    assert json.dumps(spec.query_values) == '{"id": "1"}'


@pytest.mark.parametrize("body", ["5", '"name"', "true", "[]", "{}"])
@pytest.mark.parametrize("checks", ["sqli", "cmdi"])
def test_a_json_body_without_a_key_is_reported(monkeypatch, tmp_path, body, checks):
    saved = tmp_path / "req.txt"
    saved.write_text(f"POST /api?a=1 HTTP/1.1\nHost: t.test\nContent-Type: application/json\n\n{body}")
    run = scan(monkeypatch, tmp_path, lambda req: (200, {}, "<p>ok</p>"), ["-r", str(saved), "--checks", checks])
    assert run.code == 2 and "the JSON body has no value to fuzz" in " ".join(run.incomplete)
    assert run.sent
