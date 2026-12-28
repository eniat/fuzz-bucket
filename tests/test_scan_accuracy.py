"""
    Accuracy of a whole scan: XSS attributed to one field, a failed probe
    surfaced, boolean blind using the captured value, content SQLi not hidden by
    a reflected payload, and escaped reflections never reported.
"""

import pytest

from offline import form, path, query, scan, select

# --- 7: one field at a time, attributed to the field that reflected ----------

def _two_field_app(req):
    body = form(req) if req.method == "POST" else query(req)
    # Only 'comment' is reflected, and unescaped, so only it is vulnerable
    return 200, {}, f"<html><body><div>{body.get('comment', '')}</div></body></html>"


@pytest.mark.parametrize("method,checks", [("POST", "xss"), ("GET", "xss")])
def test_xss_is_attributed_to_the_one_reflecting_field(monkeypatch, tmp_path, method, checks):
    run = scan(monkeypatch, tmp_path, _two_field_app,
               ["http://t.test/post", "--data", "comment=x&name=y", "-X", method, "--checks", checks])
    assert {f["param"] for f in run.findings if f["type"].startswith("xss")} == {"comment"}
    # No single request carried the payload in both fields at once
    for r in run.sent:
        fields = form(r) if r.method == "POST" else query(r)
        marked = [k for k, v in fields.items() if "<" in v]  # payload requests only, not the probe
        assert len(marked) <= 1, fields


# --- 10: a failed reflection probe is reported, not read as "not reflective" --

def _probe_fails_app(req):
    data = form(req) if req.method == "POST" else query(req)
    if "xssprobe" in req.url or any("xssprobe" in v for v in data.values()):
        raise __import__("requests").exceptions.ConnectionError("dropped")
    return 200, {}, "<div>ok</div>"


@pytest.mark.parametrize("argv", [
    ["http://t.test/p", "--data", "comment=x", "-X", "POST"],   # form probe
    ["http://t.test/p?q=1"],                                    # param probe
])
def test_a_failed_reflection_probe_is_reported(monkeypatch, tmp_path, argv):
    run = scan(monkeypatch, tmp_path, _probe_fails_app, [*argv, "--checks", "xss", "--retries", "0"])
    assert run.code == 2
    assert any("reflection probe" in why for why in run.incomplete), run.incomplete


# --- 8: the CSRF refresh must not overwrite a payload in a token-named field --

def _csrf_app(req):
    # Every GET (baseline + token refresh) hands out a fresh token
    page = '<form method="post" action="/post"><input name="token" value="FRESH"><input name="q"></form>'
    body = form(req) if req.method == "POST" else {}
    return 200, {}, page + f"<div>{body.get('q', '')} {body.get('token', '')}</div>"


def test_csrf_refresh_keeps_a_payload_injected_into_a_token_field(monkeypatch, tmp_path):
    run = scan(monkeypatch, tmp_path, _csrf_app,
               ["http://t.test/post", "--data", "token=STALE&q=x", "-X", "POST",
                "--checks", "xss", "--fuzz-all-fields"])
    posts = [form(r) for r in run.sent if r.method == "POST"]
    # The payload reached the token field at least once (it was not refreshed away)
    assert any("<" in p.get("token", "") for p in posts), "payload in token field was overwritten"
    # And an ordinary carried token value was still refreshed to the live one
    assert any(p.get("token") == "FRESH" for p in posts)


# --- 12: a reflected escaped payload must not hide a content SQLi -------------

def test_content_sqli_is_found_even_when_the_escaped_payload_is_reflected():
    from html import escape

    from fuzzbucket.fuzzers import detection
    payload = "1' OR '1'='1"
    base = "<table><tr><td>one</td></tr></table>"
    hit = f"<p>searched for {escape(payload, quote=True)}</p><table>" + "<tr><td>r</td></tr>" * 6 + "</table>"
    assert detection.detect_sqli_diff(base, hit, payload=payload) is True


def test_a_page_that_only_echoes_the_escaped_payload_is_not_content_sqli():
    from html import escape

    from fuzzbucket.fuzzers import detection
    payload = "<marker>" * 60
    base = "<p>hello</p>"
    hit = f"<p>hello</p><p>{escape(payload, quote=True)}</p>"
    assert detection.detect_sqli_diff(base, hit, payload=payload) is False


# --- 11: boolean blind confirmed by structure, not English keywords ----------

def _blind_rows_app(req):
    """A numeric-context SQLi: a true condition returns rows, a false one none.

    No success/failure wording at all, so only a structural/size difference
    reveals it."""
    v = query(req).get("id") or form(req).get("id") or ""
    body = "".join(f"<li>{name}</li>" for name in select(f"id={v}") or [])
    return 200, {}, f"<html><body><ul>{body}</ul></body></html>"


def test_boolean_blind_found_without_english_keywords(monkeypatch, tmp_path):
    run = scan(monkeypatch, tmp_path, _blind_rows_app, ["http://t.test/user?id=1", "--checks", "sqli-blind"])
    hits = [f for f in run.findings if f["type"] == "sqli_blind" and "boolean" in (f["indicator"] or "")
            and f["param"] == "id"]
    assert hits, run.findings


# --- 7 (stored): a stored hit is attributed to the field that caused it ------

def _guestbook_app():
    from html import escape as _esc

    store = {"msg": [], "name": []}

    def app(req):
        if req.method == "POST":
            f = form(req)
            for k in ("msg", "name"):
                if k in f:
                    store[k].append(f[k])
            return 200, {}, "thanks"
        # msg is reflected raw (vulnerable), name is escaped (safe)
        body = "".join(f"<p>{m}</p>" for m in store["msg"]) + "".join(f"<i>{_esc(n)}</i>" for n in store["name"])
        return 200, {}, f"<html><body>{body}</body></html>"
    return app


def test_stored_xss_attributed_to_the_vulnerable_field_only(monkeypatch, tmp_path):
    run = scan(monkeypatch, tmp_path, _guestbook_app(), ["http://t.test/g", "--data", "msg=a&name=b",
                                                         "--checks", "xss-stored"])
    assert {f["param"] for f in run.findings if f["type"] == "xss_stored"} == {"msg"}


# --- 11 (regressions): a blocked condition is not a confirmed SQLi, and a -----
#     repeated field value does not go out as the text of a Python list -------

def test_boolean_blind_not_confirmed_when_a_filter_blocks_one_condition(monkeypatch, tmp_path):
    def app(req):
        v = query(req).get("id", "") or form(req).get("id", "")
        return (403, {}, "blocked by waf") if "1=1" in v else (200, {}, "<p>item page</p>")
    run = scan(monkeypatch, tmp_path, app, ["http://t.test/u?id=1", "--checks", "sqli-blind"])
    assert not [f for f in run.findings if f["type"] == "sqli_blind" and f["confidence"] != "tentative"], run.findings


def test_boolean_blind_handles_a_repeated_field_value(monkeypatch, tmp_path):
    run = scan(monkeypatch, tmp_path, lambda r: (200, {}, "<p>x</p>"),
               ["http://t.test/u", "--data", "tag=a&tag=b", "--checks", "sqli-blind"])
    for r in run.sent:
        for v in (form(r) if r.method == "POST" else query(r)).values():
            assert "['" not in v, v


# --- 13: a 5xx-only signal is firm only when a SQL-specific check agrees ------

def test_server_error_is_firm_only_with_sql_specific_evidence(monkeypatch, tmp_path):
    import re as _re

    def app(req):
        # A non-SQL parser: any quote or paren 500s, letters are fine. Not SQL,
        # so it must not be reported firm.
        v = query(req).get("id", "") or form(req).get("id", "")
        return (500, {}, "error") if _re.search(r"['\"()]", v) else (200, {}, "<p>ok</p>")
    run = scan(monkeypatch, tmp_path, app, ["http://t.test/i?id=1", "--checks", "sqli"])
    firm = [f for f in run.findings if "sqli" in f["type"] and f["confidence"] in ("firm", "confirmed")]
    assert not firm, run.findings


# --- 8: the refresh never overwrites the field being fuzzed ------------------

def test_csrf_skip_keeps_the_fuzzed_field_but_refreshes_the_others(monkeypatch, tmp_path):
    from fuzzbucket.runtime import engine, sessions
    from offline import install
    with engine.activate():
        sent = install(monkeypatch, lambda r: (200, {}, '<input name="csrf" value="FRESH">'))
        s = sessions.build_session()
        s.post("http://t.test/x", data={"csrf": "payload9", "q": "a"}, csrf_skip=["csrf"])
        s.post("http://t.test/x", data={"csrf": "STALE", "q": "a"})
    posts = [form(r) for r in sent if r.method == "POST"]
    assert posts[0]["csrf"] == "payload9"   # the fuzzed field is left alone
    assert posts[-1]["csrf"] == "FRESH"     # an ordinary stale token is still refreshed


def test_a_token_named_field_is_actually_fuzzed(monkeypatch, tmp_path):
    wl = tmp_path / "s.txt"
    wl.write_text("99999\n")   # a bare-numeric payload the shape heuristic alone would refresh away

    def app(req):
        return 200, {}, '<form method="post" action="/f"><input name="csrf" value="FRESH"><input name="q"></form>'
    run = scan(monkeypatch, tmp_path, app, ["http://t.test/f", "--data", "csrf=STALE&q=1", "-X", "POST",
                                            "--checks", "sqli", "--swordlist", str(wl), "--fuzz-all-fields"])
    assert any(form(r).get("csrf") == "99999" for r in run.sent if r.method == "POST"), "payload never reached csrf"


# --- 9: a parameter is fuzzed with each distinct routing value ---------------

def test_a_param_is_fuzzed_with_each_distinct_routing_value(monkeypatch, tmp_path):
    def app(req):
        if path(req) == "/":
            return 200, {}, '<a href="/v?page=a&q=1">a</a><a href="/v?page=b&q=1">b</a>'
        d = query(req)
        # q is only reflected (vulnerable) when page=b, which the crawler used
        # to drop in favour of the first value it saw (page=a)
        return 200, {}, f"<div>{d.get('q', '') if d.get('page') == 'b' else 'home'}</div>"
    run = scan(monkeypatch, tmp_path, app, ["http://t.test/", "--use-crawler", "-m", "static", "--checks", "xss"])
    assert "q" in {f["param"] for f in run.findings if f["type"].startswith("xss")}, run.findings


# --- a field with rules of its own does not hide the others -------------------

@pytest.mark.parametrize("method", ["POST", "GET"])
def test_a_strict_field_does_not_hide_xss_in_another(monkeypatch, tmp_path, method):
    def app(req):
        sent = form(req) if req.method == "POST" else query(req)
        if "@" not in sent.get("email", ""):
            return 200, {}, "<p>not an email address</p>"
        return 200, {}, f"<p>hi {sent.get('name', '')}</p>"
    argv = (["http://t.test/f", "--data", "name=bob&email=a@b.test"] if method == "POST"
            else ["http://t.test/f?name=bob&email=a@b.test"])
    run = scan(monkeypatch, tmp_path, app, [*argv, "--checks", "xss"])
    assert {f["param"] for f in run.findings if f["confidence"] != "tentative"} == {"name"}
    # A field that shows nothing is not worth the payload list
    assert not [r for r in run.sent if "onload" in (form(r) if method == "POST" else query(r)).get("email", "")]
