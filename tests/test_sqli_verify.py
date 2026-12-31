"""
    The control-value check for the two weak SQLi signals (a bare 5xx, and a
    status change with no content difference). Fake senders model each app.
"""
import re

import pytest

from fuzzbucket.core.reporting import Finding
from fuzzbucket.fuzzers import sqli_verify
from offline import query, scan, select


class _R:
    def __init__(self, status):
        self.status_code = status
        self.text = ""


def _int_crash(value):
    # int() on any non-numeric input -> 500, nothing to do with SQL
    try:
        int(value)
        return _R(200)
    except ValueError:
        return _R(500)


def _string_sqli_hidden_errors(value):
    # an unbalanced quote breaks the query; errors are swallowed into a bare 500
    return _R(500 if value.count("'") % 2 else 200)


def _numeric_sqli_hidden_errors(value):
    # WHERE id = <value>: arithmetic evaluates, anything else is a hidden SQL error
    if re.fullmatch(r"\d+(-\d+)?", value):
        return _R(200)
    return _R(500)


def _parity_redirect(value):
    # loose (int) cast: leading digits or 0, even ids redirect to login
    m = re.match(r"\d+", value)
    n = int(m.group()) if m else 0
    return _R(302 if n % 2 == 0 else 200)


def _login_bypass(value):
    # a real query with its errors hidden: any row logs in (302)
    return _R(302 if select(f"name = '{value}'") else 200)


def _quote_filter(value):
    # sends every value with a character it does not like to an error page
    return _R(200 if value.isalnum() else 302)


def _word_filter(value):
    return _R(302 if re.search(r"\bor\b|union|--", value, re.I) else 200)


def test_int_crash_is_not_sqli():
    conf, ind = sqli_verify.verify_server_error(_int_crash, 200)
    assert conf == "tentative" and "not_sql" in ind


def test_string_context_hidden_error_stays_firm():
    conf, _ = sqli_verify.verify_server_error(_string_sqli_hidden_errors, 200)
    assert conf == "firm"


def test_numeric_context_hidden_error_stays_firm():
    conf, ind = sqli_verify.verify_server_error(_numeric_sqli_hidden_errors, 200)
    assert conf == "firm" and "numeric" in ind


def test_numeric_context_is_checked_with_the_parameters_own_value():
    # No item 1 here, so the checks built on "1" met a 404 and gave up
    def app(value):
        found = re.fullmatch(r"(\d+)(?:-(\d+))?", value)
        if not found:
            return _R(500)
        return _R(200 if int(found[1]) - int(found[2] or 0) == 7 else 404)

    def verdict(*own):
        f = Finding(type="sqli_inj", url="http://x/a", method="GET", param="id", payload="'", indicator="x")
        sqli_verify.mark(f, "server_error", 500)
        sqli_verify.verify_pending([f], lambda _f: (app, 404, "id", *own))
        return f.confidence
    assert verdict("7") == verdict(7) == verdict(["7", "8"]) == "firm"


def test_parity_redirect_is_not_sqli():
    conf, ind = sqli_verify.verify_status_change(_parity_redirect, 200, 302)
    assert conf == "tentative" and "not_sql" in ind


def test_login_bypass_redirect_stays_firm():
    conf, _ = sqli_verify.verify_status_change(_login_bypass, 200, 302, ["' OR '1'='1"])
    assert conf == "firm"


def test_status_change_without_a_condition_stays_firm():
    # the UNION gives a row, the same words in a broken query do not
    conf, _ = sqli_verify.verify_status_change(_login_bypass, 200, 302, ["' UNION SELECT 'a'-- "])
    assert conf == "firm"


@pytest.mark.parametrize("app", [_quote_filter, _word_filter])
@pytest.mark.parametrize("payload", ["' OR '1'='1", "' OR 1=1-- ", "' UNION SELECT NULL-- "])
def test_a_filter_that_redirects_is_not_sqli(app, payload):
    # It lets letters through, so the control value alone cannot tell
    conf, ind = sqli_verify.verify_status_change(app, 200, 302, [payload])
    assert conf == "tentative" and "not_sql" in ind


def test_a_hidden_sql_error_that_redirects_stays_firm():
    # The query breaks on a lone quote and the app sends it to an error page
    def app(value):
        return _R(302 if select(f"name = '{value}'") is None else 200)
    conf, ind = sqli_verify.verify_status_change(app, 200, 302, ["'"])
    assert conf == "firm" and "quote" in ind


def test_a_later_payload_can_prove_a_status_change():
    # the first one only broke the query on a page that redirects on an error
    def app(value):
        rows = select(f"id = '{value}'")
        return _R(302 if rows is None or len(rows) else 200)
    conf, _ = sqli_verify.verify_status_change(app, 200, 302, ["' OR 1=1", "' OR '1'='1"])
    assert conf == "firm"


def _own_findings(app, payloads):
    # The JSON, header and path checks report each payload as a finding of its own
    sent = []

    def send(value):
        sent.append(value)
        return app(value)
    found = [Finding(type="sqli_inj", url="http://x/a", method="POST", param="user", payload=p) for p in payloads]
    for f in found:
        sqli_verify.mark(f, "status_change", 302)
    sqli_verify.verify_pending(found, lambda _f: (send, 200, "user"))
    return {f.confidence for f in found}, sent


def test_a_later_finding_can_prove_the_status_change_of_a_parameter():
    # Making the first comparison false changes nothing, the second is still true
    unclear = "' OR 1=1 OR 'a'='a'-- "
    assert _own_findings(_login_bypass, [unclear])[0] == {"tentative"}
    assert _own_findings(_login_bypass, [unclear, "' OR 1=1-- "])[0] == {"firm"}


def test_many_findings_on_one_parameter_cost_a_bounded_number_of_requests():
    few, many = (_own_findings(_quote_filter, [f"' OR {n}={n}-- " for n in range(count)]) for count in (6, 60))
    assert few[0] == many[0] == {"tentative"}
    assert len(few[1]) == len(many[1])


@pytest.mark.parametrize("sql", [True, False])
def test_a_redirect_is_only_reported_when_sql_causes_it(monkeypatch, tmp_path, sql):
    def app(req):
        value = query(req).get("user", "")
        moved = bool(select(f"name = '{value}'")) if sql else bool(value) and not value.isalnum()
        return (302, {"Location": "/home"}, "") if moved else (200, {}, "<p>log in</p>")
    res = scan(monkeypatch, tmp_path, app, ["http://127.0.0.1/login?user=bob", "--checks", "sqli"])
    assert res.code == (1 if sql else 0), res.findings
    assert {f["confidence"] for f in res.findings} == ({"firm"} if sql else {"tentative"})


def test_control_failure_is_tentative():
    conf, _ = sqli_verify.verify_server_error(lambda v: None, 200)
    assert conf == "tentative"


def test_verify_pending_sets_confidence_and_caches():
    calls = []

    def send(v):
        calls.append(v)
        return _int_crash(v)

    fs = [Finding(type="sqli_potential", url="http://x/a", method="GET", param="id", status_code=500)
          for _ in range(3)]
    for f in fs:
        sqli_verify.mark(f, "server_error", 500)
    sqli_verify.verify_pending(fs, lambda f: (send, 200, ("http://x/a", "GET", "id")))
    assert all(f.confidence == "tentative" for f in fs)
    assert not any(sqli_verify.pending(f) for f in fs)
    assert len(calls) <= 2, "one parameter should cost one set of control requests"


def test_unmarked_findings_are_left_alone():
    f = Finding(type="sqli_potential", url="http://x/a", method="GET", param="id",
                indicator="you have an error in your sql syntax")
    sqli_verify.verify_pending([f], lambda f: None)
    assert f.confidence is None and f.indicator.startswith("you have")
