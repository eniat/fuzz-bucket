"""
    The control-value check for the two weak SQLi signals (a bare 5xx, and a
    status change with no content difference). Fake senders model each app.
"""
import re

from fuzzbucket.core.reporting import Finding
from fuzzbucket.fuzzers import sqli_verify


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
    # only a tautology logs in (302); plain wrong values stay on the form
    return _R(302 if "or" in value.lower() and "=" in value else 200)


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
    conf, _ = sqli_verify.verify_status_change(_login_bypass, 200, 302)
    assert conf == "firm"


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
