"""
    Regression tests for the 0.2.5 fixes to what is checked before any request
    leaves: the denylist on field names, --safe and the authorisation prompt.
"""
import pytest

from fuzzbucket.core.controller import gates
from fuzzbucket.runtime import throttle
from test_no_silent_clean import _run, app  # noqa: F401

CHECKS = ["sqli", "xss", "cmdi", "ssti", "redirect", "crlf", "all"]


@pytest.mark.parametrize("checks", CHECKS)
@pytest.mark.parametrize("data", ["user=a&new_password=b", '{"user": "a", "account": {"new_password": "b"}}'])
def test_a_denylisted_field_stops_every_check(app, capsys, checks, data):  # noqa: F811
    assert _run([f"{app.url}/save", "--data", data, "--checks", checks]) == 2
    assert app.log == []
    assert "safety denylist" in capsys.readouterr().out


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE"])
def test_safe_sends_no_state_changing_request(app, capsys, method):  # noqa: F811
    assert _run([f"{app.url}/save", "--data", '{"q": "a"}', "-X", method, "--checks", "all", "--safe"]) == 2
    assert app.log == []
    assert "--safe is on" in capsys.readouterr().out


def test_header_injection_and_oob_wait_for_the_gate_too(app):  # noqa: F811
    assert _run([f"{app.url}/save", "--data", "user=a&password=b", "--checks", "sqli", "--inject-header", "X-Id",
                 "--oob-host", "oob.test"]) == 2
    assert app.log == []


def test_allow_still_lets_a_named_field_through(app):  # noqa: F811
    _run([f"{app.url}/save", "--data", "user=a&password=b", "--checks", "ssti", "--allow", "password"])
    assert app.log


def test_safe_still_tests_a_get(app):  # noqa: F811
    assert _run([f"{app.url}/item?id=1", "--checks", "ssti", "--safe"]) == 0
    assert app.log


def _request_file(tmp_path, host):
    path = tmp_path / "req.txt"
    path.write_text(f"GET /item?id=1 HTTP/1.1\nHost: {host}\n\n")
    return str(path)


def test_the_prompt_names_the_host_in_the_request_file(app, tmp_path, monkeypatch, capsys):  # noqa: F811
    sent = []
    monkeypatch.setattr(throttle.ThrottledHTTPAdapter, "send", lambda self, r, **k: sent.append(r.url) or 1 / 0)
    monkeypatch.setattr(gates.sys.stdin, "isatty", lambda: False)
    # the URL on the command line is local, the request goes to a public host
    assert _run([f"{app.url}/", "-r", _request_file(tmp_path, "shop.example.com"), "--checks", "ssti"]) == 2
    assert sent == []
    assert "traffic to shop.example.com" in capsys.readouterr().out


def test_a_path_scope_follows_the_request_file(app, tmp_path):  # noqa: F811
    host = app.url.split("//")[1]
    assert _run(["http://other.test/", "-r", _request_file(tmp_path, host), "--checks", "ssti", "--scope", "/item"]) == 0
    assert app.log
