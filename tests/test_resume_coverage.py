"""
    --resume over the checks that do not run in batches, and for another user
    of the same target.
"""
import pytest
import requests

from offline import form, query, scan

ACTIVE = ["http://t.test/p?id=5", "--checks", "ssti,redirect,crlf,cmdi"]


def _ok(req):
    return 200, {}, "<p>ok</p>"


@pytest.mark.parametrize("argv", [
    ACTIVE,
    ["http://t.test/save?id=5", "--data", "note=x", "--checks", "sqli,xss", "-p", "id"],
])
def test_a_finished_run_leaves_nothing_to_resend(monkeypatch, tmp_path, argv):
    state = ["--resume", str(tmp_path / "state.jsonl")]
    first = scan(monkeypatch, tmp_path, _ok, [*argv, *state])
    again = scan(monkeypatch, tmp_path, _ok, [*argv, *state])
    assert len(first.sent) > 10 and len(again.sent) == 0


def test_an_active_check_that_lost_an_answer_runs_again(monkeypatch, tmp_path):
    def flaky(req):
        if "redirect.example" in query(req).get("id", ""):
            raise requests.exceptions.ReadTimeout("slow")
        return _ok(req)

    argv = [*ACTIVE, "--retries", "0", "--resume", str(tmp_path / "state.jsonl")]
    scan(monkeypatch, tmp_path, flaky, argv)
    again = scan(monkeypatch, tmp_path, _ok, argv)
    values = {query(r).get("id") for r in again.sent}
    assert values and all(v == "1" or "redirect.example" in v for v in values)


def test_a_hit_found_on_resume_is_reported(monkeypatch, tmp_path):
    def app(req):
        value = query(req).get("id", "")
        return (302, {"Location": value}, "") if "://" in value else _ok(req)

    argv = ["http://t.test/p?id=5", "--resume", str(tmp_path / "state.jsonl"), "--checks"]
    scan(monkeypatch, tmp_path, app, [*argv, "crlf"])
    found = scan(monkeypatch, tmp_path, app, [*argv, "crlf,redirect"]).findings
    assert [f["type"] for f in found] == ["open_redirect"]


@pytest.mark.parametrize("who", [["--cookie", "session=abc"], ["-H", "Authorization: Bearer x"],
                                 ["--auth", "-u", "bob", "--password", "pw", "--login-path", "/login"]])
def test_another_user_of_the_target_is_tested_in_full(monkeypatch, tmp_path, who):
    def app(req):
        if req.method == "POST" and "password" in form(req):
            return 302, {"Location": "/home", "Set-Cookie": "session=abc"}, ""
        if req.url.endswith("/login"):
            return 200, {}, '<form method="post"><input name="username"><input type="password" name="password"></form>'
        return _ok(req)

    argv = ["http://t.test/p?id=5", "--checks", "sqli,crlf",
            "--resume", str(tmp_path / "state.jsonl")]
    first = scan(monkeypatch, tmp_path, app, argv)
    fuzzed = [r for r in first.sent if "id=" in r.url]
    as_user = [r for r in scan(monkeypatch, tmp_path, app, [*argv, *who]).sent if "id=" in r.url]
    assert len(as_user) >= len(fuzzed) > 5
    # The same user with a new session picks up where that run ended
    if who[0] == "--cookie":
        later = scan(monkeypatch, tmp_path, app, [*argv, "--cookie", "session=new"])
        assert not [r for r in later.sent if "Crlf" in r.url]
        assert [r for r in as_user if "Crlf" in r.url]
