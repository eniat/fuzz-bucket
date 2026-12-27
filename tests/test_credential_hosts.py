"""
    The login, -H and -r credentials only go to hosts the operator named as the
    target.
"""
import json
from urllib.parse import urlsplit

from offline import scan

LOGIN = ("<form method=post action=/login><input name=username><input type=password name=password></form>")
AUTH = ["--auth", "-u", "admin", "--password", "PW"]


def _app(req):
    if req.url.endswith("/login"):
        if req.method == "POST":
            return 302, {"Location": "/home", "Set-Cookie": "sid=in"}, ""
        if "sid=in" not in (req.headers.get("Cookie") or ""):
            return 200, {}, LOGIN
    return 200, {}, "<p>Welcome</p>"


def _hosts(run):
    return {urlsplit(r.url).hostname for r in run.sent}


def test_login_on_another_host_is_refused(monkeypatch, tmp_path):
    for extra in ([], ["--scope", "t.test"], ["--yes"]):
        run = scan(monkeypatch, tmp_path, _app, ["http://t.test/a?x=1", *AUTH, "--login-path",
                                                 "http://login.example.com/login", "--checks", "xss", *extra])
        assert run.code == 2 and run.sent == []


def test_login_host_named_by_scope_is_used_but_needs_authorisation(monkeypatch, tmp_path):
    argv = ["http://t.test/a?x=1", *AUTH, "--login-path", "http://login.example.com/login", "--checks", "xss",
            "--scope", "t.test", "--scope", r"login\.example\.com"]
    run = scan(monkeypatch, tmp_path, _app, argv)
    assert run.code == 2 and run.sent == []         # public, and nobody confirmed it
    assert "login.example.com" in _hosts(scan(monkeypatch, tmp_path, _app, [*argv, "--yes"]))


def test_login_on_the_target_still_works(monkeypatch, tmp_path):
    for path in ("/login", "http://t.test/login"):
        run = scan(monkeypatch, tmp_path, _app, ["http://t.test/a?x=1", *AUTH, "--login-path", path,
                                                 "--checks", "xss"])
        assert any(r.method == "POST" and "PW" in (r.body or "") for r in run.sent)


SPEC = {"openapi": "3.0.0", "servers": [{"url": "http://t.test"}],
        "paths": {"/d": {"get": {"parameters": [{"name": "z", "in": "query", "schema": {"type": "string"}}]}}}}


def _spec_app(req):
    if req.url.endswith("/spec.json"):
        return 200, {"Content-Type": "application/json"}, json.dumps(SPEC)
    return 200, {}, "ok"


def _spec_run(monkeypatch, tmp_path, *extra):
    run = scan(monkeypatch, tmp_path, _spec_app, ["--openapi", "http://spec.test/spec.json", "-H",
                                                  "Authorization: Bearer S", "--checks", "xss", *extra])
    return {urlsplit(r.url).hostname: r.headers.get("Authorization") for r in run.sent}


def test_spec_host_only_gets_credentials_when_it_is_the_target(monkeypatch, tmp_path):
    assert _spec_run(monkeypatch, tmp_path, "--scope", r"t\.test") == {"spec.test": None, "t.test": "Bearer S"}
    assert _spec_run(monkeypatch, tmp_path)["spec.test"] is None
    assert _spec_run(monkeypatch, tmp_path, "--base-url", "http://spec.test:8080")["spec.test"] == "Bearer S"
    named = _spec_run(monkeypatch, tmp_path, "--scope", r"t\.test", "--scope", r"spec\.test")
    assert named["spec.test"] == "Bearer S"


def test_request_file_credentials_stay_on_their_host(monkeypatch, tmp_path):
    file = tmp_path / "r.txt"
    file.write_text("GET /a?x=1 HTTP/1.1\nHost: one.test\nCookie: sid=SECRET\n\n")
    crawl = ["-r", str(file), "--use-crawler", "-m", "static", "--checks", "xss"]
    run = scan(monkeypatch, tmp_path, _app, ["http://two.test/", *crawl])
    assert run.code == 2 and run.sent == []
    run = scan(monkeypatch, tmp_path, _app, ["http://one.test/", *crawl])
    assert {r.headers.get("Cookie") for r in run.sent} == {"sid=SECRET"}
