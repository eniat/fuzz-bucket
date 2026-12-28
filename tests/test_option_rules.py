"""
    Every option in every kind of run is either used or refused. One that is
    quietly ignored makes a scan that did less than was asked and exits 0.
"""
import json
import re
import shlex
from dataclasses import fields
from pathlib import Path
from types import SimpleNamespace

import pytest

from fuzzbucket.core import controller
from fuzzbucket.core.cli import build_parser
from fuzzbucket.core.controller import options
from fuzzbucket.core.reporting import Finding
from fuzzbucket.core.run_options import Options
from offline import install, run_cli, scan

# The options that work the same in every run, so nothing can ignore them. A
# new option goes here, or into option_rules() when it depends on another one.
EVERY_RUN = {
    "start_url", "checks", "request", "openapi", "use_crawler", "oob_host", "auth", "help", "version",
    "scope", "exclude", "allow", "safe", "no_csrf_refresh", "fuzz_all_fields",
    "list_tampers",
    "rate_limit", "max_rps", "max_workers", "retries", "retry_backoff", "timeout", "max_requests", "max_time",
    "proxy", "insecure", "header", "cookie", "user_agent", "config", "report_all", "bail_on_hit", "no_redact",
    "out", "verbose", "no_color", "no_progress", "resume", "yes", "dry_run", "no_banner", "log",
}

ROOT = Path(__file__).parent.parent
DOCS = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]

GET = ["http://t.test/item?id=1", "--checks", "sqli"]
CRAWL = ["http://t.test/", "--use-crawler", "-m", "static", "--checks", "sqli"]
API = ["--openapi", "{spec}", "--base-url", "http://t.test", "--checks", "sqli"]
RAW = ["-r", "{raw}", "--checks", "sqli"]
CMDI = ["http://t.test/item?id=1", "--checks", "cmdi"]
MARKER = ["http://t.test/item?id=FUZZ", "--checks", "xss"]

REFUSED = [
    *[(CRAWL, extra) for extra in (["-p", "id"], ["--data", "a=1"], ["-X", "POST"], ["--inject-header", "X-A"],
                                   ["--inject-cookie", "sid"], ["--browser-host", "cdn.test"])],
    *[(API, extra) for extra in (["--data", "a=1"], ["-X", "POST"], ["--use-crawler"], ["--mine"], ["-m", "static"],
                                 ["-n", "5"], ["http://t.test/"], ["http://t.test/", "-r", "{raw}"])],
    *[(MARKER, extra) for extra in (["-p", "id"], ["--data", "a=1"], ["-X", "POST"], ["--inject-header", "X-A"],
                                    ["--inject-cookie", "sid"], ["--oob-host", "oob.test"])],
    *[(RAW, extra) for extra in (["--data", "a=1"], ["-X", "POST"])],
    *[(GET, extra) for extra in (["--ssl"], ["--mine"], ["--mine-cap", "3"], ["-m", "static"], ["-n", "5"],
                                 ["--base-url", "http://t.test"], ["--openapi-methods", "GET,POST"],
                                 ["--oob-poll", "http://oob.test/"], ["--oob-classes", "cmdi"], ["-u", "bob"],
                                 ["--password", "x"], ["-k", "/login"], ["--login-field", "u"],
                                 ["--password-field", "p"], ["--submit-name", "go"], ["--browser-host", "cdn.test"],
                                 ["--no-headless"], ["--xwordlist", "xss"], ["--pwordlist", "lfi"],
                                 ["--mutate-cap", "9"], ["--log-level", "DEBUG"], ["--log-file", "x.log"], ["-J"], ["-C"],
                                 # said out loud, even with the value it would have anyway
                                 ["-n", "50"], ["--mine-cap", "10"], ["--mutate-cap", "5000"], ["--log-level", "INFO"],
                                 ["--log-file", "fuzzbucket.log"], ["--openapi-methods", "GET,HEAD"])],
    *[(CMDI, extra) for extra in (["-w", "sqli"], ["--mutate"], ["--tamper", "urlencode"], ["--swordlist", "sqli"])],
    *[(["-r", "{marked}", "--checks", "xss"], extra) for extra in (["-p", "id"], ["-X", "GET"])],
    (["-r", "{marked_post}", "--checks"], ["xss"]),
    (["http://t.test/", "--use-crawler", "-m", "static"], ["--mine"]),
]


def _argv(tmp_path, argv):
    spec, raw = tmp_path / "spec.json", tmp_path / "raw.txt"
    spec.write_text(json.dumps({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {
        "/item/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "required": True,
                                               "schema": {"type": "integer"}}], "responses": {}}}}}))
    raw.write_text("GET /item?id=1 HTTP/1.1\nHost: t.test\n\n")
    marked, marked_post = tmp_path / "marked.txt", tmp_path / "marked_post.txt"
    marked.write_text("GET /item?id=FUZZ HTTP/1.1\nHost: t.test\n\n")
    marked_post.write_text("POST /item?id=FUZZ HTTP/1.1\nHost: t.test\n"
                           "Content-Type: application/x-www-form-urlencoded\n\na=1")
    files = {"{spec}": spec, "{raw}": raw, "{marked}": marked, "{marked_post}": marked_post}
    return [str(files.get(a, a)) for a in argv]


def _page(req):
    return 200, {}, "<p>ok</p>"


def _dependent():
    return {attr for flags, _ignored, _why in options.option_rules(build_parser().parse_args([]))
            for attr in flags.values()}


def test_every_option_has_been_thought_of():
    known = {action.dest for action in build_parser()._actions}
    # the target URL is in both: only --openapi has no use for it
    assert _dependent() | EVERY_RUN == known and _dependent() & EVERY_RUN == {"start_url", "use_crawler"}


def test_the_parser_and_the_options_agree():
    args = build_parser().parse_args([])
    assert args == Options()
    # argparse only uses its own defaults for an object without the option
    assert {a.dest: a.default for a in build_parser()._actions if a.dest not in ("help", "version")} == {
        f.name: f.default for f in fields(Options) if f.name not in options._CHECK_FLAGS}


@pytest.mark.parametrize("run,extra", REFUSED, ids=lambda part: " ".join(part[-2:]))
def test_an_option_the_run_would_ignore_is_refused(monkeypatch, tmp_path, run, extra):
    install(monkeypatch, _page)
    assert run_cli(_argv(tmp_path, [*run, *extra])) == 2


@pytest.mark.parametrize("run", [
    GET, CRAWL, API, RAW, MARKER, ["-r", "{marked}", "--checks", "xss"],
    [*GET, "--swordlist", "sqli", "--mutate", "--mutate-cap", "9"], [*GET, "--tamper", "urlencode", "--mutate-cap", "9"],
], ids=["get", "crawl", "openapi", "raw", "marker", "raw-marker", "mutate", "tamper"])
def test_the_runs_themselves_are_fine(monkeypatch, tmp_path, run):
    done = scan(monkeypatch, tmp_path, lambda req: (200, {}, "<a href='/item?id=1'>x</a>"), _argv(tmp_path, run))
    assert done.sent and done.code == 0


def test_the_log_options_go_with_the_log():
    args = build_parser().parse_args([*GET, "-L", "--log-level", "DEBUG", "--log-file", "x.log", "-J", "-C"])
    options.apply_checks(args)
    options.check_options(args)


def test_every_command_in_the_docs_is_accepted():
    text = "\n".join(page.read_text(encoding="utf-8") for page in DOCS).replace("\\\n", " ")
    commands = [shlex.split(line, comments=True)[1:] for line in re.findall(r"^fuzzbucket .*", text, re.M)]
    scans = [c for c in commands if not {"--help", "--list-tampers", "--version"} & set(c)]
    assert len(scans) > 15
    for argv in scans:
        args = build_parser().parse_args(argv)
        options.apply_checks(args)
        options.check_options(args)


def _anchor(heading):
    """The link GitHub gives a heading"""
    return re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-")


@pytest.mark.parametrize("page", DOCS, ids=lambda page: page.name)
def test_every_link_in_the_docs_leads_somewhere(page):
    for link in re.findall(r"\]\(([^)\s]+)\)", page.read_text(encoding="utf-8")):
        if link.startswith("http"):
            continue
        name, _, anchor = link.partition("#")
        target = (page.parent / name).resolve() if name else page
        assert target.exists(), link
        if anchor:
            headings = re.findall(r"^#+ (.+)$", target.read_text(encoding="utf-8"), re.M)
            assert anchor in map(_anchor, headings), link


def test_every_flag_is_in_the_docs():
    text = "\n".join(page.read_text(encoding="utf-8") for page in DOCS)
    flags = {o for a in build_parser()._actions for o in a.option_strings if o.startswith("--")}
    assert sorted(f for f in flags - {"--help"} if not re.search(re.escape(f) + r"(?![\w-])", text)) == []


# --- a check that has nothing to work on -------------------------------------------

@pytest.mark.parametrize("argv,check", [
    *[(["http://t.test/f", "--data", "a=1"], check) for check in ("traversal", "traversal-params", "xss-dom")],
    (["http://t.test/f?b=2", "--data", "a=1"], "traversal-params"),
    *[(API[:4], check) for check in ("sqli-blind", "xss-stored", "xss-dom", "traversal-params")],
])
def test_a_check_that_cannot_test_the_target_is_named(monkeypatch, tmp_path, argv, check):
    monkeypatch.setattr("fuzzbucket.phases.dom.DomXSSPhase.run", lambda self, ctx: [])
    run = scan(monkeypatch, tmp_path, _page, _argv(tmp_path, [*argv, "--checks", f"sqli,{check}"]))
    assert run.sent and run.code == 2 and any(f"{check} cannot test" in why for why in run.incomplete)


def test_every_check_takes_what_applies(monkeypatch, tmp_path):
    monkeypatch.setattr("fuzzbucket.phases.dom.DomXSSPhase.run", lambda self, ctx: [])
    words = tmp_path / "words.txt"
    words.write_text("plain\n")
    run = scan(monkeypatch, tmp_path, _page, ["http://t.test/f", "--data", "a=1", "--checks", "all", "-w", str(words)])
    assert run.code == 0


def test_a_failed_login_for_mining_is_reported(monkeypatch, tmp_path):
    def app(req):
        if req.url.endswith("/login"):
            return 200, {}, "<form method=post><input name=username><input type=password name=password></form>"
        return 200, {}, "<a href='/item?id=1'>x</a>"

    run = scan(monkeypatch, tmp_path, app, [*CRAWL, "--mine", "--auth", "-u", "bob", "--password", "no", "-k", "/login"])
    assert run.code == 2


# --- the options object ------------------------------------------------------------

def test_a_misspelled_option_is_an_error():
    with pytest.raises(AttributeError):
        _ = build_parser().parse_args(["http://t.test/"]).use_crawller


def test_a_run_takes_any_object_and_leaves_it_alone(monkeypatch):
    sent = install(monkeypatch, _page)
    args = SimpleNamespace(start_url="http://t.test/item?id=1", checks=["crlf"], base_url=None, max_rps=0)
    before = dict(vars(args))
    assert controller.run(args) == 0
    assert sent and vars(args) == before


def test_what_a_fuzzer_notes_on_a_finding_stays_out_of_the_report():
    found = Finding(type="t", url="u", method="GET", bail=True, fuzzed_path="/a", origin=object())
    assert not {"bail", "fuzzed_path", "origin"} & set(found.to_dict())


def test_the_login_goes_to_the_operation_when_the_spec_is_a_file(monkeypatch, tmp_path):
    # It was sent to the address of the spec, which a file does not have
    def app(req):
        if req.url.endswith("/login"):
            if req.method == "POST":
                return 302, {"Location": "/", "Set-Cookie": "sid=1; Path=/"}, ""
            return 200, {}, "<form method=post><input name=username><input type=password name=password></form>"
        return 200, {}, "<p>ok</p>"

    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps({"openapi": "3.0.0", "info": {"title": "t", "version": "1"},
                                "servers": [{"url": "http://localhost"}], "paths": {
        "/item": {"get": {"parameters": [{"name": "id", "in": "query", "schema": {"type": "integer"}}],
                          "responses": {}}}}}))
    run = scan(monkeypatch, tmp_path, app, ["--openapi", str(spec), "--checks", "xss", "--auth", "-u", "bob",
                                            "--password", "x", "-k", "/login"])
    assert run.code == 0
    assert {r.url for r in run.sent if r.method == "POST"} == {"http://localhost/login"}
    assert [r for r in run.sent if "/item" in r.url and "sid=1" in (r.headers.get("Cookie") or "")]
