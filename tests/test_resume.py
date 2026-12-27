"""
    --resume records each completed request to a state file; a later run with
    the same file skips those and sends only what is left.
"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from fuzzbucket.core import controller
from fuzzbucket.core.cli import build_parser
from fuzzbucket.runtime.resume import Resume


def test_resume_key_is_stable_and_body_sensitive():
    k = Resume.key
    assert k("GET", "http://t/a?x=1", {}) == k("get", "http://t/a?x=1", None)
    assert k("POST", "http://t/a", {"data": {"a": "1"}}) == k("POST", "http://t/a", {"data": {"a": "1"}})
    assert k("POST", "http://t/a", {"data": {"a": "1"}}) != k("POST", "http://t/a", {"data": {"a": "2"}})
    assert k("GET", "http://t/a", {}) != k("GET", "http://t/b", {})


@pytest.mark.parametrize("a,b", [
    # target, path, template and fields: each fuzzer names its point differently
    (({"params": {"id": "X", "q": "1"}}, {"target": "id"}), ({"params": {"id": "1", "q": "X"}}, {"target": "q"})),
    (({"data": {"id": "X", "q": "1"}}, {"target": "id"}), ({"data": {"id": "1", "q": "X"}}, {"target": "q"})),
    (({"json": {"id": "X"}}, {"path": "id"}), ({"json": {"q": "X"}}, {"path": "q"})),
    (({}, {"template": "id=FUZZ&q=1"}), ({}, {"template": "id=1&q=FUZZ"})),
    (({"data": {"id": "X"}}, {"fields": ["id"]}), ({"data": {"q": "X"}}, {"fields": ["q"]})),
    # same parameter, another page
    (({"params": {"id": "X", "page": "a"}}, {"target": "id"}),
     ({"params": {"id": "X", "page": "b"}}, {"target": "id"})),
])
def test_the_same_payload_in_another_place_is_another_request(a, b):
    def key(case):
        return Resume.key("GET", "http://t/a", case[0], {**case[1], "payload": "X"})
    assert key(a) != key(b)
    assert key(a) == key(a)


def test_a_request_without_a_payload_counts_its_parameters():
    k = Resume.key
    assert k("GET", "http://t/a", {"params": {"id": "1"}}) != k("GET", "http://t/a", {"params": {"id": "2"}})
    assert k("POST", "http://t/a", {"json": {"id": "1"}}) != k("POST", "http://t/a", {"json": {"id": "2"}})


def test_a_new_canary_or_csrf_token_is_still_the_same_request():
    def key(canary, token):
        return Resume.key("POST", "http://t/a", {"data": {"q": "x" + canary, "csrf_token": token}},
                          {"kind": "xss_form", "payload": "x", "marked": "x" + canary, "fields": ["q"]})
    assert key("one", "t1") == key("two", "t2")


@pytest.mark.parametrize("meta", [{"kind": "xss_stored_submit", "payload": "x"},
                                  {"kind": "bool_true", "pair_id": 1, "target": "id"}])
def test_a_request_judged_with_others_is_always_sent(meta):
    assert Resume.key("POST", "http://t/a", {"data": {"id": "1"}}, meta) is None


def test_resume_file_round_trips(tmp_path):
    path = str(tmp_path / "state.jsonl")
    r = Resume(path)
    assert r.loaded == 0
    r.mark("aaa")
    r.mark("aaa")   # idempotent
    r.mark("bbb")
    r.close()
    again = Resume(path)
    assert again.loaded == 2
    assert again.is_done("aaa") and again.is_done("bbb") and not again.is_done("ccc")


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlparse(self.path)
        with self.server.lock:
            self.server.paths.append(self.path)
        # Reflect id unescaped, so the param is reflective and gets fuzzed
        value = parse_qs(u.query).get("id", [""])[0]
        body = f"<html><body>you searched for {value}</body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.paths, srv.lock = [], threading.Lock()
    srv.url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _run(argv):
    return controller.run(build_parser().parse_args(
        [*argv, "--no-banner", "--no-progress", "--no-color", "--max-rps", "0", "--retries", "0"]))


def test_second_run_skips_what_the_first_sent(site, tmp_path):
    from fuzzbucket.runtime.resume import Resume
    state = str(tmp_path / "resume.jsonl")
    _run([f"{site.url}/item?id=FUZZ", "--checks", "xss", "--resume", state])
    first_hits = len(site.paths)
    recorded = Resume(state).loaded
    assert first_hits > 0 and recorded > 0

    # Second run, same target and state file: the recorded requests are skipped
    # (only a couple of reflexivity/baseline probes still go out), and nothing
    # new is added to the state file.
    site.paths.clear()
    _run([f"{site.url}/item?id=FUZZ", "--checks", "xss", "--resume", state])
    # The recorded payloads are skipped: the second run does only a fraction of
    # the work (probes, plus any context-aware payloads that differ run to run).
    assert len(site.paths) < first_hits
    assert len(site.paths) <= recorded // 2


def test_a_parameter_the_first_run_never_reached_is_still_tested(site, tmp_path):
    """The first run is cut to one parameter; the second must cover the other."""
    state = str(tmp_path / "resume.jsonl")
    _run([f"{site.url}/item?id=1&name=2", "-p", "id", "--checks", "sqli", "--resume", state])
    site.paths.clear()
    _run([f"{site.url}/item?id=1&name=2", "--checks", "sqli", "--resume", state])
    values = [parse_qs(urlparse(p).query, keep_blank_values=True) for p in site.paths]
    assert len({v["name"][0] for v in values if v.get("id") == ["1"]}) > 5
    assert len({v["id"][0] for v in values if v.get("name") == ["2"]}) <= 5


def test_fresh_state_file_sends_everything(site, tmp_path):
    _run([f"{site.url}/item?id=FUZZ", "--checks", "xss", "--resume", str(tmp_path / "new.jsonl")])
    assert len(site.paths) > 3


def test_resume_needs_a_file_and_does_not_take_the_url(capsys):
    args = build_parser().parse_args(["--resume", "run.jsonl", "http://t.test/?id=1"])
    assert args.start_url == "http://t.test/?id=1" and args.resume == "run.jsonl"
    with pytest.raises(SystemExit):
        build_parser().parse_args(["http://t.test/", "--resume"])
