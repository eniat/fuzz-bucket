"""
    What a run leaves behind and what it admits to: private files, no state for
    the next run, a cap on response size, and no clean exit after a crash.
"""
import io
import json
import logging
import os
import stat

import pytest
import requests
from urllib3.response import HTTPResponse

from fuzzbucket.core import report, utility
from fuzzbucket.core.base_fuzzer import AbstractFuzzer
from fuzzbucket.fuzzers import active_checks
from fuzzbucket.runtime import (
    engine,
    logging_setup,
    runstate,
    session_guard,
    sessions,
    throttle,
)
from fuzzbucket.runtime.resume import Resume
from offline import query, scan

TARGET = "http://t.test/a?x=1"


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_files_are_only_readable_by_their_owner(monkeypatch, tmp_path):
    resume = tmp_path / "state.jsonl"
    scan(monkeypatch, tmp_path, lambda req: (200, {}, "ok"), [TARGET, "--checks", "xss", "--resume", str(resume)])
    files = [p for p in tmp_path.rglob("*") if p.is_file()]
    assert {"findings.json", "report.md", "report.html", "findings.sarif", "requests.jsonl",
            "state.jsonl"} <= {p.name for p in files}
    assert {stat.S_IMODE(p.stat().st_mode) for p in files} == {0o600}


def test_log_to_a_file_works(monkeypatch, tmp_path):
    root = logging.getLogger()
    before = list(root.handlers)
    monkeypatch.setattr(root, "_uf_configured", False, raising=False)
    log = tmp_path / "run.log"
    try:
        # --log used to crash on a misspelt argument
        logging_setup.setup_logging(log_file=str(log), to_console=False, max_bytes=1000, back_up_count=1)
        logging.getLogger("fuzzbucket").error("hello")
        assert "hello" in log.read_text()
        if os.name != "nt":
            assert stat.S_IMODE(log.stat().st_mode) == 0o600
    finally:
        for handler in [h for h in root.handlers if h not in before]:
            root.removeHandler(handler)
            handler.close()


def test_a_lost_session_and_the_password_end_with_the_run():
    with engine.activate():
        engine.current().session.update({"enabled": True, "password": "PW", "dead": True})
        assert session_guard.is_dead()
    assert not session_guard.is_dead() and not engine.current().session["password"]


@pytest.mark.parametrize("text", [
    '<input type="hidden" name="csrf_token" value="S3CRET">', "<input value='S3CRET' name=api_key>",
    '<input type="password" name="p" value="S3CRET">', '<meta name="csrf-token" content="S3CRET">',
    '{"tokens": ["S3CRET", "b]S3CRET"], "id": 1}', '{"credentials": {"user": {"k": "S3CRET"}}, "id": 1}',
    '{"tokens": ["S3CRET", "cut sho', "<login><password>S3CRET</password></login>",
    '--X\r\nContent-Disposition: form-data; name="password"\r\n\r\nS3CRET\r\n--X--'])
def test_secrets_in_other_body_shapes_are_redacted(text):
    assert "S3CRET" not in report.redact_body(text)


def test_ordinary_bodies_are_left_alone():
    for text in ('<input name="q" value="keep">', '{"items": ["keep"], "id": 1}', "<title>keep</title>",
                 '--X\r\nContent-Disposition: form-data; name="q"\r\n\r\nkeep\r\n--X--'):
        assert report.redact_body(text) == text


def test_a_huge_response_is_cut_off_and_reported(monkeypatch):
    def send(self, request, **kwargs):
        raw = HTTPResponse(io.BytesIO(b"a" * (3 * 1024 * 1024)), status=200, preload_content=False)
        return self.build_response(request, raw)

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    with engine.activate():
        throttle.configure({"http": {"max_response_mb": 1}})
        assert len(sessions.build_session().get("http://t.test/big?k=1").content) == 1024 * 1024
        assert ["http://t.test/big" in why for why in runstate.problems()] == [True]


def test_a_crashed_check_is_not_a_clean_scan(monkeypatch, tmp_path):
    def crash(*a, **k):
        raise RuntimeError("bug")

    monkeypatch.setitem(active_checks.DETECTORS, "redirect", (crash, False))
    run = scan(monkeypatch, tmp_path, lambda req: (200, {}, "ok"), [TARGET, "--checks", "redirect"])
    assert run.code == 2 and any("crashed" in why for why in run.incomplete)


def test_an_answer_whose_analysis_crashed_is_sent_again_on_resume(tmp_path):
    class Fuzzer(AbstractFuzzer):
        def prepare(self, ctx):
            pass

        def run(self, ctx):
            return self.run_batch([("GET", TARGET, {}, {"kind": "k", "payload": "p", "param": "x"})])

        def send_request(self, method, url, **kwargs):
            res = requests.Response()
            res.status_code = 200
            return res

        def analyze_response(self, response, meta):
            raise RuntimeError("bug")

    with engine.activate():
        state = engine.current().resume = Resume(str(tmp_path / "s"))
        Fuzzer(base_url=TARGET).run(None)
        state.close()
        assert not state.done and any("crashed" in why for why in runstate.problems())


def test_wordlist_lines_keep_their_spaces(tmp_path):
    words = tmp_path / "w.txt"
    words.write_bytes(b"one \r\n\r\n  \r\n two\r\n")
    assert utility.load_wordlist(str(words)) == ["one ", " two"]


def test_a_link_with_a_fragment_is_still_tested(monkeypatch, tmp_path):
    def app(req):
        if req.url.endswith("t.test/"):
            return 200, {}, '<a href="/view?file=a#top">x</a>'
        return 200, {}, "ok"

    run = scan(monkeypatch, tmp_path, app, ["http://t.test/", "--use-crawler", "-m", "static",
                                            "--checks", "traversal-params"])
    assert len({query(r).get("file") for r in run.sent if "/view" in r.url}) > 5
    assert json.dumps(run.findings) == "[]"
