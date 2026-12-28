"""
    Options that mean nothing are refused, secrets stay out of the console, and
    every file of a run is its own and private.
"""
import json
import os
import socket
import stat
import threading
from types import SimpleNamespace

import pytest

from fuzzbucket.core import report, targeting, utility
from fuzzbucket.core.controller import options, plan
from fuzzbucket.core.reporting import Finding
from fuzzbucket.core.run_options import Options
from fuzzbucket.core.sarif import build_sarif
from fuzzbucket.runtime import engine, throttle
from fuzzbucket.runtime.browser_proxy import BrowserProxy
from fuzzbucket.runtime.private import open_private, write_private
from offline import scan


def _ok(req):
    return 200, {}, "<p>ok</p>"


@pytest.mark.parametrize("flag,value", [
    ("--mutate-cap", "0"), ("--mutate-cap", "-1"), ("--max-workers", "0"), ("--max-workers", "-2"),
    ("--timeout", "0"), ("--timeout", "-1"), ("--timeout", "nan"), ("--max-pages", "0"), ("--max-pages", "-5"),
    ("--retries", "-1"), ("--retry-backoff", "-1"), ("--retry-backoff", "inf"), ("--mine-cap", "0"),
])
def test_a_number_that_means_nothing_is_refused(monkeypatch, tmp_path, capsys, flag, value):
    run = scan(monkeypatch, tmp_path, _ok, ["http://t.test/?id=1", "--checks", "crlf", f"{flag}={value}"])
    assert run.code == 2 and not run.sent
    assert flag in capsys.readouterr().out


@pytest.mark.parametrize("host", ["fd00:ec2::254", "[fd00:ec2::254]", "fd00:ec2:0:0::254",
                                  "metadata.google.internal", "instance-data.ec2.internal", "169.254.169.254"])
def test_the_metadata_service_is_not_a_lab(host):
    assert options.is_local_host(host) is False


def test_the_proxy_password_is_not_printed():
    said = []
    ctx = SimpleNamespace(cfg={"http": {"proxy": "http://bob:hunter2@127.0.0.1:1", "timeout_get_seconds": 1}},
                          util=SimpleNamespace(status=said.append))
    options.preflight_proxy(ctx, None)
    assert "127.0.0.1:1" in said[0] and "hunter2" not in " ".join(said)


def test_the_browser_logs_in_to_the_upstream_proxy():
    got = []
    with socket.create_server(("127.0.0.1", 0)) as upstream, engine.activate():
        def serve():
            conn, _ = upstream.accept()
            with conn:
                got.append(conn.recv(4096).decode())
                conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n")

        threading.Thread(target=serve, daemon=True).start()
        port = upstream.getsockname()[1]
        throttle.configure({"http": {"proxy": f"http://bob:p%40ss@127.0.0.1:{port}"}})
        proxy = BrowserProxy(scope=None, timeout=5)
        try:
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as client:
                client.sendall(b"CONNECT t.test:443 HTTP/1.1\r\nHost: t.test:443\r\n\r\n")
                assert b"200" in client.recv(4096)
        finally:
            proxy.close()
    assert "Proxy-Authorization: Basic Ym9iOnBAc3M=\r\n" in got[0]      # bob:p@ss


# --- request files -------------------------------------------------------------

@pytest.mark.parametrize("raw,scheme", [
    ("GET / HTTP/1.1\nHost: t.test\n\n", "http"),
    ("GET / HTTP/1.1\nHost: t.test\nReferer: https://elsewhere.test/\n\n", "http"),
    ("GET / HTTP/2\nHost: t.test\n\n", "https"),
    ("GET / HTTP/1.1\nHost: t.test:443\n\n", "https"),
    ("GET / HTTP/1.1\nHost: t.test\nOrigin: https://t.test\n\n", "https"),
    ("GET / HTTP/1.1\nHost: t.test\nReferer: https://t.test/login\n\n", "https"),
])
def test_a_request_saved_from_https_is_not_sent_in_the_clear(raw, scheme):
    assert targeting.parse_raw_request(raw).url.startswith(f"{scheme}://")


def test_a_request_file_is_used_as_it_is_or_not_at_all(monkeypatch, tmp_path):
    file = tmp_path / "r.txt"
    file.write_bytes(b"\xef\xbb\xbfGET /p?q=1 HTTP/1.1\r\nHost: t.test\r\n\r\n")       # a Windows byte order mark
    assert scan(monkeypatch, tmp_path, _ok, ["-r", str(file), "--checks", "crlf"]).sent
    file.write_bytes(b"GET /p?q=caf\xe9 HTTP/1.1\r\nHost: t.test\r\n\r\n")
    run = scan(monkeypatch, tmp_path, _ok, ["-r", str(file), "--checks", "crlf"])
    assert run.code == 2 and not run.sent


# --- files and reports ---------------------------------------------------------

@pytest.mark.skipif(os.name == "nt", reason="no file modes")
def test_a_file_that_was_there_already_is_made_private(tmp_path):
    old = tmp_path / "old.log"
    old.write_text("x")
    old.chmod(0o644)
    write_private(old, "secret")
    assert stat.S_IMODE(old.stat().st_mode) == 0o600
    # A device is everybody's
    before = os.stat(os.devnull).st_mode
    open_private(os.devnull).close()
    assert os.stat(os.devnull).st_mode == before


def test_two_scans_in_one_second_get_a_folder_each(tmp_path):
    folders = {report.output_dir(tmp_path, "http://t.test/") for _ in range(4)}
    assert len(folders) == 4 and all(f.is_dir() for f in folders)


def test_a_crawl_on_its_own_is_written_down(monkeypatch, tmp_path):
    page = '<a href="/i?id=1">x</a><form method="post" action="/s"><input name="csrf" value="s3cret"><input name="q">'
    run = scan(monkeypatch, tmp_path, lambda req: (200, {}, page),
               ["http://t.test/", "--use-crawler", "-m", "static"])
    assert run.code == 0
    crawl = json.loads(next(tmp_path.glob("*/crawl.json")).read_text())
    assert {"url": "/i", "params": ["id"]} in crawl["endpoints"]
    assert crawl["forms"][0]["method"] == "POST" and set(crawl["forms"][0]["fields"]) == {"csrf", "q"}
    assert "s3cret" not in json.dumps(crawl)


def test_a_finding_handed_in_more_than_once_is_counted_once():
    f = Finding(type="xss_dom", url="http://t/x", method="GET", param="q", payload="p", indicator="i", count=3)
    other = Finding(type="xss_dom", url="http://t/x", method="GET", param="q", payload="r", indicator="i", count=1)
    assert [x.count for x in utility.collapse_duplicates([f, f, f, other])] == [4]


@pytest.mark.parametrize("path,folder", [("/a/b.php", "/a"), ("/a/b/", "/a/b"), ("/x.php", "/"), ("/", "/"),
                                         ("//a//b/", "/a/b")])
def test_a_directory_starts_with_one_slash(path, folder):
    assert utility.get_directories(path) == folder


def test_a_lead_is_not_as_severe_as_a_proven_finding():
    found = [Finding(type="sqli_inj", url="http://t/a", method="GET", count=1, confidence="confirmed"),
             Finding(type="sqli_inj", url="http://t/b", method="GET", count=1, confidence="tentative"),
             Finding(type="interesting_200", url="http://t/c", method="GET", count=1, confidence="tentative")]
    run = build_sarif("http://t/", found, report.classify_confidence)["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    severity = [float(rules[r["ruleIndex"]]["properties"]["security-severity"]) for r in run["results"]]
    assert severity[0] == 9.8 and max(severity[1:]) <= 3
    assert [rules[r["ruleIndex"]]["id"] for r in run["results"]] == [r["ruleId"] for r in run["results"]]
    assert "cwe-22" in str(rules[run["results"][2]["ruleIndex"]])


@pytest.mark.parametrize("check", ["sqli", "sqli-blind", "xss", "xss-stored", "xss-dom", "traversal",
                                   "traversal-params", "cmdi", "ssti", "redirect", "crlf"])
def test_the_plan_names_a_check_as_checks_does(check):
    args = Options(checks=[check])
    options.apply_checks(args)
    assert plan.selected_checks(args) == [check]


def test_a_merged_finding_keeps_the_status_of_its_proof():
    def hit(status, confidence):
        return Finding(type="xss_reflected", url="http://t/x", method="GET", param="q", payload=f"p{status}",
                       indicator="i", status_code=status, count=1, confidence=confidence)

    merged, = utility.collapse_duplicates([hit(200, "confirmed"), hit(500, "tentative")])
    assert (merged.payload, merged.status_code) == ("p200", 200)
    merged, = utility.collapse_duplicates([hit(500, "tentative"), hit(200, "confirmed")])
    assert (merged.payload, merged.status_code) == ("p200", 200)
