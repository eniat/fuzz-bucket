"""
    SQLi baselines must send the same request as the payloads, payload aside.
    The app picks its page from one parameter, so a baseline that swaps the
    other captured values for "1" compares two different pages and reports a
    harmless parameter as confirmed SQLi.
"""
import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import pytest

from fuzzbucket.core import controller
from fuzzbucket.core.baseline import baseline_values
from fuzzbucket.core.cli import build_parser
from fuzzbucket.core.utility import get_cfg, reset_cfg
from fuzzbucket.fuzzers.sql_iblind import BlindSQLiFuzzer

HOME = "<html><body>Home</body></html>"
CATALOGUE = "<html><body>" + "".join(f"<p>row {i} of the catalogue</p>" for i in range(60)) + "</body></html>"
LOG = []
LOCK = threading.Lock()


def _lookup(item):
    # string context: a tautology returns every row
    db = sqlite3.connect(":memory:")
    db.execute("create table items (id text, name text)")
    db.executemany("insert into items values (?, ?)", [(str(i), f"item number {i}") for i in range(1, 60)])
    try:
        rows = db.execute(f"select name from items where id = '{item}'").fetchall()
    except sqlite3.Error:
        rows = []       # errors are hidden, so only the content gives it away
    finally:
        db.close()
    return "<html><body>" + "".join(f"<p>{r[0]}</p>" for r in rows) + "</body></html>"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _page(self, path, f):
        with LOCK:
            LOG.append((path, dict(f)))
        if f.get("page") != "product":
            body = HOME
        elif path == "/shop":
            body = _lookup(f.get("id", ""))
        else:
            body = CATALOGUE        # id is ignored: nothing to inject into
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        self._page(u.path, {k: v[0] for k, v in parse_qs(u.query).items()})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode()
        self._page(urlparse(self.path).path, {k: v[0] for k, v in parse_qs(body).items()})


@pytest.fixture(scope="module")
def app():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture(autouse=True)
def _clean():
    reset_cfg()
    with LOCK:
        LOG.clear()
    yield
    reset_cfg()


def _run(tmp_path, argv):
    outdir = tmp_path / "out"
    argv = list(argv) + ["--out", str(outdir), "--no-banner", "--no-progress",
                         "--no-color", "--max-rps", "0"]
    code = controller.run(build_parser().parse_args(argv))
    folders = sorted(outdir.glob("*"))
    return json.loads((folders[-1] / "findings.json").read_text())["findings"], code


def test_baseline_values_change_only_the_fuzzed_field():
    vals = {"page": "product", "id": "5"}
    assert baseline_values(["page", "id"], vals, "id") == {"page": "product", "id": "1"}
    assert baseline_values(["page", "id"], vals, "page") == {"page": "1", "id": "5"}
    assert baseline_values(["page", "id"], vals) == vals
    assert baseline_values(["page", "id"]) == {"page": "1", "id": "1"}


def test_harmless_get_param_is_not_sqli(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/list?page=product&id=5", "--checks", "sqli"])
    assert findings == []
    assert code == 0


def test_harmless_post_field_is_not_sqli(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/list", "--data", "page=product&id=5", "--checks", "sqli"])
    assert findings == []
    assert code == 0


def test_real_sqli_behind_another_param_is_still_found(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/shop?page=product&id=5", "--checks", "sqli"])
    assert {f["param"] for f in findings if f["type"] == "sqli_inj"} == {"id"}
    assert code == 1


def test_timing_baseline_keeps_the_other_values(app):
    # A slow page=product must be timed as page=product, not as page=1
    get_cfg()["sqli"]["timing_baseline_probes"] = 1
    ctx = controller.build_ctx(SimpleNamespace())
    fuzzer = BlindSQLiFuzzer(app, ctx=ctx, cfg=ctx.cfg)
    fuzzer.run_batch = lambda *a, **k: []
    fuzzer.payloads = ["' OR SLEEP(__TIME__)-- "]
    fuzzer.run({"forms": [{"url": f"{app}/list", "method": "GET", "form_fields": ["page", "id"],
                           "values": {"page": "product", "id": "5"}, "fuzz_only": {"id"}}]})
    sent = [f for _path, f in LOG if f]
    assert sent
    assert {f["page"] for f in sent} == {"product"}


def test_identical_baselines_are_fetched_once(app):
    # With nothing captured every field shares the same all-"1" request
    ctx = controller.build_ctx(SimpleNamespace())
    fuzzer = BlindSQLiFuzzer(app, ctx=ctx, cfg=ctx.cfg)
    calls = []
    ctx.base = SimpleNamespace(sqli_baseline=lambda *a, **k: calls.append(k["target"]) or ("", 200))
    bases = fuzzer.sqli_baselines(app, "GET", ["a", "b", "c"], ["a", "b", "c"], {})
    assert set(bases) == {"a", "b", "c"}
    assert len(calls) == 1
