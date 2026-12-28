"""
    End-to-end tests for the engine paths with the least coverage: blind SQLi
    (boolean and timing) and stored XSS. The fixture app runs real SQL against
    an in-memory SQLite database, so an injection only "works" when the SQL
    really is injectable; each vulnerable route has a parameterised or escaped
    twin that must stay clean.
"""
import json
import sqlite3
import threading
import time
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from fuzzbucket.core import controller
from fuzzbucket.core.cli import build_parser

_DB_LOCK = threading.Lock()


def _db():
    con = sqlite3.connect(":memory:", check_same_thread=False)
    # MySQL-style SLEEP(n), so a timing payload really delays the query
    con.create_function("sleep", 1, lambda n: time.sleep(float(n)) or 0)
    con.execute("CREATE TABLE users (id INTEGER, name TEXT)")
    con.execute("INSERT INTO users VALUES (1, 'alice'), (2, 'bob')")
    return con


DB = _db()
GUESTBOOK = {"raw": [], "safe": []}


def _lookup(sql, params=()):
    with _DB_LOCK:
        try:
            return DB.execute(sql, params).fetchall(), None
        except sqlite3.Error as e:
            return [], e


def _form_page(path, entries, render):
    items = "".join(f"<li>{render(e)}</li>" for e in entries)
    return (f"<html><body><ul>{items}</ul>"
            f"<form method='post' action='{path}'><input name='msg'>"
            f"<input type='submit' name='post' value='Post'></form></body></html>")


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, code=200, headers=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _user_page(self, rows):
        # Generic wording on purpose: no SQL error text ever leaks, so only a
        # boolean or timing difference can reveal the injection.
        if rows:
            return self._send(f"<html><body><p>Welcome back, {escape(rows[0][0])}. Record found.</p></body></html>")
        return self._send("<html><body><p>No results found.</p></body></html>")

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        uid = q.get("id", "")
        if u.path == "/user":                     # injectable, errors hidden
            rows, _err = _lookup(f"SELECT name FROM users WHERE id = {uid}")
            return self._user_page(rows)
        if u.path == "/audit":                    # injectable, same page always
            _lookup(f"SELECT name FROM users WHERE id = {uid}")
            return self._send("<html><body><p>Request logged.</p></body></html>")
        if u.path == "/audit-early":              # the same, headers sent before the query runs
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html>")
            self.wfile.flush()
            _lookup(f"SELECT name FROM users WHERE id = {uid}")
            self.wfile.write(b"<body><p>Request logged.</p></body></html>")
            return None
        if u.path == "/user-safe":                # parameterised twin
            rows, _err = _lookup("SELECT name FROM users WHERE id = ?", (uid,))
            return self._user_page(rows)
        if u.path == "/guestbook":
            return self._send(_form_page("/guestbook", GUESTBOOK["raw"], lambda e: e))
        if u.path == "/guestbook-safe":
            return self._send(_form_page("/guestbook-safe", GUESTBOOK["safe"], escape))
        return self._send("not found", 404)

    def do_POST(self):
        u = urlparse(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        fields = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}
        if u.path in ("/guestbook", "/guestbook-safe"):
            key = "raw" if u.path == "/guestbook" else "safe"
            GUESTBOOK[key].append(fields.get("msg", ""))
            # Post/redirect/get: the stored entry only shows on the next GET
            return self._send("", 303, {"Location": u.path})
        if u.path == "/user":                     # same injectable lookup, POST body
            rows, _err = _lookup(f"SELECT name FROM users WHERE id = {fields.get('id', '')}")
            return self._user_page(rows)
        return self._send("ok")


@pytest.fixture(scope="module")
def app():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    host, port = srv.server_address
    yield f"http://{host}:{port}"
    srv.shutdown()


@pytest.fixture
def blind_wordlist(tmp_path):
    # One timing payload keeps the run to a few seconds
    p = tmp_path / "blind.txt"
    p.write_text("1 AND SLEEP(__TIME__)\n")
    return str(p)


def _run(tmp_path, argv):
    outdir = tmp_path / "out"
    argv = list(argv) + ["--out", str(outdir), "--no-banner", "--no-progress",
                         "--no-color", "--max-rps", "0"]
    code = controller.run(build_parser().parse_args(argv))
    folders = sorted(outdir.glob("*")) if outdir.exists() else []
    if not folders:
        return [], code
    return json.loads((folders[-1] / "findings.json").read_text()).get("findings", []), code


def _of(findings, ftype, param=None):
    return [f for f in findings if f["type"] == ftype and (param is None or f.get("param") == param)]


# --- blind SQLi ---------------------------------------------------------------

def test_boolean_blind_sqli_found_when_errors_are_hidden(app, tmp_path, blind_wordlist):
    findings, code = _run(tmp_path, [f"{app}/user?id=1", "--checks", "sqli-blind",
                                     "--swordlist", blind_wordlist])
    hits = [f for f in _of(findings, "sqli_blind", "id") if "blind_sql_boolean" in f["indicator"]]
    assert hits, f"boolean blind SQLi not found: {findings}"
    assert hits[0]["confidence"] == "confirmed"
    assert code == 1


def test_boolean_blind_sqli_in_post_body(app, tmp_path, blind_wordlist):
    findings, code = _run(tmp_path, [f"{app}/user", "-X", "POST", "--data", "id=1",
                                     "--checks", "sqli-blind", "--swordlist", blind_wordlist])
    hits = [f for f in _of(findings, "sqli_blind", "id") if "blind_sql_boolean" in f["indicator"]]
    assert hits and hits[0]["method"] == "POST", findings
    assert code == 1


@pytest.mark.parametrize("page", ["/audit", "/audit-early"])
def test_timing_blind_sqli_confirmed_when_page_never_changes(app, tmp_path, blind_wordlist, page):
    # /audit answers the same text whatever the query returns, so the boolean
    # pairs see nothing and only the SLEEP timing (scaled, re-confirmed) can.
    findings, code = _run(tmp_path, [f"{app}{page}?id=1", "--checks", "sqli-blind",
                                     "--swordlist", blind_wordlist])
    hits = _of(findings, "sqli_blind", "id")
    assert hits, f"timing blind SQLi not confirmed: {findings}"
    assert hits[0]["indicator"] == "blind_sql_timing"
    assert "1 AND SLEEP(1)" in hits[0]["payload_samples"]
    assert code == 1


def test_parameterised_query_gives_no_blind_finding(app, tmp_path, blind_wordlist):
    findings, code = _run(tmp_path, [f"{app}/user-safe?id=1", "--checks", "sqli-blind",
                                     "--swordlist", blind_wordlist])
    assert not _of(findings, "sqli_blind"), findings
    assert code == 0


# --- stored XSS ---------------------------------------------------------------

def test_stored_xss_found_on_revisit(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/guestbook", "-X", "POST", "--data", "msg=hello&post=Post",
                                     "--checks", "xss-stored", "-p", "msg"])
    hits = _of(findings, "xss_stored")
    assert hits, f"stored XSS not found: {findings}"
    assert hits[0]["param"] == "msg"
    assert code == 1


def test_escaped_guestbook_gives_no_stored_xss(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/guestbook-safe", "-X", "POST", "--data", "msg=hello&post=Post",
                                     "--checks", "xss-stored", "-p", "msg"])
    assert not _of(findings, "xss_stored"), findings
    assert code == 0
