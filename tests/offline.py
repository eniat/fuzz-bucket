"""
    A whole scan with the transport replaced by a function, for tests that need
    the pipeline but no server. The app gets the prepared request and returns
    (status, headers, body), or raises what requests would.
"""
import json
import sqlite3
from email.message import Message
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import requests
from requests.adapters import HTTPAdapter

from fuzzbucket.core import controller
from fuzzbucket.core.cli import build_parser


def query(req):
    return {k: v[0] for k, v in parse_qs(urlsplit(req.url).query, keep_blank_values=True).items()}


def form(req):
    body = req.body or ""
    body = body.decode() if isinstance(body, bytes) else body
    return {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}


def path(req):
    return urlsplit(req.url).path


def select(where, rows=8):
    """
        Names from a real SQLite table WHERE id <where>, or None on a SQL error.
    """
    db = sqlite3.connect(":memory:")
    try:
        db.execute("create table items (id int, name text)")
        db.executemany("insert into items values (?, ?)", [(1, f"item {n}") for n in range(rows)])
        return [name for name, in db.execute(f"select name from items where {where}")]
    except (sqlite3.Error, sqlite3.Warning):    # Python 3.10 has a Warning for a second statement
        return None
    finally:
        db.close()


def install(monkeypatch, app):
    """Answer every request with app(request). Returns the list they are kept in."""
    sent = []

    def send(self, request, **kwargs):
        sent.append(request)
        status, headers, body = app(request)
        res = requests.Response()
        res.status_code = status
        res.headers.update({"Content-Type": "text/html", **headers})
        res._content = body.encode()
        res.encoding = "utf-8"
        res.url = request.url
        res.request = request
        # Where requests looks for Set-Cookie
        message = Message()
        for name, value in headers.items():
            message[name] = value
        res.raw = SimpleNamespace(_original_response=SimpleNamespace(msg=message), headers=res.headers,
                                  close=lambda: None, release_conn=lambda: None)
        return res

    monkeypatch.setattr(HTTPAdapter, "send", send)
    return sent


def run_cli(argv):
    """Run a scan as the command line would. Returns its exit code."""
    return controller.run(build_parser().parse_args(
        [*argv, "--no-banner", "--no-progress", "--no-color", "--max-rps", "0"]))


def scan(monkeypatch, tmp_path, app, argv):
    """Run a scan against app. Returns its exit code, findings and requests."""
    sent = install(monkeypatch, app)
    code = run_cli([*argv, "--out", str(tmp_path)])
    reports = sorted(tmp_path.glob("*/findings.json"))
    data = json.loads(reports[-1].read_text()) if reports else {"findings": [], "summary": {}}
    return SimpleNamespace(code=code, findings=data["findings"], sent=sent,
                           incomplete=data["summary"].get("incomplete") or [])
