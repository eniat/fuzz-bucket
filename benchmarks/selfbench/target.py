"""
    A small, self-contained deliberately-vulnerable web app for benchmarking.

    Every vulnerability here is documented in GROUND_TRUTH, and there are
    non-vulnerable "trap" endpoints that a tool should NOT flag (safe reflection,
    parameterised query, a WAF 403, a fixed-file download). This lets a harness
    score precision and recall against a known answer key, with no external
    target, database or Docker needed.

    Authorised testing only: this app exists to be attacked by your own tools.
"""

import re
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote_plus

PASSWD = "root:x:0:0:root:/root:/bin/bash"

# A real (tiny) SQLite backend so the SQLi endpoints are genuinely injectable,
# which lets sqlmap probe them fairly rather than against a regex stub.
_DB = sqlite3.connect(":memory:", check_same_thread=False)
_DB.execute("CREATE TABLE users (id INTEGER, uid INTEGER, name TEXT, balance INTEGER)")
_DB.execute("INSERT INTO users VALUES (1, 1, 'Alice Smith', 42)")
_DB.commit()
_DBLOCK = threading.Lock()


def _query(sql, params=()):
    with _DBLOCK:
        return _DB.execute(sql, params).fetchall()

# The answer key: (path, param, vuln class). Everything else is a false positive.
GROUND_TRUTH = [
    {"path": "/search", "param": "q", "class": "xss"},        # reflected into HTML text
    {"path": "/profile", "param": "name", "class": "xss"},    # reflected into an attribute
    {"path": "/item", "param": "id", "class": "sqli"},        # error-based
    {"path": "/report", "param": "uid", "class": "sqli"},     # boolean-based blind
    {"path": "/download", "param": "file", "class": "traversal"},
    {"path": "/ping", "param": "host", "class": "cmdi"},
    {"path": "/render", "param": "tpl", "class": "ssti"},
    {"path": "/go", "param": "next", "class": "redirect"},
]

# Trap endpoints: parameters that must NOT be reported as vulnerable.
TRAPS = [
    {"path": "/safe_reflect", "param": "msg"},   # reflected but HTML-encoded
    {"path": "/safe_id", "param": "id"},         # parameterised; quotes are safe
    {"path": "/static_file", "param": "file"},   # ignores the param, fixed file
    {"path": "/waf", "param": "id"},             # 403 on any quote (not SQLi)
]

# A page that links every endpoint, so a crawler discovers them all.
INDEX = "<html><body><h1>bench</h1>" + "".join(
    f"<a href='{e['path']}?{e['param']}=1'>{e['path']}</a> "
    for e in GROUND_TRUTH + TRAPS
) + "</body></html>"


def _html_escape(s):
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&#39;"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, code=200, headers=None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode(errors="ignore"))

    def do_GET(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        g = lambda k: unquote_plus(qs.get(k, [""])[0])

        if u.path in ("/", "/index"):
            return self._send(INDEX)

        # --- true vulnerabilities ---
        if u.path == "/search":                       # reflected XSS (HTML text)
            return self._send(f"<html><body>results for: {g('q')}</body></html>")
        if u.path == "/profile":                      # reflected XSS (attribute)
            return self._send(f'<html><body><input value="{g("name")}"></body></html>')
        if u.path == "/item":                         # SQLi, string context (quoted)
            v = g("id")
            try:
                rows = _query("SELECT name, balance FROM users WHERE id = '%s'" % v)
            except Exception as e:                    # real SQLite error -> error-based
                return self._send(f"<html>SQL error: {e}</html>")
            if rows:
                return self._send("<html>item owner: %s</html>" % _html_escape(str(rows[0][0])))
            return self._send("<html>no such item</html>")
        if u.path == "/report":                       # SQLi, numeric context (boolean/blind)
            v = g("uid")
            try:
                rows = _query("SELECT name FROM users WHERE uid = %s" % v)
            except Exception as e:
                return self._send(f"<html>SQL error: {e}</html>")
            if rows:
                return self._send("<html>Account found: %s. Welcome back.</html>"
                                  % _html_escape(str(rows[0][0])))
            return self._send("<html>No results found for that account.</html>")
        if u.path == "/download":                     # path traversal
            f = g("file")
            if "passwd" in f or "../" in f or "..\\" in f:
                return self._send(PASSWD)
            return self._send("<html>readme</html>")
        if u.path == "/ping":                         # command injection
            host = g("host")
            m = re.search(r"echo (Fz[0-9a-f]+)\$\(\((\d+)\*(\d+)\)\)(Fz[0-9a-f]+)", host)
            if m:
                return self._send("PING: %s%d%s" % (m.group(1), int(m.group(2)) * int(m.group(3)), m.group(4)))
            return self._send(f"<html>pinging {_html_escape(host)}</html>")  # escaped: cmdi only
        if u.path == "/render":                       # SSTI (Jinja-like)
            tpl = g("tpl")
            m = re.search(r"(Fz[0-9a-f]+)\{\{(\d+)\*(\d+)\}\}(Fz[0-9a-f]+)", tpl)
            if m:
                return self._send("<html>%s%d%s</html>" % (m.group(1), int(m.group(2)) * int(m.group(3)), m.group(4)))
            return self._send(f"<html>hello {_html_escape(tpl)}</html>")  # escaped: ssti only
        if u.path == "/go":                           # open redirect (CR/LF stripped: redirect only)
            nxt = g("next").replace("\r", "").replace("\n", "")
            if nxt:
                return self._send("redirecting", 302, headers={"Location": nxt})
            return self._send("<html>home</html>")

        # --- traps (must not be flagged) ---
        if u.path == "/safe_reflect":                 # encoded reflection, no XSS
            return self._send(f"<html>you said: {_html_escape(g('msg'))}</html>")
        if u.path == "/safe_id":                      # parameterised query: not injectable
            rows = _query("SELECT name FROM users WHERE id = ?", (g("id"),))
            return self._send("<html>%s</html>" % (_html_escape(str(rows[0][0])) if rows else "none"))
        if u.path == "/static_file":                  # ignores the param
            return self._send("<html>fixed content</html>")
        if u.path == "/waf":                          # WAF 403, not SQLi
            v = g("id")
            if "'" in v or '"' in v:
                return self._send("<html>403 Forbidden</html>", 403)
            return self._send("<html>ok</html>")

        return self._send("not found", 404)


def serve():
    """Start the target on a random port. Returns (base_url, shutdown_fn)."""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    host, port = srv.server_address
    return f"http://{host}:{port}", srv.shutdown


if __name__ == "__main__":
    base, _ = serve()
    print("target on", base)
    import time
    while True:
        time.sleep(3600)
