"""
    A second graded, self-contained deliberately-vulnerable web app, built to be
    SHAPED DIFFERENTLY from gradedbench/target.py so a scanner cannot be overfit
    to the first one. Everything is new: endpoint and parameter names, page
    structure, the SQL query positions (LIKE, ORDER BY, LIMIT, UNION, nested
    sub-query, time-based), the SSTI engines (ERB, Smarty, Freemarker on top of
    Jinja), the reflection contexts, the traversal styles (absolute path, null
    byte, Windows, double-encoding), the transports (nested JSON, JSON arrays,
    form bodies, header and cookie injection points, an auth-gated param, path
    segments) and the traps.

    It keeps the same four tiers, but weighted toward the harder ones, and the
    same guarantees and answer-key shape as gradedbench, so the same scoring
    pattern applies.

    EVERYTHING here is an in-process simulation. There is NO shell, subprocess,
    os.system/popen, eval/exec of user input, and NO real file is ever opened:

        - SQLi runs against a real in-memory SQLite backend (genuine injection in
          several query positions); time-based blind really sleeps for a parsed
          SLEEP(n), no DB function and no shell.
        - Command injection goes through the same tiny in-process interpreter as
          gradedbench (echo/id/whoami, separators and command substitution,
          $((a*b)) via a safe integer evaluator). No process is spawned.
        - SSTI substitutes into a template and evaluates arithmetic in several
          engine syntaxes with the safe integer evaluator. No real engine.
        - Path traversal resolves against a virtual in-memory file map with real
          posixpath normalisation. No real file is touched.
        - XSS reflects raw into each context for the true cases, encoded for the
          traps.
        - CRLF reflects into a response header composed manually; open redirect
          into a 302 Location.

    Authorised testing only: this app exists to be attacked by your own tools.
"""

import ast
import operator
import posixpath
import random
import re
import shlex
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, unquote_plus, urlparse

PASSWD = "root:x:0:0:root:/root:/bin/bash"
WIN_INI = "; for 16-bit app support\r\n[extensions]\r\nmp3=mplayer.exe"
BOOT_INI = "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)"

TIERS = (1, 2, 3, 4)

# Login credentials for the auth-gated tier-4 endpoint.
AUTH_USER, AUTH_PASS = "analyst", "s3cret-pw"


# ---------------------------------------------------------------------------
# Safe integer-arithmetic evaluator (shared by cmdi $((...)) and every SSTI
# engine). ast-based, integers and the basic operators only.
# ---------------------------------------------------------------------------

_BINOPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod,
    ast.Pow: operator.pow, ast.Div: operator.floordiv,
}
_UNOPS = {ast.UAdd: operator.pos, ast.USub: operator.neg}


def safe_int_eval(expr):
    return _eval_node(ast.parse(expr.strip(), mode="eval").body)


def _eval_node(node):
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool) or not isinstance(node.value, int):
            raise ValueError("non-integer constant")
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in _BINOPS:
        a, b = _eval_node(node.left), _eval_node(node.right)
        if isinstance(node.op, ast.Pow) and (abs(a) > 10000 or abs(b) > 64):
            raise ValueError("exponent too large")
        if isinstance(node.op, (ast.FloorDiv, ast.Div, ast.Mod)) and b == 0:
            raise ValueError("division by zero")
        return _BINOPS[type(node.op)](a, b)
    if isinstance(node, ast.UnaryOp) and type(node.op) in _UNOPS:
        return _UNOPS[type(node.op)](_eval_node(node.operand))
    raise ValueError("unsupported expression")


# ---------------------------------------------------------------------------
# In-process command interpreter (NOT a shell). Same contract as gradedbench.
# ---------------------------------------------------------------------------

_ARITH = re.compile(r"\$\(\((.*?)\)\)")
_SEP = re.compile(r"\|\||&&|;|\||\n")
_BACKTICK = re.compile(r"`([^`]*)`")


def _expand_word(word):
    def repl(m):
        try:
            return str(safe_int_eval(m.group(1)))
        except Exception:
            return m.group(0)
    return _ARITH.sub(repl, word)


def _run_simple(tokens):
    if not tokens:
        return ""
    cmd, args = tokens[0], [_expand_word(a) for a in tokens[1:]]
    if cmd == "echo":
        return " ".join(args)
    if cmd == "id":
        return "uid=0(root) gid=0(root) groups=0(root)"
    if cmd == "whoami":
        return "root"
    if cmd in ("sleep", "ping", "dig", "nslookup", "host", "git", "convert"):
        if args:
            return "%s: %s" % (cmd, " ".join(args))
        return "%s: usage" % cmd
    if args:
        return "%s: %s: not found" % (cmd, " ".join(args))
    return ""


def _dollar_subst(cmdline, depth):
    out, i, n = [], 0, len(cmdline)
    while i < n:
        if cmdline[i] == "$" and i + 1 < n and cmdline[i + 1] == "(" and \
                not (i + 2 < n and cmdline[i + 2] == "("):
            dp, j = 0, i + 1
            while j < n:
                if cmdline[j] == "(":
                    dp += 1
                elif cmdline[j] == ")":
                    dp -= 1
                    if dp == 0:
                        break
                j += 1
            if j < n:
                out.append(sim_shell(cmdline[i + 2:j], depth + 1))
                i = j + 1
                continue
        out.append(cmdline[i])
        i += 1
    return "".join(out)


def sim_shell(cmdline, depth=0):
    if depth > 4:
        return ""
    prev = None
    while prev != cmdline:
        prev = cmdline
        cmdline = _dollar_subst(cmdline, depth)
        cmdline = _BACKTICK.sub(lambda m: sim_shell(m.group(1), depth + 1), cmdline)
    out = []
    for segment in _SEP.split(cmdline):
        segment = segment.strip()
        if not segment:
            continue
        try:
            tokens = shlex.split(segment, posix=True)
        except ValueError:
            tokens = segment.split()
        out.append(_run_simple(tokens))
    return " ".join(p for p in out if p)


# ---------------------------------------------------------------------------
# SSTI engines: substitute into a template, then evaluate arithmetic in the
# requested engine syntax with the safe integer evaluator.
# ---------------------------------------------------------------------------

_ENGINE_PATTERNS = {
    "jinja": re.compile(r"\{\{(.*?)\}\}"),            # {{ a*b }}
    "dollar": re.compile(r"\$\{(.*?)\}"),             # ${ a*b }  (Freemarker/JSP-EL)
    "erb": re.compile(r"<%=(.*?)%>"),                 # <%= a*b %> (ERB)
    "smarty": re.compile(r"\{([0-9 +\-*/%()]+?)\}"),  # { a*b }   (Smarty, digits/ops only)
    "razor": re.compile(r"@\((.*?)\)"),               # @( a*b )  (Razor)
}


def render_template(value, engines):
    """
        Evaluate the given engine syntaxes in the value, then HTML-escape what
        remains. Evaluating first lets an engine whose delimiters use < or >
        (ERB's <%= %>) work; escaping afterwards keeps this a pure SSTI sink and
        not also an XSS one, since an evaluated expression is just digits and an
        un-evaluated payload is escaped. A block that is not integer arithmetic
        is left literal (plain reflection), then escaped.
    """
    def repl(m):
        try:
            return str(safe_int_eval(m.group(1)))
        except Exception:
            return m.group(0)
    out = value
    for eng in engines:
        out = _ENGINE_PATTERNS[eng].sub(repl, out)
    return "<html><body><h2>preview</h2><div>%s</div></body></html>" % _html_escape(out)


# ---------------------------------------------------------------------------
# Virtual file map with real posixpath normalisation (+ Windows-style helper).
# ---------------------------------------------------------------------------

VROOT = "/var/app/data"
VFS = {
    "/var/app/data/notice.txt": "scheduled maintenance on sunday",
    "/var/app/data/logo.svg": "<svg></svg>",
    "/etc/passwd": PASSWD,
    "/etc/shadow": "root:*:0:0:99999:7:::",
    "C:/windows/win.ini": WIN_INI,
    "C:/boot.ini": BOOT_INI,
}


def vfs_read(user_path):
    """Resolve against the virtual root with genuine posixpath normalisation."""
    up = user_path.split("\x00", 1)[0]                      # null-byte truncation
    if up.startswith("/"):
        full = posixpath.normpath(up)                        # absolute path
    else:
        full = posixpath.normpath(posixpath.join(VROOT, up))
    return VFS.get(full)


def vfs_read_windows(user_path):
    """Windows-flavoured resolution: backslashes, drive-rooted virtual map."""
    up = user_path.split("\x00", 1)[0].replace("\\", "/")
    full = up if re.match(r"(?i)^[a-z]:/", up) else "C:/inetpub/wwwroot/" + up
    # normalise while preserving the leading drive letter (posixpath would
    # otherwise treat "C:" as an ordinary path segment and drop it).
    md = re.match(r"(?i)^([a-z]:)(/.*)$", full)
    if md:
        return VFS.get(md.group(1) + posixpath.normpath(md.group(2)))
    return VFS.get(posixpath.normpath(full))


# ---------------------------------------------------------------------------
# Real in-memory SQLite backend.
# ---------------------------------------------------------------------------

_DB = sqlite3.connect(":memory:", check_same_thread=False)
_DB.execute("CREATE TABLE users (id INTEGER, uid INTEGER, name TEXT, token TEXT)")
_DB.execute("INSERT INTO users VALUES (1,1,'Alice','t-alice'),(2,2,'Bob','t-bob')")
_DB.execute("CREATE TABLE products (pid INTEGER, title TEXT, price INTEGER, stock INTEGER)")
_DB.execute("INSERT INTO products VALUES (1,'Widget',10,5),(2,'Gadget',20,0),(3,'Gizmo',30,8)")
_DB.commit()
_DBLOCK = threading.Lock()


def _query(sql, params=()):
    with _DBLOCK:
        return _DB.execute(sql, params).fetchall()


_SLEEP_RE = re.compile(r"(?i)(?:sleep|pg_sleep)\s*\(\s*(\d+)")
_WAITFOR_RE = re.compile(r"(?i)waitfor\s+delay\s+'[0:]*(\d+)")


def _requested_sleep(value):
    """Seconds a time-based payload asked the DB to sleep (capped), else None."""
    m = _SLEEP_RE.search(value) or _WAITFOR_RE.search(value)
    if not m:
        return None
    return min(int(m.group(1)), 6)


def _html_escape(s):
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&#39;"))


def _attr_escape(s):
    # Attribute-safe: only quotes and angle brackets need neutralising here.
    return s.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")


# ---------------------------------------------------------------------------
# The answer key. Same shape as gradedbench, with more `access` kinds:
#   query | encoded | json | pathseg | stored | mine | header | cookie | auth
# ---------------------------------------------------------------------------

def _g(tier, method, path, param, cls, access="query", **extra):
    d = {"tier": tier, "method": method, "path": path, "param": param,
         "class": cls, "access": access}
    d.update(extra)
    return d


GROUND_TRUTH = [
    # ---- Tier 1 (6): easy, but new shapes ----
    _g(1, "GET", "/t1/lookup", "term", "sqli"),        # LIKE string context
    _g(1, "GET", "/t1/greet", "who", "xss"),           # HTML text
    _g(1, "GET", "/t1/fetch", "path", "traversal"),    # absolute-path read
    _g(1, "GET", "/t1/run", "cmd", "cmdi"),            # base nslookup
    _g(1, "GET", "/t1/tmpl", "expr", "ssti", engine="erb"),
    _g(1, "GET", "/t1/out", "dest", "redirect"),

    # ---- Tier 2 (10): real-app responses ----
    _g(2, "GET", "/t2/orders", "sort", "sqli"),        # ORDER BY, 500 error
    _g(2, "GET", "/t2/account", "uid", "sqli"),        # boolean, nonce + jitter
    _g(2, "GET", "/t2/bio", "html", "xss"),            # unquoted attribute
    _g(2, "GET", "/t2/snippet", "code", "xss"),        # <script> string
    _g(2, "GET", "/t2/doc", "file", "traversal"),      # null-byte truncation
    _g(2, "GET", "/t2/resolve", "host", "cmdi"),       # base dig
    _g(2, "GET", "/t2/preview", "page", "ssti", engine="dollar"),
    _g(2, "GET", "/t2/link", "url", "redirect"),       # body (meta/JS) redirect
    _g(2, "GET", "/t2/lang", "loc", "crlf"),
    _g(2, "GET", "/t2/notes", "c", "xss", access="stored"),

    # ---- Tier 3 (16): filtering / encoding, harder ----
    _g(3, "GET", "/t3/find", "q", "sqli"),             # strips UNION/SELECT once
    _g(3, "GET", "/t3/rank", "n", "sqli"),             # LIMIT, strips spaces
    _g(3, "GET", "/t3/msg", "text", "xss"),            # strips script/onerror/onload
    _g(3, "GET", "/t3/tplview", "tpl", "ssti", engine="smarty"),  # strips {{ }}
    _g(3, "GET", "/t3/file", "p", "traversal"),        # strips ../ once (nested bypass)
    _g(3, "GET", "/t3/winfile", "p", "traversal", win=True),      # Windows backslash
    _g(3, "GET", "/t3/exec", "arg", "cmdi"),           # strips ; | & (substitution)
    _g(3, "GET", "/t3/jump", "to", "redirect"),        # blocks http(s):// prefix
    _g(3, "GET", "/t3/reflect", "x", "xss"),           # strips double quote (attr)
    _g(3, "GET", "/t3/seek", "kw", "sqli", access="encoded", tamper="doubleurlencode"),  # WAF then 2nd decode
    _g(3, "GET", "/t3/calc", "v", "ssti", engine="erb"),         # strips whitespace
    _g(3, "GET", "/t3/hdr", "ref", "crlf"),            # strips raw CRLF, folds overlong
    _g(3, "GET", "/t3/wall", "c", "xss", access="stored"),       # stored, strips <script
    _g(3, "GET", "/t3/delay", "id", "sqli", timing=True),        # time-based blind
    _g(3, "GET", "/t3/shell", "host", "cmdi", quoted=True),      # value in double quotes
    _g(3, "GET", "/t3/read", "file", "traversal"),     # strips leading / and ../ once

    # ---- Tier 4 (18): alternative transports, hardest ----
    _g(4, "POST", "/t4/api/search", "filter.name", "sqli", access="json",
       body='{"filter": {"name": "a", "limit": 10}, "page": 1}'),
    _g(4, "POST", "/t4/api/bulk", "items.0.q", "sqli", access="json",
       body='{"items": [{"q": "a"}, {"q": "b"}], "mode": "all"}'),
    _g(4, "POST", "/t4/api/render", "template", "ssti", access="json",
       body='{"template": "hi", "lang": "en"}', engine="jinja"),
    _g(4, "POST", "/t4/api/echo", "msg", "xss", access="json",
       body='{"msg": "hi", "fmt": "html"}'),
    _g(4, "POST", "/t4/api/ping", "host", "cmdi", access="json",
       body='{"host": "localhost", "count": 1}'),
    _g(4, "POST", "/t4/comment", "body", "xss", access="form",
       body="author=anon&body=hi"),              # urlencoded form, stored-ish reflect
    _g(4, "GET", "/t4/files2", "PATH", "traversal", access="pathseg",
       url="/t4/files2/FUZZ"),
    _g(4, "GET", "/t4/assets", "PATH", "traversal", access="pathseg",
       url="/t4/assets/FUZZ", double=True),      # path segment, double-decoded
    _g(4, "GET", "/t4/track", "X-Forwarded-For", "sqli", access="header"),
    _g(4, "GET", "/t4/agent", "User-Agent", "xss", access="header"),
    _g(4, "GET", "/t4/session", "sid", "sqli", access="cookie"),
    _g(4, "GET", "/t4/prefs", "theme", "xss", access="cookie"),
    _g(4, "GET", "/t4/dashboard", "widget", "xss", access="auth"),   # behind login
    _g(4, "GET", "/t4/api", "trace", "cmdi", access="mine"),         # mine-only param
    _g(4, "GET", "/t4/crlf", "loc", "crlf", access="query"),         # Set-Cookie reflection
    _g(4, "GET", "/t4/go", "next", "redirect", access="encoded", tamper="doubleurlencode"),
    _g(4, "POST", "/t4/api/tpl2", "doc", "ssti", access="json",
       body='{"doc": "x", "opts": {"cache": false}}', engine="razor"),
    _g(4, "GET", "/t4/view", "name", "xss"),           # reflected into href attribute
]

# Traps: varied precision stressors, several per tier, new kinds vs gradedbench.
TRAPS = [
    # Tier 1
    {"tier": 1, "method": "GET", "path": "/t1/age", "param": "y", "access": "query",
     "note": "benign 500 from int() on bad input (not SQL)"},
    {"tier": 1, "method": "GET", "path": "/t1/show", "param": "msg", "access": "query",
     "note": "attribute-encoded reflection (quotes escaped)"},
    {"tier": 1, "method": "GET", "path": "/t1/home", "param": "to", "access": "query",
     "note": "always 302 to a fixed internal path, ignores input"},
    {"tier": 1, "method": "GET", "path": "/t1/calc0", "param": "e", "access": "query",
     "note": "echoes $((a*b)) literally, no evaluation (not cmdi/ssti)"},
    # Tier 2
    {"tier": 2, "method": "GET", "path": "/t2/banner", "param": "id", "access": "query",
     "note": "page always contains root:x:0:0 in baseline (not traversal)"},
    {"tier": 2, "method": "GET", "path": "/t2/status", "param": "id", "access": "query",
     "note": "generic 500 stack trace, no SQL signature"},
    {"tier": 2, "method": "GET", "path": "/t2/mirror", "param": "s", "access": "query",
     "note": "reflection JS-string-escaped inside <script> (no break-out)"},
    {"tier": 2, "method": "GET", "path": "/t2/slow", "param": "id", "access": "query",
     "note": "randomly slow, unrelated to input (not time-based SQLi)"},
    {"tier": 2, "method": "GET", "path": "/t2/find0", "param": "q", "access": "query",
     "note": "parameterised LIKE query, quotes safe"},
    # Tier 3
    {"tier": 3, "method": "GET", "path": "/t3/noise", "param": "id", "access": "query",
     "note": "content changes every request; both success and failure words appear"},
    {"tier": 3, "method": "GET", "path": "/t3/block", "param": "id", "access": "query",
     "note": "403 on any quote or angle bracket (WAF, not a bug)"},
    {"tier": 3, "method": "GET", "path": "/t3/safe", "param": "redir", "access": "query",
     "note": "302 only to same-site allowlisted paths"},
    {"tier": 3, "method": "GET", "path": "/t3/sethdr", "param": "v", "access": "query",
     "note": "reflects into a header but strips all CR/LF (not CRLF)"},
    # Tier 4
    {"tier": 4, "method": "POST", "path": "/t4/api/safe", "param": "q", "access": "json",
     "body": '{"q": "a"}', "note": "JSON leaf used in a parameterised query"},
    {"tier": 4, "method": "GET", "path": "/t4/static2", "param": "PATH", "access": "pathseg",
     "url": "/t4/static2/FUZZ", "note": "path segment ignored, fixed file"},
    {"tier": 4, "method": "GET", "path": "/t4/head", "param": "X-Request-Id", "access": "header",
     "note": "header reflected but HTML-encoded (not XSS)"},
]


# ---------------------------------------------------------------------------
# Index pages + a tier-4 app.js referencing the mine-only parameter.
# ---------------------------------------------------------------------------

def _index_html(tier):
    links = []
    for e in GROUND_TRUTH + TRAPS:
        if e["tier"] != tier or e.get("access") in ("json", "pathseg", "header",
                                                     "cookie", "auth", "form"):
            continue
        if e.get("access") == "stored":
            links.append("<form action='%s' method='get'>"
                         "<input name='%s'><button>post</button></form>"
                         % (e["path"], e["param"]))
            continue
        if e.get("access") == "mine":
            links.append("<a href='%s?q=1'>%s</a>" % (e["path"], e["path"]))
            continue
        links.append("<a href='%s?%s=1'>%s</a>" % (e["path"], e["param"], e["path"]))
    if tier == 4:
        links.append("<a href='/t4/files2/notice.txt'>files2</a>")
        links.append("<a href='/t4/assets/logo.svg'>assets</a>")
        links.append("<a href='/t4/static2/x'>static2</a>")
        links.append("<a href='/t4/login'>login</a>")
        links.append("<script src='/t4/app.js'></script>")
    return ("<html><body><h1>bench2 tier %d</h1>" % tier) + " ".join(links) + "</body></html>"


APP_JS = """
// tier-4 console client
(function () {
  var qs = new URLSearchParams(location.search);
  var trace = qs.get('trace');            // mine-only diagnostic parameter
  fetch('/t4/api?q=' + encodeURIComponent(qs.get('q') || '1')
        + '&trace=' + encodeURIComponent(trace || 'off'))
    .then(function (r) { return r.text(); });
})();
"""


# ---------------------------------------------------------------------------
# Tier-3 WAF-style input filters.
# ---------------------------------------------------------------------------

def _strip_once(v, needles):
    for n in needles:
        v = v.replace(n, "")
    return v


def _nonce():
    return "r%08x" % random.randrange(1 << 32)


# ---------------------------------------------------------------------------
# HTTP handler.
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    @staticmethod
    def _latin1(v):
        return str(v).encode("latin-1", "ignore").decode("latin-1")

    def _send(self, body, code=200, headers=None, ctype="text/html"):
        data = body.encode(errors="ignore")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, self._latin1(v))
        self.end_headers()
        self.wfile.write(data)
        return True     # answered: _dispatch must not send a second response

    def _send_raw_header(self, header_name, value, strip_crlf=False):
        if strip_crlf:
            value = value.replace("\r", "").replace("\n", "")
        body = b"<html><body>ok</body></html>"
        raw = ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
               "Content-Length: %d\r\n%s: %s\r\nConnection: close\r\n\r\n"
               % (len(body), header_name, value))
        try:
            self.wfile.write(raw.encode("latin-1", "ignore") + body)
        except Exception:
            self._send("<html>err</html>")
        self.close_connection = True
        return True

    # -- request helpers ----------------------------------------------------

    def _cookies(self):
        raw = self.headers.get("Cookie") or ""
        out = {}
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = unquote(v.strip())
        return out

    def _read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length).decode(errors="ignore") if length else ""

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    # -- dispatch -----------------------------------------------------------

    def _dispatch(self, method):
        u = urlparse(self.path)
        path = u.path
        qs = parse_qs(u.query, keep_blank_values=True)
        def g(k):
            return qs.get(k, [""])[0]

        if path in ("/", "/index"):
            return self._send(_index_html(1))
        for t in TIERS:
            if path in ("/t%d" % t, "/t%d/" % t):
                return self._send(_index_html(t))
        if path == "/t4/app.js":
            return self._send(APP_JS, ctype="application/javascript")

        # ---- tier 4 transports / special routes ----
        if path.startswith("/t4/"):
            r = self._tier4(method, path, qs, g)
            if r is not None:
                return r

        # ---- tier-prefixed simple endpoints ----
        m = re.match(r"^/t([1-4])(/.+)$", path)
        if not m:
            return self._send("not found", 404)
        tier, leaf = int(m.group(1)), m.group(2)
        route = self._ROUTES.get(leaf)
        if route:
            return route(self, g, tier)
        return self._send("not found", 404)

    # -- tier flavouring ----------------------------------------------------

    def _jitter(self, tier):
        if tier == 2:
            time.sleep(random.uniform(0.002, 0.02))

    def _wrap(self, tier, inner):
        if tier == 2:
            return "<html><body><!-- %s -->%s</body></html>" % (_nonce(), inner)
        return "<html><body>%s</body></html>" % inner

    # ============================ SQLi =====================================

    def _sqli_like(self, g, tier):                      # /t1/lookup  LIKE string
        self._jitter(tier)
        v = g("term")
        try:
            rows = _query("SELECT name FROM users WHERE name LIKE '%%%s%%'" % v)
        except Exception as e:
            return self._send("<html>SQL error: %s</html>" % e,
                              code=500 if tier >= 2 else 200)
        return self._send(self._wrap(tier, "matches: %d" % len(rows)))

    def _sqli_order(self, g, tier):                     # /t2/orders  ORDER BY
        self._jitter(tier)
        v = g("sort")
        try:
            rows = _query("SELECT title FROM products ORDER BY %s" % v)
        except Exception as e:
            extra = ("<!-- %s -->" % _nonce()) if tier >= 2 else ""
            return self._send("<html>%sSQL error: %s</html>" % (extra, e),
                              code=500 if tier >= 2 else 200)
        return self._send(self._wrap(tier, "ordered: " + ",".join(r[0] for r in rows)))

    def _sqli_bool(self, g, tier):                      # /t2/account numeric boolean
        self._jitter(tier)
        v = g("uid")
        extra = ("<!-- %s -->" % _nonce()) if tier >= 2 else ""
        try:
            rows = _query("SELECT name FROM users WHERE uid = %s" % v)
        except Exception as e:
            return self._send("<html>%sSQL error: %s</html>" % (extra, e),
                              code=500 if tier >= 2 else 200)
        if rows:
            return self._send("<html>%sAccount active. Welcome back, member.</html>" % extra)
        return self._send("<html>%sNo matching account was found.</html>" % extra)

    def _sqli_find(self, g, tier):                      # /t3/find strips UNION/SELECT once
        v = _strip_once(g("q"), ["UNION", "SELECT", "union", "select"])
        try:
            rows = _query("SELECT title FROM products WHERE title = '%s'" % v)
        except Exception as e:
            return self._send("<html>SQL error: %s</html>" % e, code=500)
        return self._send(self._wrap(tier, "found: %d" % len(rows)))

    def _sqli_rank(self, g, tier):                      # /t3/rank LIMIT, strips spaces
        v = g("n").replace(" ", "")
        try:
            rows = _query("SELECT title FROM products LIMIT %s" % v)
        except Exception as e:
            return self._send("<html>SQL error: %s</html>" % e, code=500)
        return self._send(self._wrap(tier, "top: " + ",".join(r[0] for r in rows)))

    def _sqli_seek(self, g, tier):                      # /t3/seek WAF then second decode
        raw = g("kw")
        if "'" in raw or '"' in raw:                    # WAF blocks a raw quote
            return self._send("<html>403 blocked</html>", code=403)
        v = unquote(raw)                                # second decode (double-encoding)
        try:
            rows = _query("SELECT title FROM products WHERE title = '%s'" % v)
        except Exception as e:
            return self._send("<html>SQL error: %s</html>" % e, code=500)
        return self._send(self._wrap(tier, "seek: %d" % len(rows)))

    def _sqli_delay(self, g, tier):                     # /t3/delay time-based blind
        v = g("id")
        napping = _requested_sleep(v)
        if napping:
            time.sleep(napping + random.uniform(0, 0.05))   # genuine delay + jitter
        try:
            rows = _query("SELECT name FROM users WHERE id = %s" %
                          (v if v.isdigit() else "1"))
        except Exception:
            rows = []
        return self._send(self._wrap(tier, "lookup done (%d)" % len(rows)))

    # ============================ XSS ======================================

    def _xss_text(self, g, tier, param="who", wrap="hello %s"):
        self._jitter(tier)
        return self._send(self._wrap(tier, wrap % g(param)))        # raw into HTML text

    def _xss_unquoted(self, g, tier):                   # /t2/bio
        self._jitter(tier)
        return self._send(self._wrap(tier, "<div class=%s>bio</div>" % g("html")))

    def _xss_script(self, g, tier):                     # /t2/snippet
        self._jitter(tier)
        return self._send(self._wrap(tier, "<script>var s=\"%s\";render(s);</script>" % g("code")))

    def _xss_msg(self, g, tier):                        # /t3/msg filtered
        v = _strip_once(g("text"), ["script", "onerror"])
        return self._send(self._wrap(tier, "note: %s" % v))

    def _xss_reflect(self, g, tier):                    # /t3/reflect strips double quote
        v = g("x").replace('"', "")
        return self._send(self._wrap(tier, '<input value="%s">' % v))

    def _xss_href(self, g, tier):                       # /t4/view into href attribute
        self._jitter(tier)
        return self._send(self._wrap(tier, "<a href=\"%s\">profile</a>" % g("name")))

    _STORE = {}

    def _xss_stored(self, g, tier, param="c", strip=None):
        self._jitter(tier)
        v = g(param)
        if v:
            if strip:
                v = _strip_once(v, strip)
            key = (tier, param)
            Handler._STORE.setdefault(key, [])
            Handler._STORE[key].append(v)
            Handler._STORE[key] = Handler._STORE[key][-20:]
        entries = Handler._STORE.get((tier, param), [])
        body = "wall:" + "".join("<p>%s</p>" % e for e in entries)
        return self._send(self._wrap(tier, body))

    # ============================ traversal ================================

    def _trav(self, g, tier, param="file", strip=None, win=False):
        self._jitter(tier)
        v = g(param)
        if strip:
            v = _strip_once(v, strip)
        content = vfs_read_windows(v) if win else vfs_read(v)
        if content is not None:
            return self._send(content, ctype="text/plain")
        return self._send("<html>not found</html>", code=404)

    # ============================ cmdi =====================================

    def _cmdi(self, g, tier, param="cmd", base="nslookup", strip=None, quoted=False):
        self._jitter(tier)
        v = g(param)
        if strip:
            v = _strip_once(v, strip)
        cmdline = "%s \"%s\"" % (base, v) if quoted else "%s %s" % (base, v)
        return self._send(self._wrap(tier, "result: " + _html_escape(cmdline.split(" ", 1)[0])
                                     + " " + sim_shell(cmdline)))

    # ============================ ssti =====================================

    def _ssti(self, g, tier, param, engines, strip_ws=False):
        self._jitter(tier)
        v = g(param)
        if strip_ws:
            v = v.replace(" ", "")
        return self._send(render_template(v, engines))

    # ============================ redirect =================================

    def _redir_header(self, g, tier, param="dest", block_scheme=False):
        self._jitter(tier)
        nxt = g(param).replace("\r", "").replace("\n", "")
        if block_scheme and re.match(r"(?i)^https?://", nxt):
            return self._send("<html>blocked</html>", code=400)
        if nxt:
            return self._send("redirecting", code=302, headers={"Location": nxt})
        return self._send(self._wrap(tier, "home"))

    def _redir_body(self, g, tier):                     # /t2/link body (meta/JS) redirect
        self._jitter(tier)
        url = g("url").replace("\r", "").replace("\n", "")
        body = ("<html><head><meta http-equiv='refresh' content='0;url=%s'></head>"
                "<body><script>window.location='%s'</script>go</body></html>" % (url, url))
        return self._send(body)

    # ============================ crlf =====================================

    def _crlf_lang(self, g, tier):                      # /t2/lang
        self._jitter(tier)
        return self._send_raw_header("X-Content-Language", g("loc"))

    def _crlf_fold(self, g, tier):                      # /t3/hdr strip raw CRLF, fold overlong
        v = g("ref").replace("\r", "").replace("\n", "")
        v = v.replace("\u560a", "\r").replace("\u560d", "\n")   # overlong-UTF8 fold
        return self._send_raw_header("X-Pref", v)

    # ============================ traps ====================================

    def _trap_int500(self, g, tier):                    # /t1/age
        try:
            y = int(g("y"))
        except ValueError:
            return self._send("<html>500 invalid literal for int(): %s</html>"
                              % _html_escape(g("y")), code=500)
        return self._send(self._wrap(tier, "age %d" % y))

    def _trap_attr_enc(self, g, tier):                  # /t1/show
        return self._send(self._wrap(tier, '<input value="%s">' % _attr_escape(g("msg"))))

    def _trap_fixed_redir(self, g, tier):               # /t1/home
        return self._send("go", code=302, headers={"Location": "/t%d/" % tier})

    def _trap_literal_arith(self, g, tier):             # /t1/calc0
        return self._send(self._wrap(tier, "expr = %s" % _html_escape(g("e"))))

    def _trap_baseline_passwd(self, g, tier):           # /t2/banner
        self._jitter(tier)
        return self._send(self._wrap(tier, "motd: %s (id %s)" % (PASSWD, _html_escape(g("id")))))

    def _trap_stack500(self, g, tier):                  # /t2/status
        self._jitter(tier)
        return self._send("<html>500 Traceback: KeyError at line 42 in handler</html>", code=500)

    def _trap_js_escaped(self, g, tier):                # /t2/mirror
        self._jitter(tier)
        v = g("s").replace("\\", "\\\\").replace('"', '\\"').replace("<", "\\u003c").replace(">", "\\u003e")
        return self._send(self._wrap(tier, "<script>var m=\"%s\";</script>" % v))

    def _trap_random_slow(self, g, tier):               # /t2/slow
        time.sleep(random.uniform(0.0, 0.4))            # random, not input-driven
        return self._send(self._wrap(tier, "loaded"))

    def _trap_param_like(self, g, tier):                # /t2/find0
        self._jitter(tier)
        rows = _query("SELECT title FROM products WHERE title LIKE ?", ("%" + g("q") + "%",))
        return self._send(self._wrap(tier, "hits %d" % len(rows)))

    def _trap_noise(self, g, tier):                     # /t3/noise
        words = random.choice(["welcome exists found", "invalid missing not found"])
        return self._send(self._wrap(tier, "%s %s" % (words, _nonce())))

    def _trap_block(self, g, tier):                     # /t3/block
        v = g("id")
        if re.search(r"['\"<>]", v):
            return self._send("<html>403 Forbidden</html>", code=403)
        return self._send(self._wrap(tier, "ok"))

    def _trap_same_site(self, g, tier):                 # /t3/safe
        v = g("redir")
        if v.startswith("/") and not v.startswith("//"):
            return self._send("go", code=302, headers={"Location": v})
        return self._send(self._wrap(tier, "stay"))

    def _trap_strip_crlf(self, g, tier):                # /t3/sethdr
        return self._send_raw_header("X-Echo", g("v"), strip_crlf=True)

    # -- routing table (simple tier-prefixed endpoints) ---------------------

    _ROUTES = {
        # tier 1
        "/lookup": _sqli_like,
        "/greet": lambda s, g, t: s._xss_text(g, t, "who", "hello %s"),
        "/fetch": lambda s, g, t: s._trav(g, t, "path"),
        "/run": lambda s, g, t: s._cmdi(g, t, "cmd", "nslookup"),
        "/tmpl": lambda s, g, t: s._ssti(g, t, "expr", ["erb"]),
        "/out": lambda s, g, t: s._redir_header(g, t, "dest"),
        "/age": _trap_int500,
        "/show": _trap_attr_enc,
        "/home": _trap_fixed_redir,
        "/calc0": _trap_literal_arith,
        # tier 2
        "/orders": _sqli_order,
        "/account": _sqli_bool,
        "/bio": _xss_unquoted,
        "/snippet": _xss_script,
        "/doc": lambda s, g, t: s._trav(g, t, "file"),
        "/resolve": lambda s, g, t: s._cmdi(g, t, "host", "dig"),
        "/preview": lambda s, g, t: s._ssti(g, t, "page", ["dollar"]),
        "/link": _redir_body,
        "/lang": _crlf_lang,
        "/notes": lambda s, g, t: s._xss_stored(g, t, "c"),
        "/banner": _trap_baseline_passwd,
        "/status": _trap_stack500,
        "/mirror": _trap_js_escaped,
        "/slow": _trap_random_slow,
        "/find0": _trap_param_like,
        # tier 3
        "/find": _sqli_find,
        "/rank": _sqli_rank,
        "/msg": _xss_msg,
        "/tplview": lambda s, g, t: s._ssti(g, t, "tpl", ["smarty"]),
        "/file": lambda s, g, t: s._trav(g, t, "p", strip=["../"]),
        "/winfile": lambda s, g, t: s._trav(g, t, "p", strip=["../"], win=True),
        "/exec": lambda s, g, t: s._cmdi(g, t, "arg", "git", strip=[";", "|", "&"]),
        "/jump": lambda s, g, t: s._redir_header(g, t, "to", block_scheme=True),
        "/reflect": _xss_reflect,
        "/seek": _sqli_seek,
        "/calc": lambda s, g, t: s._ssti(g, t, "v", ["erb"], strip_ws=True),
        "/hdr": _crlf_fold,
        "/wall": lambda s, g, t: s._xss_stored(g, t, "c", strip=["<script"]),
        "/delay": _sqli_delay,
        "/shell": lambda s, g, t: s._cmdi(g, t, "host", "dig", quoted=True),
        "/read": lambda s, g, t: s._trav(g, t, "file", strip=["../", "..\\\\"]),
        "/noise": _trap_noise,
        "/block": _trap_block,
        "/safe": _trap_same_site,
        "/sethdr": _trap_strip_crlf,
    }

    # -- tier 4 (transports) ------------------------------------------------

    def _tier4(self, method, path, qs, g):
        import json

        if path == "/t4/view":
            return self._xss_href(g, 4)
        if path == "/t4/crlf":
            return self._send_raw_header("Set-Cookie", "pref=" + g("loc"))
        if path == "/t4/go":
            # double-encoded transport: decode the once-decoded value again
            nxt = unquote(g("next")).replace("\r", "").replace("\n", "")
            if nxt:
                return self._send("redirecting", code=302, headers={"Location": nxt})
            return self._send(self._wrap(4, "home"))

        # JSON APIs (POST)
        if path.startswith("/t4/api/") and method == "POST":
            try:
                data = json.loads(self._read_body() or "{}")
            except Exception:
                data = {}
            if path == "/t4/api/search":
                v = str((data.get("filter") or {}).get("name", ""))
                return self._json_sqli(v, "title")
            if path == "/t4/api/bulk":
                items = data.get("items") or [{}]
                v = str((items[0] or {}).get("q", ""))
                return self._json_sqli(v, "title")
            if path == "/t4/api/safe":                  # trap: parameterised
                rows = _query("SELECT title FROM products WHERE title = ?", (str(data.get("q", "")),))
                return self._send('{"hits": %d}' % len(rows), ctype="application/json")
            if path == "/t4/api/render":
                return self._send(render_template(str(data.get("template", "")), ["jinja"]))
            if path == "/t4/api/tpl2":
                return self._send(render_template(str(data.get("doc", "")), ["razor"]))
            if path == "/t4/api/echo":
                return self._send(self._wrap(4, "echo: %s" % str(data.get("msg", ""))))  # raw
            if path == "/t4/api/ping":
                return self._send(self._wrap(4, "ping " + sim_shell("ping " + str(data.get("host", "")))))
            return self._send("not found", 404)

        # mine-only diagnostic param -> cmdi
        if path == "/t4/api" and method == "GET":
            return self._send(self._wrap(4, "trace " + sim_shell("trace " + g("trace"))))

        # header injection points
        if path == "/t4/track":                         # X-Forwarded-For -> SQLi
            v = self.headers.get("X-Forwarded-For", "")
            try:
                _query("SELECT name FROM users WHERE token = '%s'" % v)
            except Exception as e:
                return self._send("<html>SQL error: %s</html>" % e, code=500)
            return self._send(self._wrap(4, "tracked"))
        if path == "/t4/agent":                         # User-Agent -> reflected XSS
            return self._send(self._wrap(4, "UA: %s" % self.headers.get("User-Agent", "")))
        if path == "/t4/head":                          # trap: header HTML-encoded
            return self._send(self._wrap(4, "rid: %s" % _html_escape(self.headers.get("X-Request-Id", ""))))

        # cookie injection points
        if path == "/t4/session":                       # sid cookie -> SQLi
            v = self._cookies().get("sid", "")
            try:
                _query("SELECT name FROM users WHERE token = '%s'" % v)
            except Exception as e:
                return self._send("<html>SQL error: %s</html>" % e, code=500)
            return self._send(self._wrap(4, "session ok"))
        if path == "/t4/prefs":                         # theme cookie -> reflected XSS
            v = self._cookies().get("theme", "")
            return self._send(self._wrap(4, "theme: %s" % v))

        # path-segment traversal
        if path.startswith("/t4/files2/"):
            return self._trav_pathseg(path[len("/t4/files2/"):], double=False)
        if path.startswith("/t4/assets/"):
            return self._trav_pathseg(path[len("/t4/assets/"):], double=True)
        if path.startswith("/t4/static2/"):            # trap: fixed file
            return self._send("<html>fixed asset</html>")

        # auth: login + gated dashboard
        if path == "/t4/login":
            return self._login()
        if path == "/t4/dashboard":
            if self._cookies().get("auth") != "ok":
                return self._send("go", code=302, headers={"Location": "/t4/login"})
            return self._send(self._wrap(4, "<div>widget: %s</div>" % g("widget")))  # raw XSS

        # urlencoded form comment (POST) -> stored-ish reflect
        if path == "/t4/comment" and method == "POST":
            body = parse_qs(self._read_body(), keep_blank_values=True)
            c = unquote_plus(body.get("body", [""])[0])
            return self._send(self._wrap(4, "<li>%s</li>" % c))  # raw reflect

        return None

    def _json_sqli(self, v, column):
        try:
            rows = _query("SELECT %s FROM products WHERE title = '%s'" % (column, v))
        except Exception as e:
            return self._send('{"error": "SQL error: %s"}'
                              % str(e).replace('"', "'"), code=500, ctype="application/json")
        return self._send('{"rows": %d}' % len(rows), ctype="application/json")

    def _trav_pathseg(self, seg, double=False):
        seg = unquote(seg)
        if double:
            seg = unquote(seg)
        content = vfs_read(seg)
        if content is not None:
            return self._send(content, ctype="text/plain")
        return self._send("<html>not found</html>", code=404)

    def _login(self):
        if self.command == "POST":
            body = parse_qs(self._read_body(), keep_blank_values=True)
            user = body.get("username", [""])[0]
            pw = body.get("password", [""])[0]
            if user == AUTH_USER and pw == AUTH_PASS:
                return self._send("ok", code=302,
                                  headers={"Location": "/t4/dashboard", "Set-Cookie": "auth=ok; Path=/"})
            return self._send("<html>bad credentials</html>", code=401)
        form = ("<html><body><form action='/t4/login' method='post'>"
                "<input name='username'><input name='password' type='password'>"
                "<button type='submit' name='submit'>Login</button></form></body></html>")
        return self._send(form)


def serve(port=0):
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    host, port = srv.server_address
    return "http://%s:%d" % (host, port), srv.shutdown


if __name__ == "__main__":
    base, _ = serve(8801)
    print("graded bench2 target on", base)
    while True:
        time.sleep(3600)
