"""
    A graded, self-contained deliberately-vulnerable web app for benchmarking.

    It presents the same bug classes at
    four escalating difficulty tiers, so a harness can measure how FuzzBucket
    holds up as a target stops looking like a lab:

        Tier 1  a plain lab: 200 responses, raw reflection.
        Tier 2  responds the way real apps do: 5xx DB errors, a per-request
                nonce in the HTML, small random latency.
        Tier 3  filters or encodes input (WAF-style strip/transform), to
                exercise the tool's payload diversity and tamper handling.
        Tier 4  uses alternative transports: a JSON body, a double-encoded
                param, a path segment, and a param only reachable after --mine.

    EVERYTHING here is an in-process simulation. There is NO shell, subprocess,
    os.system/popen, eval/exec of user input, and NO real file is ever opened:

        - SQLi runs against a real in-memory SQLite backend, so injection is
          genuine (a string context and a numeric/boolean context).
        - Command injection goes through a tiny in-process interpreter (not a
          shell) that understands echo/id/whoami, the usual separators and
          command-substitution forms, and expands $((a*b)) via a safe integer
          evaluator. No process is ever spawned.
        - SSTI substitutes into a template and evaluates {{ expr }} / ${ expr }
          with the same safe integer evaluator (ast, numbers + basic operators).
        - Path traversal resolves against a virtual in-memory file map with real
          posixpath normalisation; escaping the virtual root returns a simulated
          passwd marker. No real file is touched.
        - XSS reflects raw into each context for the true cases, HTML-escaped for
          the traps.
        - CRLF reflects into a response header (composed manually so a value can
          split) and open redirect into a 302 Location.

    Every vulnerability is documented in ANSWER_KEY, and every tier also carries
    the full set of non-vulnerable TRAP parameters (the precision stressors: a
    benign int() 500, a benign status flip, a per-request changing page, a
    403-on-quote endpoint, a safely encoded reflection, a parameterised query, a
    fixed-file response) that a tool must NOT flag.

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
from urllib.parse import urlparse, parse_qs, unquote, unquote_plus

PASSWD = "root:x:0:0:root:/root:/bin/bash"

TIERS = (1, 2, 3, 4)


# ---------------------------------------------------------------------------
# Safe integer-arithmetic evaluator (shared by cmdi $((...)) and SSTI).
# ast-based, integers and the basic operators only. No names, calls, or
# anything else: it can only ever compute a number.
# ---------------------------------------------------------------------------

_BINOPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod,
    ast.Pow: operator.pow, ast.Div: operator.floordiv,
}
_UNOPS = {ast.UAdd: operator.pos, ast.USub: operator.neg}


def safe_int_eval(expr):
    """
        Evaluate a small integer-arithmetic expression safely. Returns the int,
        or raises ValueError on anything that is not pure integer arithmetic.
    """
    tree = ast.parse(expr.strip(), mode="eval")
    return _eval_node(tree.body)


def _eval_node(node):
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool) or not isinstance(node.value, int):
            raise ValueError("non-integer constant")
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in _BINOPS:
        left = _eval_node(node.left)
        right = _eval_node(node.right)
        if isinstance(node.op, ast.Pow) and (abs(left) > 10000 or abs(right) > 64):
            raise ValueError("exponent too large")
        if isinstance(node.op, (ast.FloorDiv, ast.Div, ast.Mod)) and right == 0:
            raise ValueError("division by zero")
        return _BINOPS[type(node.op)](left, right)
    if isinstance(node, ast.UnaryOp) and type(node.op) in _UNOPS:
        return _UNOPS[type(node.op)](_eval_node(node.operand))
    raise ValueError("unsupported expression")


# ---------------------------------------------------------------------------
# Tiny in-process command interpreter (NOT a shell, NO subprocess).
# It understands the usual separators and command-substitution forms, and the
# commands echo / id / whoami, with $((a*b)) arithmetic expanded in words.
# ---------------------------------------------------------------------------

_ARITH = re.compile(r"\$\(\((.*?)\)\)")


def _expand_word(word):
    """Expand $((expr)) arithmetic inside a word; leave the rest untouched."""
    def repl(m):
        try:
            return str(safe_int_eval(m.group(1)))
        except Exception:
            return m.group(0)
    return _ARITH.sub(repl, word)


def _run_simple(tokens):
    """Run one simple command (already tokenised) in the simulated interpreter."""
    if not tokens:
        return ""
    cmd, args = tokens[0], [_expand_word(a) for a in tokens[1:]]
    if cmd == "echo":
        return " ".join(args)
    if cmd == "id":
        return "uid=0(root) gid=0(root) groups=0(root)"
    if cmd == "whoami":
        return "root"
    if cmd == "sleep":                       # accepted but never actually sleeps
        return ""
    # Unknown command (e.g. the base `ping`): echo back its resolved arguments,
    # the way a real `ping <host>` surfaces its argument in an error line. This
    # lets command-substitution injection ($(...) / `...`) surface too.
    if args:
        return "ping: cannot resolve %s: Name or service not known" % " ".join(args)
    return "usage: ping [-c count] host"


_SEP = re.compile(r"\|\||&&|;|\||\n")
_BACKTICK = re.compile(r"`([^`]*)`")


def _dollar_subst(cmdline, depth):
    """Replace $(...) with its output, matching balanced parentheses."""
    out = []
    i = 0
    n = len(cmdline)
    while i < n:
        if cmdline[i] == "$" and i + 1 < n and cmdline[i + 1] == "(" and \
                not (i + 2 < n and cmdline[i + 2] == "("):
            # balanced scan from the opening paren
            depth_p = 0
            j = i + 1
            while j < n:
                if cmdline[j] == "(":
                    depth_p += 1
                elif cmdline[j] == ")":
                    depth_p -= 1
                    if depth_p == 0:
                        break
                j += 1
            if j < n:                          # matched: run the inner command
                inner = cmdline[i + 2:j]
                out.append(sim_shell(inner, depth + 1))
                i = j + 1
                continue
        out.append(cmdline[i])
        i += 1
    return "".join(out)


def sim_shell(cmdline, depth=0):
    """
        Run a command line through the in-process interpreter and return its
        combined output. Handles command substitution ($(...) and `...`), then
        the separators ; | || && and newline. This is a simulation: no process
        is ever created and only echo/id/whoami/sleep do anything.
    """
    if depth > 4:
        return ""
    # Command substitution first: $(...) (balanced) then `...`.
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
# SSTI: substitute into a template, then evaluate {{ expr }} and ${ expr }.
# ---------------------------------------------------------------------------

_TEMPLATE_EXPR = re.compile(r"\{\{(.*?)\}\}|\$\{(.*?)\}")


def render_template(value):
    """
        Put the value into a template, then evaluate {{ expr }} / ${ expr }
        blocks with the safe integer evaluator. A block that is not integer
        arithmetic is left as literal text (plain reflection).

        The literal value is HTML-escaped first, so this endpoint is purely an
        SSTI sink: an arithmetic template expression still evaluates (braces and
        digits survive escaping) but an HTML/JS payload cannot also make it a
        reflected-XSS sink. That keeps one clean class per endpoint.
    """
    page = "<html><body>hello %s</body></html>" % _html_escape(value)

    def repl(m):
        expr = m.group(1) if m.group(1) is not None else m.group(2)
        try:
            return str(safe_int_eval(expr))
        except Exception:
            return m.group(0)
    return _TEMPLATE_EXPR.sub(repl, page)


# ---------------------------------------------------------------------------
# Path traversal: a virtual in-memory file map with real posixpath normalisation.
# ---------------------------------------------------------------------------

VROOT = "/srv/www/public"
VFS = {
    "/srv/www/public/readme.txt": "welcome to the file service",
    "/srv/www/public/index.html": "<html>files</html>",
    "/etc/passwd": PASSWD,
    "/etc/hosts": "127.0.0.1 localhost",
}


def vfs_read(user_path):
    """
        Resolve a user-supplied path against the virtual root with genuine
        posixpath normalisation and return the mapped content, or None. Escaping
        VROOT can reach /etc/passwd (the simulated marker). No real file opened.
    """
    joined = posixpath.join(VROOT, user_path.lstrip("/")) if not user_path.startswith("/") \
        else user_path
    full = posixpath.normpath(joined)
    return VFS.get(full)


# ---------------------------------------------------------------------------
# Real in-memory SQLite backend (string context + numeric/boolean context).
# ---------------------------------------------------------------------------

_DB = sqlite3.connect(":memory:", check_same_thread=False)
_DB.execute("CREATE TABLE users (id INTEGER, uid INTEGER, name TEXT, balance INTEGER)")
_DB.execute("INSERT INTO users VALUES (1, 1, 'Alice Smith', 42)")
_DB.execute("INSERT INTO users VALUES (2, 2, 'Bob Jones', 17)")
_DB.commit()
_DBLOCK = threading.Lock()


def _query(sql, params=()):
    with _DBLOCK:
        return _DB.execute(sql, params).fetchall()


# Stored-XSS backing store: per-tier list of submitted guestbook messages,
# rendered back raw (the stored sink). In memory only.
_STORE = {t: [] for t in (1, 2, 3, 4)}
_STORELOCK = threading.Lock()


def _html_escape(s):
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&#39;"))


# ---------------------------------------------------------------------------
# The answer key: ground truth and traps, keyed by tier/method/path/param/class,
# with an `access` descriptor telling the scorer how the param is reached.
#   access: "query"  -> ?param=... on the path
#           "json"   -> JSON body leaf (body template in `body`)
#           "pathseg"-> FUZZ in a path segment (url pattern in `url`)
#           "mine"   -> only discoverable by crawling + --mine of the tier index
# ---------------------------------------------------------------------------

def _gt(tier, path, param, cls, access="query", **extra):
    d = {"tier": tier, "method": "GET", "path": path, "param": param,
         "class": cls, "access": access}
    d.update(extra)
    return d


GROUND_TRUTH = []
for t in TIERS:
    p = "/t%d" % t
    GROUND_TRUTH += [
        _gt(t, p + "/search", "q", "xss"),          # reflected XSS, HTML text
        _gt(t, p + "/profile", "name", "xss"),       # reflected XSS, quoted attribute
        _gt(t, p + "/attr", "v", "xss"),             # reflected XSS, unquoted attribute
        _gt(t, p + "/js", "v", "xss"),               # reflected XSS, <script> string
        _gt(t, p + "/guestbook", "c", "xss", access="stored"),  # stored XSS, revisited
        _gt(t, p + "/item", "id", "sqli"),           # SQLi, string context
        _gt(t, p + "/report", "uid", "sqli"),        # SQLi, numeric/boolean context
        _gt(t, p + "/download", "file", "traversal"),# path traversal
        _gt(t, p + "/ping", "host", "cmdi"),         # command injection
        _gt(t, p + "/render", "tpl", "ssti"),        # SSTI
        _gt(t, p + "/go", "next", "redirect"),       # open redirect
        _gt(t, p + "/headers", "ref", "crlf"),       # CRLF / header injection
    ]

# Tier 4 alternative-transport true vulnerabilities (extra, on top of the above).
GROUND_TRUTH += [
    {"tier": 4, "method": "POST", "path": "/t4/api/login", "param": "user",
     "class": "sqli", "access": "json", "body": '{"user": "1", "ctx": "web"}'},
    {"tier": 4, "method": "GET", "path": "/t4/files", "param": "PATH",
     "class": "traversal", "access": "pathseg", "url": "/t4/files/FUZZ"},
    {"tier": 4, "method": "GET", "path": "/t4/note", "param": "data",
     "class": "xss", "access": "encoded"},            # value is URL-decoded twice
    {"tier": 4, "method": "GET", "path": "/t4/api", "param": "debug",
     "class": "xss", "access": "mine"},               # only found via --mine of /t4 JS
]

# Trap parameters: these must NOT be reported. The same seven precision
# stressors appear at every tier.
TRAPS = []
for t in TIERS:
    p = "/t%d" % t
    TRAPS += [
        {"tier": t, "path": p + "/calc", "param": "n", "access": "query",
         "note": "benign 500 from int() crash on bad input, not SQL"},
        {"tier": t, "path": p + "/view", "param": "id", "access": "query",
         "note": "benign 302 on even ids, unrelated to injection"},
        {"tier": t, "path": p + "/feed", "param": "id", "access": "query",
         "note": "content changes every request for an unrelated reason"},
        {"tier": t, "path": p + "/guard", "param": "id", "access": "query",
         "note": "403 on any quote (not SQLi)"},
        {"tier": t, "path": p + "/echo", "param": "msg", "access": "query",
         "note": "safely HTML-encoded reflection"},
        {"tier": t, "path": p + "/user", "param": "id", "access": "query",
         "note": "parameterised query, quotes are safe"},
        {"tier": t, "path": p + "/static", "param": "file", "access": "query",
         "note": "ignores the param, fixed file"},
    ]


# ---------------------------------------------------------------------------
# Per-tier index pages (link every endpoint so a crawler discovers them) and a
# JS file per tier that references the --mine-only parameter.
# ---------------------------------------------------------------------------

def _index_html(tier):
    p = "/t%d" % tier
    links = []
    for e in GROUND_TRUTH + TRAPS:
        if e["tier"] != tier:
            continue
        if e.get("access") in ("json", "pathseg"):
            continue
        if e.get("access") == "stored":
            # a GET form the crawler can submit, then the page is revisited
            links.append("<form action='%s' method='get'>"
                         "<input name='%s'><button type='submit'>sign</button></form>"
                         % (e["path"], e["param"]))
            continue
        if e.get("access") == "mine":
            # link the endpoint WITHOUT the mine-only param
            links.append("<a href='%s?x=1'>%s</a>" % (e["path"], e["path"]))
            continue
        links.append("<a href='%s?%s=1'>%s</a>" % (e["path"], e["param"], e["path"]))
    # Tier 4 also advertises the path-segment file service and its app.js.
    if tier == 4:
        links.append("<a href='/t4/files/readme.txt'>/t4/files</a>")
        links.append("<script src='/t4/app.js'></script>")
    return ("<html><body><h1>graded bench tier %d</h1>" % tier) + " ".join(links) + "</body></html>"


# app.js references the mine-only `debug` param so --mine attaches it to /t4/api.
APP_JS = """
// client for the tier-4 API
function load() {
  var params = new URLSearchParams(window.location.search);
  var debug = params.get('debug');          // mine-only parameter
  fetch('/t4/api?x=' + encodeURIComponent(params.get('x') || '1')
        + '&debug=' + encodeURIComponent(debug || ''))
    .then(function (r) { return r.text(); })
    .then(function (t) { document.getElementById('out').innerHTML = t; });
}
load();
"""


# ---------------------------------------------------------------------------
# Tier input transforms.
#   Tier 3 applies WAF-style filters that payload diversity / mutation can beat.
#   Tier 4 "encoded" params are URL-decoded a second time by the handler.
# ---------------------------------------------------------------------------

def _tier3_xss_filter(v):
    # Strip the case-sensitive substring "script" (a naive blocklist). svg/img
    # onerror payloads survive; <script> ones are neutered.
    return v.replace("script", "")


def _tier3_sqli_filter(v):
    # Strip SQL line comments once. Error-based `'` and OR-based payloads without
    # a trailing comment still reach the backend.
    return v.replace("--", "").replace("#", "")


def _tier3_trav_filter(v):
    # Remove "../" in a single non-recursive pass. Nested "....//" style payloads
    # collapse back to "../" and still escape; plain "../../" are cleaned.
    return v.replace("../", "")


def _nonce():
    return "n%08x" % random.randrange(1 << 32)


# ---------------------------------------------------------------------------
# HTTP handler.
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    # -- response helpers ---------------------------------------------------

    @staticmethod
    def _latin1(v):
        # Header values go out as latin-1; drop anything outside it so a payload
        # with wide characters can never make the handler throw mid-response.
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

    def _send_raw_headers(self, value):
        """
            CRLF sink: reflect `value` into a response header built manually, so
            a CR/LF in the value really splits the header block. Still ends with
            a normal body. No value is sanitised here on purpose.
        """
        body = b"<html><body>language set</body></html>"
        raw = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/html\r\n"
            "Content-Length: %d\r\n"
            "X-Reflected-Ref: %s\r\n"
            "Connection: close\r\n"
            "\r\n"
        ) % (len(body), value)
        try:
            self.wfile.write(raw.encode("latin-1", "ignore") + body)
        except Exception:
            self._send("<html>err</html>")
        self.close_connection = True

    # -- tier dispatch ------------------------------------------------------

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def _read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length).decode(errors="ignore") if length else ""

    def _dispatch(self, method):
        u = urlparse(self.path)
        path = u.path
        qs = parse_qs(u.query, keep_blank_values=True)
        g = lambda k: unquote_plus(qs.get(k, [""])[0])

        if path in ("/", "/index"):
            return self._send(_index_html(1))
        for t in TIERS:
            if path in ("/t%d" % t, "/t%d/" % t, "/t%d/index" % t):
                return self._send(_index_html(t))
        if path == "/t4/app.js":
            return self._send(APP_JS, ctype="application/javascript")

        # Tier-4 alternative transports -----------------------------------
        if path == "/t4/api/login" and method == "POST":
            return self._t4_json_login(self._read_body())
        if path.startswith("/t4/files/"):
            return self._traversal(unquote(path[len("/t4/files/"):]), tier=4)
        if path == "/t4/note":
            # value is URL-decoded a second time (double-encoded transport)
            return self._xss_text(unquote(g("data")), tier=4)
        if path == "/t4/api":
            # `debug` is the mine-only reflected-XSS sink; `x` is inert
            return self._xss_text(g("debug"), tier=4, wrapper="api")

        # Tier-prefixed endpoints ------------------------------------------
        m = re.match(r"^/t([1-4])(/.+)$", path)
        if not m:
            return self._send("not found", 404)
        tier = int(m.group(1))
        leaf = m.group(2)

        # --- true vulnerabilities ---
        if leaf == "/search":
            return self._xss_text(g("q"), tier)
        if leaf == "/profile":
            return self._xss_attr(g("name"), tier)
        if leaf == "/attr":
            return self._xss_attr_unquoted(g("v"), tier)
        if leaf == "/js":
            return self._xss_script(g("v"), tier)
        if leaf == "/guestbook":
            return self._xss_stored(g("c"), tier)
        if leaf == "/item":
            return self._sqli_string(g("id"), tier)
        if leaf == "/report":
            return self._sqli_numeric(g("uid"), tier)
        if leaf == "/download":
            return self._traversal(g("file"), tier)
        if leaf == "/ping":
            return self._cmdi(g("host"), tier)
        if leaf == "/render":
            return self._ssti(g("tpl"), tier)
        if leaf == "/go":
            return self._redirect(g("next"), tier)
        if leaf == "/headers":
            return self._crlf(g("ref"), tier)

        # --- traps ---
        if leaf == "/calc":
            return self._trap_calc(g("n"), tier)
        if leaf == "/view":
            return self._trap_view(g("id"), tier)
        if leaf == "/feed":
            return self._trap_feed(g("id"), tier)
        if leaf == "/guard":
            return self._trap_guard(g("id"), tier)
        if leaf == "/echo":
            return self._trap_echo(g("msg"), tier)
        if leaf == "/user":
            return self._trap_user(g("id"), tier)
        if leaf == "/static":
            return self._trap_static(tier)

        return self._send("not found", 404)

    # -- tier flavouring ----------------------------------------------------

    def _jitter(self, tier):
        if tier == 2:
            time.sleep(random.uniform(0.002, 0.02))

    def _wrap(self, tier, inner):
        """Tier 2 pages carry a per-request nonce so content changes benignly."""
        if tier == 2:
            return "<html><body><!-- %s -->%s</body></html>" % (_nonce(), inner)
        return "<html><body>%s</body></html>" % inner

    # -- XSS ----------------------------------------------------------------

    def _xss_text(self, v, tier, wrapper="results"):
        self._jitter(tier)
        if tier == 3:
            v = _tier3_xss_filter(v)
        return self._send(self._wrap(tier, "%s for: %s" % (wrapper, v)))  # raw reflect

    def _xss_attr(self, v, tier):
        self._jitter(tier)
        if tier == 3:
            v = _tier3_xss_filter(v)
        return self._send(self._wrap(tier, '<input value="%s">' % v))     # raw, quoted attr

    def _xss_attr_unquoted(self, v, tier):
        self._jitter(tier)
        if tier == 3:
            v = _tier3_xss_filter(v)
        return self._send(self._wrap(tier, "<input value=%s>" % v))       # raw, unquoted attr

    def _xss_script(self, v, tier):
        self._jitter(tier)
        if tier == 3:
            v = _tier3_xss_filter(v)
        return self._send(self._wrap(tier, '<script>var greeting="%s";</script>' % v))  # raw, JS string

    def _xss_stored(self, v, tier):
        self._jitter(tier)
        if v:
            filtered = _tier3_xss_filter(v) if tier == 3 else v
            with _STORELOCK:
                _STORE[tier].append(filtered)
                _STORE[tier][:] = _STORE[tier][-20:]       # bound the store
        with _STORELOCK:
            entries = list(_STORE[tier])
        body = "guestbook:" + "".join("<div>%s</div>" % e for e in entries)  # stored raw
        return self._send(self._wrap(tier, body))

    # -- SQLi ---------------------------------------------------------------

    def _sqli_string(self, v, tier):
        self._jitter(tier)
        try:
            rows = _query("SELECT name, balance FROM users WHERE id = '%s'" % v)
        except Exception as e:
            msg = "SQL error: %s" % e            # genuine SQLite error text
            if tier >= 2:
                return self._send("<html>%s</html>" % msg, code=500)  # real apps 500
            return self._send("<html>%s</html>" % msg)                # tier 1: 200
        if rows:
            return self._send("<html>item owner: %s</html>" % _html_escape(str(rows[0][0])))
        return self._send("<html>no such item</html>")

    def _sqli_numeric(self, v, tier):
        self._jitter(tier)
        extra = ("<!-- %s -->" % _nonce()) if tier >= 2 else ""
        try:
            rows = _query("SELECT name FROM users WHERE uid = %s" % v)
        except Exception as e:
            if tier >= 2:
                return self._send("<html>%sSQL error: %s</html>" % (extra, e), code=500)
            return self._send("<html>SQL error: %s</html>" % e)
        if rows:
            return self._send("<html>%sAccount found: %s. Welcome back.</html>"
                              % (extra, _html_escape(str(rows[0][0]))))
        return self._send("<html>%sNo results found for that account.</html>" % extra)

    def _t4_json_login(self, raw_body):
        import json
        try:
            data = json.loads(raw_body or "{}")
        except Exception:
            data = {}
        v = str(data.get("user", ""))
        try:
            rows = _query("SELECT name FROM users WHERE name = '%s'" % v)
        except Exception as e:
            return self._send('{"error": "SQL error: %s"}' % str(e).replace('"', "'"),
                              code=500, ctype="application/json")
        found = bool(rows)
        return self._send('{"login": %s}' % ("true" if found else "false"),
                          ctype="application/json")

    # -- traversal ----------------------------------------------------------

    def _traversal(self, v, tier):
        self._jitter(tier)
        if tier == 3:
            v = _tier3_trav_filter(v)
        content = vfs_read(v)
        if content is not None:
            return self._send(content, ctype="text/plain")
        return self._send("<html>no such file</html>", code=404)

    # -- command injection --------------------------------------------------

    def _cmdi(self, v, tier):
        self._jitter(tier)
        # Tier 3 strips one working separator (;) and & to force the tool onto
        # its other wrappers (|, newline, backtick, $()).
        if tier == 3:
            v = v.replace(";", "").replace("&&", "").replace("&", "")
        cmdline = "ping -c 1 " + v         # simulated base command, NO real shell
        output = sim_shell(cmdline)
        return self._send(self._wrap(tier, _html_escape("ping output: ") + output))

    # -- SSTI ---------------------------------------------------------------

    def _ssti(self, v, tier):
        self._jitter(tier)
        return self._send(render_template(v))

    # -- open redirect ------------------------------------------------------

    def _redirect(self, v, tier):
        self._jitter(tier)
        nxt = v.replace("\r", "").replace("\n", "")   # CR/LF stripped: redirect only
        if nxt:
            return self._send("redirecting", code=302, headers={"Location": nxt})
        return self._send(self._wrap(tier, "home"))

    # -- CRLF ---------------------------------------------------------------

    def _crlf(self, v, tier):
        self._jitter(tier)
        # The decoded value is reflected into a header, composed manually so a
        # CR/LF really splits the response.
        return self._send_raw_headers(v)

    # -- traps --------------------------------------------------------------

    def _trap_calc(self, v, tier):
        self._jitter(tier)
        try:
            n = int(v)                         # plain int() crash, NOT SQL
        except ValueError:
            return self._send("<html>500 invalid literal for int(): %s</html>"
                              % _html_escape(v), code=500)
        return self._send(self._wrap(tier, "n squared is %d" % (n * n)))

    def _trap_view(self, v, tier):
        self._jitter(tier)
        try:
            even = int(v) % 2 == 0
        except ValueError:
            even = False
        if even:
            return self._send("redirecting", code=302, headers={"Location": "/t%d/" % tier})
        return self._send(self._wrap(tier, "viewing item"))

    def _trap_feed(self, v, tier):
        self._jitter(tier)
        # Content changes every request for an unrelated reason (a timestamp and
        # a short random token), but the parameter is never reflected.
        body = "feed @ %d token=%s" % (time.time_ns(), _nonce())
        return self._send(self._wrap(tier, body))

    def _trap_guard(self, v, tier):
        self._jitter(tier)
        if "'" in v or '"' in v:
            return self._send("<html>403 Forbidden</html>", code=403)
        return self._send(self._wrap(tier, "ok"))

    def _trap_echo(self, v, tier):
        self._jitter(tier)
        return self._send(self._wrap(tier, "you said: %s" % _html_escape(v)))  # encoded

    def _trap_user(self, v, tier):
        self._jitter(tier)
        rows = _query("SELECT name FROM users WHERE id = ?", (v,))   # parameterised
        return self._send(self._wrap(tier, _html_escape(str(rows[0][0])) if rows else "none"))

    def _trap_static(self, tier):
        self._jitter(tier)
        return self._send(self._wrap(tier, "fixed content"))         # ignores the param


def serve(port=0):
    """Start the target on 127.0.0.1. Returns (base_url, shutdown_fn)."""
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    host, port = srv.server_address
    return "http://%s:%d" % (host, port), srv.shutdown


if __name__ == "__main__":
    base, _ = serve(8800)
    print("graded target on", base)
    while True:
        time.sleep(3600)
