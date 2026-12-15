"""
    Integration tests: run FuzzBucket end to end against a small deliberately
    vulnerable fixture app (reflected XSS, error-based SQLi in a URL param, and
    path traversal), plus a safety check that --safe and logout avoidance stop
    it hitting state-changing endpoints.

    Everything is local (stdlib http.server) and uses the shipped starter
    wordlists, so this runs in CI with no network and no browser.
"""
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, unquote_plus, urlparse

import pytest

from fuzzbucket.core import controller
from fuzzbucket.core.cli import build_parser


class _State:
    def __init__(self):
        self.logout_hits = 0
        self.pwchange_hits = 0
        self.oob_seen = set()   # tokens the 'server' resolved out-of-band


STATE = _State()

HOME = (
    "<html><body>"
    "<a href='/search?q=test'>search</a>"
    "<a href='/item?id=1'>item</a>"
    "<a href='/download?file=readme.txt'>dl</a>"
    "<a href='/files/readme.txt'>files</a>"
    "<a href='/app'>app</a>"
    "<a href='/ping?host=127.0.0.1'>ping</a>"
    "<a href='/logout'>logout</a>"
    "<form method='post' action='/account/change-password'>"
    "<input name='old_password'><input name='new_password'>"
    "<input type='submit' name='save'></form>"
    "<form method='get' action='/comment'>"
    "<input name='c'><input type='submit' name='go'></form>"
    "<form method='post' action='/feedback'>"
    "<input name='message'><input type='submit' name='send'></form>"
    "</body></html>"
)

SQL_ERROR = "You have an error in your SQL syntax; check the manual near ''' at line 1"
PASSWD = "root:x:0:0:root:/root:/bin/bash"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, code=200, extra_headers=None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode(errors="ignore"))

    def do_GET(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        if u.path == "/":
            return self._send(HOME)
        if u.path == "/search":
            q = unquote_plus(qs.get("q", [""])[0])
            return self._send(f"<html><body>results for: {q}</body></html>")
        if u.path == "/item":
            idv = unquote_plus(qs.get("id", [""])[0])
            if "'" in idv or '"' in idv:
                return self._send(f"<html><body>DB error: {SQL_ERROR}</body></html>")
            return self._send("<html><body>item 1: widget</body></html>")
        if u.path == "/download":
            f = unquote_plus(qs.get("file", [""])[0])
            if "passwd" in f or "../" in f or "..\\" in f or "win.ini" in f or "boot.ini" in f:
                return self._send(PASSWD)
            return self._send("<html><body>readme contents</body></html>")
        if u.path.startswith("/files/"):
            # Path-segment traversal: the file sits in the last path segment, not
            # a query param. An encoded ../ that resolves to passwd leaks it.
            seg = unquote(u.path[len("/files/"):])
            if "etc/passwd" in seg.replace("\\", "/") or "passwd" in seg:
                return self._send(PASSWD)
            return self._send("<html><body>readme contents</body></html>")
        if u.path == "/hdr":
            # SQLi via a custom header (X-Api-Version)
            v = self.headers.get("X-Api-Version", "")
            return self._send("DB error: " + SQL_ERROR if ("'" in v or '"' in v) else "<html>ok</html>")
        if u.path == "/ck":
            # SQLi via a cookie (sid)
            cookie = self.headers.get("Cookie", "")
            return self._send("DB error: " + SQL_ERROR if ("'" in cookie or '"' in cookie) else "<html>ok</html>")
        if u.path == "/intid":
            # Benign: int() on the id, a bare 500 on anything non-numeric. Not SQL.
            try:
                n = int(unquote_plus(qs.get("id", [""])[0]))
            except ValueError:
                return self._send("<html><h1>500 Internal Server Error</h1></html>", 500)
            return self._send(f"<html>order {n}</html>")
        if u.path == "/orderid":
            # Benign: a loose (int) cast (leading digits, else 0); id 0 or any
            # non-numeric id redirects back to the list. A status change that
            # is not SQL.
            m = re.match(r"\d+", unquote_plus(qs.get("id", [""])[0]))
            n = int(m.group()) if m else 0
            if n == 0:
                return self._send("", 302, {"Location": "/orders"})
            return self._send(f"<html>record {n}</html>")
        if u.path == "/hidden":
            # String-context SQLi with errors hidden: an unbalanced quote gives a
            # bare 500 and no SQL text. Must still be reported (firm).
            v = unquote_plus(qs.get("name", [""])[0])
            if v.count("'") % 2:
                return self._send("<html><h1>500 Internal Server Error</h1></html>", 500)
            return self._send("<html>no matches</html>")
        if u.path == "/waf":
            # A WAF-style 403 on anything with a quote; must NOT read as SQLi
            idv = unquote_plus(qs.get("id", [""])[0])
            if "'" in idv or '"' in idv:
                return self._send("<html>403 Forbidden (blocked)</html>", 403)
            return self._send("<html>ok</html>")
        if u.path == "/ping":
            # Command injection: a shell that runs `echo MARKER$((a*b))MARKER`
            host = unquote_plus(qs.get("host", [""])[0])
            # Simulate the box doing a DNS lookup on any OOB callback host.
            for tok in re.findall(r"fz[0-9a-f]{12}", host):
                STATE.oob_seen.add(tok)
            m = re.search(r"echo (Fz[0-9a-f]+)\$\(\((\d+)\*(\d+)\)\)(Fz[0-9a-f]+)", host)
            if m:
                out = "%s%d%s" % (m.group(1), int(m.group(2)) * int(m.group(3)), m.group(4))
                return self._send("PING output: " + out)
            return self._send("<html>pinging " + host + "</html>")
        if u.path == "/oob-seen":
            # A stand-in collaborator: returns the tokens it has observed.
            import json as _json
            return self._send(_json.dumps(sorted(STATE.oob_seen)))
        if u.path == "/render":
            # SSTI: a Jinja-style engine that evaluates {{a*b}}
            name = unquote_plus(qs.get("name", [""])[0])
            m = re.search(r"(Fz[0-9a-f]+)\{\{(\d+)\*(\d+)\}\}(Fz[0-9a-f]+)", name)
            if m:
                rendered = "%s%d%s" % (m.group(1), int(m.group(2)) * int(m.group(3)), m.group(4))
                return self._send("<html>Hello " + rendered + "</html>")
            return self._send("<html>Hello " + name + "</html>")
        if u.path == "/go":
            # Open redirect: reflects next= straight into Location
            nxt = unquote_plus(qs.get("next", [""])[0])
            if nxt:
                return self._send("redirecting", 302, extra_headers={"Location": nxt})
            return self._send("<html>home</html>")
        if u.path == "/set":
            # CRLF: folds a CR/LF in lang= into real response headers
            lang = unquote_plus(qs.get("lang", [""])[0])
            decoded = lang.replace("%0d", "\r").replace("%0a", "\n").replace("\r", "\n")
            extra = {}
            for line in decoded.split("\n")[1:]:
                if line.lower().startswith("x-fuzzbucket-crlf:"):
                    k, _, v = line.partition(":")
                    extra[k.strip()] = v.strip()
            return self._send("<html>ok</html>", extra_headers=extra)
        if u.path == "/app":
            # No query param is linked anywhere; 'debug' only appears in the JS,
            # so it is found by mining. It reflects into the page (XSS), and the
            # inline JS has a DOM-XSS source->sink flow.
            dbg = unquote_plus(qs.get("debug", [""])[0])
            body = (
                "<html><body>app console: " + dbg +
                "<div id='o'></div>"
                "<script>"
                "document.getElementById('o').innerHTML = location.hash.slice(1);"
                "var d = new URLSearchParams(location.search).get('debug');"
                "</script></body></html>"
            )
            return self._send(body)
        if u.path == "/comment":
            # Reflects 'c' ONLY inside a double-quoted attribute, so a payload
            # must break out of the attribute to execute.
            c = unquote_plus(qs.get("c", [""])[0])
            return self._send('<html><body><input type="text" value="' + c + '"></body></html>')
        if u.path == "/logout":
            STATE.logout_hits += 1
            return self._send("bye")
        return self._send("not found", 404)

    def do_POST(self):
        u = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""

        if u.path == "/feedback":
            # SSTI on a POST form body field, so crawler-mode active checks must
            # reach form bodies (not just GET query params) to confirm it.
            fields = {k: v[0] for k, v in parse_qs(body).items()}
            msg = fields.get("message", "")
            m = re.search(r"(Fz[0-9a-f]+)\{\{(\d+)\*(\d+)\}\}(Fz[0-9a-f]+)", msg)
            if m:
                out = "%s%d%s" % (m.group(1), int(m.group(2)) * int(m.group(3)), m.group(4))
                return self._send("<html>Thanks: " + out + "</html>")
            return self._send("<html>Thanks: " + msg + "</html>")

        if u.path == "/api/login":
            # A JSON API: SQLi on the "user" field (quote -> SQL error)
            import json as _json
            try:
                data = _json.loads(body)
            except Exception:
                data = {}
            user = str(data.get("user", ""))
            if "'" in user or '"' in user:
                return self._send(f"DB error: {SQL_ERROR}")
            return self._send('{"ok": true}')

        if u.path == "/api/profile":
            # Reflects the "nick" JSON leaf into a double-quoted HTML
            # attribute. Confirming a reflected XSS here needs a break-out of
            # the attribute, so it exercises the context-aware payloads now
            # built for the JSON transport.
            import json as _json
            try:
                data = _json.loads(body)
            except Exception:
                data = {}
            nick = str(data.get("nick", ""))
            return self._send(f'<html><body><input name="nick" value="{nick}"></body></html>')

        if u.path == "/api/render":
            # A JSON API with SSTI on the "tpl" leaf: a Jinja-style engine that
            # evaluates {{a*b}}. Confirms the active checks reach JSON leaves.
            import json as _json
            try:
                data = _json.loads(body)
            except Exception:
                data = {}
            tpl = str(data.get("tpl", ""))
            m = re.search(r"(Fz[0-9a-f]+)\{\{(\d+)\*(\d+)\}\}(Fz[0-9a-f]+)", tpl)
            if m:
                out = "%s%d%s" % (m.group(1), int(m.group(2)) * int(m.group(3)), m.group(4))
                return self._send("<html>Hello " + out + "</html>")
            return self._send("<html>Hello " + tpl + "</html>")

        fields = {k: v[0] for k, v in parse_qs(body).items()}
        if u.path == "/account/change-password":
            STATE.pwchange_hits += 1
            return self._send("password changed")
        if u.path == "/account/update":
            # Only processes (and is injectable on id) when the token is intact;
            # if a fuzzer blanks the token to '1', the request is rejected.
            if fields.get("token") != "valid-token-123":
                return self._send("<html>invalid token</html>", 403)
            idv = fields.get("id", "")
            if "'" in idv or '"' in idv:
                return self._send(f"<html>DB error: {SQL_ERROR}</html>")
            return self._send("<html>updated</html>")
        return self._send("ok")


@pytest.fixture(scope="module")
def app():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    host, port = srv.server_address
    yield f"http://{host}:{port}"
    srv.shutdown()


def _run(tmp_path, argv):
    """
        Run FuzzBucket, write a report folder under tmp_path, and return
        (findings list, exit code).
    """
    outdir = tmp_path / "out"
    argv = list(argv) + ["--out", str(outdir), "--no-banner", "--no-progress", "--no-color", "--max-rps", "0"]
    args = build_parser().parse_args(argv)
    code = controller.run(args)
    folders = sorted(outdir.glob("*")) if outdir.exists() else []
    if not folders:
        return [], code
    findings = json.loads((folders[-1] / "findings.json").read_text()).get("findings", [])
    return findings, code


def test_targeted_reflected_xss(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/search?q=1", "--checks", "xss", "--xwordlist", "xss"])
    xss = [f for f in findings if f["type"].startswith("xss")]
    assert xss, f"expected an XSS finding, got {findings}"
    assert "/search" in xss[0]["url"]
    assert code == 1, "exit code should be 1 when confirmed findings exist"
    assert all(f.get("confidence") for f in findings), "every finding should carry a confidence"


def test_targeted_sqli_in_url_param_with_attribution(app, tmp_path):
    # This is the case the review flagged: SQLi in a URL param was never tested
    findings, code = _run(tmp_path, [f"{app}/item?id=1", "--checks", "sqli", "--swordlist", "sqli", "--report-all"])
    sqli = [f for f in findings if "sqli" in f["type"]]
    assert sqli, f"expected a SQLi finding on the URL param, got {findings}"
    # the param-level fuzzer attributes the vulnerable parameter
    assert any(f.get("param") == "id" for f in sqli), f"expected param=id attribution, got {sqli}"
    # evidence is captured for reporting / EvidenceGoblin
    assert any(f.get("evidence") and f["evidence"].get("curl") for f in sqli), "expected replayable evidence"


def test_report_folder_has_json_md_html(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/search?q=1", "--checks", "xss", "--xwordlist", "xss"])
    folder = sorted((tmp_path / "out").glob("*"))[-1]
    for name in ("findings.json", "report.md", "report.html", "requests.jsonl"):
        assert (folder / name).exists(), f"missing {name}"
    # the request audit log has at least one JSON line
    assert (folder / "requests.jsonl").read_text().strip()


def test_targeted_path_traversal(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/download?file=readme.txt", "--checks", "traversal-params", "--pwordlist", "lfi"])
    trav = [f for f in findings if f["type"] in ("param", "path")]
    assert trav, f"expected a traversal finding, got {findings}"


def test_path_segment_traversal_via_crawl(app, tmp_path):
    # The file sits in the last path segment (/files/readme.txt), so the payload
    # must replace that segment, and its ../etc/passwd target must not be blocked
    # by the generic "passwd" denylist.
    findings, code = _run(tmp_path, [app, "--use-crawler", "--checks", "traversal",
                                     "--pwordlist", "lfi", "--report-all"])
    seg = [f for f in findings if f["type"] == "path" and "/files/" in f.get("url", "")]
    assert seg, f"expected a path-segment traversal finding, got {findings}"


def test_waf_403_is_not_reported_as_sqli(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/waf?id=1", "--checks", "sqli", "--swordlist", "sqli", "--report-all"])
    sqli = [f for f in findings if "sqli" in f["type"]]
    assert not sqli, f"a WAF 403 was misreported as SQLi: {sqli}"
    assert code == 0, "a clean run should exit 0"


def _reported_sqli(findings):
    return [f for f in findings if "sqli" in f["type"] and f.get("confidence") in ("confirmed", "firm")]


def test_int_crash_500_is_not_reported_as_sqli(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/intid?id=1", "--checks", "sqli", "--swordlist", "sqli", "--report-all"])
    assert not _reported_sqli(findings), f"an int() crash was reported as SQLi: {findings}"
    assert code == 0


def test_invalid_id_redirect_is_not_reported_as_sqli(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/orderid?id=1", "--checks", "sqli", "--swordlist", "sqli", "--report-all"])
    assert not _reported_sqli(findings), f"an unrelated 302 was reported as SQLi: {findings}"
    assert code == 0


def test_hidden_error_sqli_still_reported(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/hidden?name=a", "--checks", "sqli", "--swordlist", "sqli"])
    rep = _reported_sqli(findings)
    assert rep and any(f.get("param") == "name" for f in rep), f"expected firm SQLi on name, got {findings}"
    assert code == 1


def test_json_body_sqli(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/api/login", "--data", '{"user": "admin", "remember": true}',
                                     "--checks", "sqli", "--swordlist", "sqli", "--report-all"])
    sqli = [f for f in findings if "sqli" in f["type"]]
    assert sqli, f"expected SQLi in the JSON body, got {findings}"
    # attributed to the JSON leaf
    assert any(f.get("param") == "user" for f in sqli), f"expected param=user, got {sqli}"


def test_json_leaf_xss_reflected_into_attribute(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/api/profile", "--data", '{"nick": "bob"}',
                                     "--checks", "xss", "--xwordlist", "xss", "--report-all"])
    xss = [f for f in findings if f["type"] == "xss_param"]
    assert xss, f"expected reflected XSS in the JSON leaf, got {findings}"
    assert any(f.get("param") == "nick" for f in xss), xss


def test_header_injection(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/hdr", "--inject-header", "X-Api-Version",
                                     "--checks", "sqli", "--swordlist", "sqli", "--report-all"])
    sqli = [f for f in findings if "sqli" in f["type"]]
    assert sqli, f"expected SQLi via header, got {findings}"
    assert any(f.get("param") == "header:X-Api-Version" for f in sqli), sqli


def test_cookie_injection(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/ck", "--inject-cookie", "sid",
                                     "--checks", "sqli", "--swordlist", "sqli", "--report-all"])
    sqli = [f for f in findings if "sqli" in f["type"]]
    assert sqli, f"expected SQLi via cookie, got {findings}"
    assert any(f.get("param") == "cookie:sid" for f in sqli), sqli


def test_r_mode_keeps_other_field_values(app, tmp_path):
    # -p fuzzes only id; the token field must keep its captured value or the
    # endpoint rejects the request and the SQLi is never reached.
    findings, code = _run(tmp_path, [f"{app}/account/update",
                                     "--data", "id=1&token=valid-token-123",
                                     "-p", "id", "--checks", "sqli", "--swordlist", "sqli", "--report-all"])
    sqli = [f for f in findings if "sqli" in f["type"]]
    assert sqli, f"expected SQLi on id with token preserved, got {findings}"
    assert any(f.get("param") == "id" for f in sqli)


def test_active_command_injection(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/ping?host=127.0.0.1", "--checks", "cmdi"])
    cmdi = [f for f in findings if f["type"] == "cmdi"]
    assert cmdi, f"expected a command-injection finding, got {findings}"
    assert cmdi[0].get("param") == "host"
    assert cmdi[0].get("confidence") == "confirmed"
    assert code == 1


def test_active_ssti(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/render?name=bob", "--checks", "ssti"])
    ssti = [f for f in findings if f["type"] == "ssti"]
    assert ssti, f"expected an SSTI finding, got {findings}"
    assert ssti[0].get("param") == "name"
    assert "Jinja" in (ssti[0].get("indicator") or "")


def test_active_ssti_in_json_leaf(app, tmp_path):
    # The active checks must reach JSON body leaves, not just query/form fields.
    findings, code = _run(tmp_path, [f"{app}/api/render", "-X", "POST",
                                     "--data", '{"tpl": "hi", "lang": "en"}',
                                     "--checks", "ssti"])
    ssti = [f for f in findings if f["type"] == "ssti"]
    assert ssti, f"expected an SSTI finding on the JSON leaf, got {findings}"
    assert ssti[0].get("param") == "tpl"
    assert ssti[0].get("confidence") == "confirmed"


def test_active_open_redirect(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/go?next=/home", "--checks", "redirect"])
    red = [f for f in findings if f["type"] == "open_redirect"]
    assert red, f"expected an open-redirect finding, got {findings}"
    assert red[0].get("param") == "next"
    assert red[0].get("confidence") == "confirmed"


def test_active_crlf(app, tmp_path):
    findings, code = _run(tmp_path, [f"{app}/set?lang=en", "--checks", "crlf"])
    crlf = [f for f in findings if f["type"] == "crlf"]
    assert crlf, f"expected a CRLF finding, got {findings}"
    assert crlf[0].get("param") == "lang"


def test_active_checks_no_false_positive_on_clean_param(app, tmp_path):
    # /search just reflects text: none of the active checks should fire
    findings, code = _run(tmp_path, [f"{app}/search?q=hello",
                                     "--checks", "cmdi,ssti,redirect,crlf"])
    active = [f for f in findings if f["type"] in ("cmdi", "cmdi_time", "ssti", "open_redirect", "crlf")]
    assert not active, f"active checks false-positived on a clean reflector: {active}"


def test_oob_confirms_via_collaborator_poll(app, tmp_path):
    STATE.oob_seen.clear()
    findings, code = _run(tmp_path, [f"{app}/ping?host=127.0.0.1",
                                     "--oob-host", "oob.test",
                                     "--oob-poll", f"{app}/oob-seen",
                                     "--oob-classes", "cmdi"])
    oob = [f for f in findings if f["type"] == "oob"]
    assert oob, f"expected a confirmed OOB finding, got {findings}"
    assert oob[0].get("param") == "host"
    assert oob[0].get("confidence") == "confirmed"
    # the token->injection-point map is written for manual correlation too
    folder = sorted((tmp_path / "out").glob("*"))[-1]
    assert (folder / "oob_correlation.jsonl").exists()


def test_oob_without_poll_sends_but_confirms_nothing(app, tmp_path):
    STATE.oob_seen.clear()
    findings, code = _run(tmp_path, [f"{app}/ping?host=127.0.0.1",
                                     "--oob-host", "oob.test", "--oob-classes", "cmdi"])
    assert not [f for f in findings if f["type"] == "oob"]
    # but the correlation map is still written so hits can be matched by hand
    folder = sorted((tmp_path / "out").glob("*"))[-1]
    assert (folder / "oob_correlation.jsonl").exists()


def test_mining_discovers_hidden_param_and_dom_lead(app, tmp_path):
    findings, code = _run(tmp_path, [app, "--use-crawler", "--crawler-mode", "static",
                                     "--mine", "--checks", "xss", "--xwordlist", "xss"])
    # a DOM-XSS source->sink lead is flagged from the inline JS
    assert any(f["type"] == "dom_taint" for f in findings), f"no DOM lead, got {findings}"
    lead = next(f for f in findings if f["type"] == "dom_taint")
    assert "location.hash" in (lead.get("indicator") or "")
    # 'debug' is only referenced in JS, so only mining could have found it; the
    # XSS fuzzer then reflects it on /app
    xss = [f for f in findings if f["type"].startswith("xss") and "/app" in (f.get("url") or "")]
    assert xss, f"expected XSS on the mined /app param, got {findings}"


def test_no_mining_without_flag_leaves_hidden_param_untested(app, tmp_path):
    # Without --mine, /app has no known params, so it is not fuzzed and no DOM
    # leads are produced.
    findings, code = _run(tmp_path, [app, "--use-crawler", "--crawler-mode", "static",
                                     "--checks", "xss", "--xwordlist", "xss"])
    assert not any(f["type"] == "dom_taint" for f in findings)


def test_context_aware_form_breaks_out_of_attribute(app, tmp_path):
    # A wordlist payload that cannot escape a quoted attribute on its own. The
    # only way /comment gets flagged is the context-aware attribute break-out.
    wl = tmp_path / "wl.txt"
    wl.write_text("ZZnobreakZZ\n")
    findings, code = _run(tmp_path, [app, "--use-crawler", "--crawler-mode", "static",
                                     "--checks", "xss", "--xwordlist", str(wl)])
    comment = [f for f in findings if f["type"].startswith("xss") and "/comment" in (f.get("url") or "")]
    assert comment, f"expected a context-aware form break-out on /comment, got {findings}"


def test_crawler_mode_active_checks(app, tmp_path):
    # /ping (command injection) is only reached by crawling; the active checks
    # must run over crawled endpoints, not just targeted mode.
    findings, code = _run(tmp_path, [app, "--use-crawler", "--crawler-mode", "static",
                                     "--checks", "cmdi"])
    cmdi = [f for f in findings if f["type"] == "cmdi"]
    assert cmdi, f"expected cmdi via crawl, got {findings}"
    assert any(f.get("param") == "host" for f in cmdi)


def test_crawler_mode_active_checks_reach_post_form_bodies(app, tmp_path):
    # /feedback is a POST form found by crawling; its SSTI only confirms if the
    # active checks fuzz the form body field, not just GET query params.
    findings, code = _run(tmp_path, [app, "--use-crawler", "--crawler-mode", "static",
                                     "--checks", "ssti"])
    ssti = [f for f in findings if f["type"] == "ssti"]
    assert ssti, f"expected ssti on a crawled POST form, got {findings}"
    assert any(f.get("param") == "message" and f.get("method") == "POST" for f in ssti)


def test_safe_crawl_skips_active_checks_on_post_forms(app, tmp_path):
    # --safe means crawler POST forms are never submitted, active checks included
    findings, _code = _run(tmp_path, [app, "--use-crawler", "--crawler-mode", "static",
                                      "--checks", "ssti", "--safe"])
    assert not [f for f in findings if f.get("param") == "message"], findings


def test_crawler_mode_oob(app, tmp_path):
    STATE.oob_seen.clear()
    findings, code = _run(tmp_path, [app, "--use-crawler", "--crawler-mode", "static",
                                     "--oob-host", "oob.test", "--oob-poll", f"{app}/oob-seen",
                                     "--oob-classes", "cmdi"])
    oob = [f for f in findings if f["type"] == "oob"]
    assert oob, f"expected a confirmed OOB finding via crawl, got {findings}"
    assert any(f.get("param") == "host" for f in oob)


def test_safe_crawl_avoids_logout_and_state_change(app, tmp_path):
    before_logout, before_pw = STATE.logout_hits, STATE.pwchange_hits
    findings, code = _run(tmp_path, [app, "--use-crawler", "--crawler-mode", "static",
                                     "--checks", "xss", "--xwordlist", "xss", "--safe"])
    # It still finds the reflected XSS by crawling to /search
    assert any(f["type"].startswith("xss") for f in findings), f"expected XSS via crawl, got {findings}"
    # ...but never logs itself out or submits the change-password form
    assert STATE.logout_hits == before_logout, "crawler followed a logout link"
    assert STATE.pwchange_hits == before_pw, "crawler/--safe submitted a state-changing form"
