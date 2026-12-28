"""
    Findings that were wrong, missing or filed under the wrong page: content
    differences without a control, error texts read as file reads, dropped DOM
    fragments, stored XSS on the page a submit redirects to.
"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import pytest

from fuzzbucket.core import controller, utility
from fuzzbucket.core.reporting import Finding
from fuzzbucket.fuzzers import active_checks, detection, sqli_verify
from fuzzbucket.runtime import runstate, throttle
from offline import select

ROWS = "<table>" + "<tr><td>row</td><td>some longer cell text</td></tr>" * 12 + "</table>"


def _page(text, status=200):
    return SimpleNamespace(text=text, status_code=status, url="http://t/", headers={}, content=text.encode())


# --- SQLi: a changed page needs a control -------------------------------------

def _sql(value):
    """A real numeric query with errors hidden: the other rows show only when the WHERE is always true"""
    return _page("<p>one row</p>" + (ROWS if select(f"id-1={value}") else ""))


def test_true_and_false_conditions_confirm():
    assert sqli_verify.verify_content_diff(_sql, "1 or 1=1-- ")[0] == "confirmed"


def test_not_found_page_is_not_sqli():
    # Any unknown value gets the same long help page, SQL or not
    def app(value):
        return _page("<p>item</p>" if value == "1" else "<p>no such item</p>" + "<p>help</p>" * 60)
    conf, indicator = sqli_verify.verify_content_diff(app, "1 or 1=1-- ")
    assert conf == "tentative" and "not_sql" in indicator


def test_block_page_is_not_sqli():
    def app(value):
        return _page("<p>blocked</p>" * 60 if " or " in value else "<p>item</p>")
    conf, indicator = sqli_verify.verify_content_diff(app, "1 or 1=1-- ")
    assert conf == "tentative" and "false condition" in indicator


def test_page_that_changes_on_its_own_is_not_sqli():
    sizes = iter([10, 90, 10, 90, 10, 90])
    conf, indicator = sqli_verify.verify_content_diff(lambda v: _page("<p>news</p>" * next(sizes)), "' or 1=1")
    assert conf == "tentative" and "unstable" in indicator


@pytest.mark.parametrize("payload,twin", [
    ("1 or 1=1-- ", "1 or 1=2-- "),
    ("' or '1'='1", "' or '1'='2"),
    ("' or 1=1 or ''='", None),         # still true with 1=2, so no use as a control
    ("' union select 1,2-- ", None),
    ("1 or 11=11", None),
])
def test_false_twin(payload, twin):
    assert sqli_verify._false_twin(payload) == twin


def test_later_payload_can_confirm_and_is_the_one_reported():
    f = Finding(type="sqli_inj", url="http://t/i", method="GET", param="id", payload="1'", status_code=200,
                payload_samples=["1'", "1 or 1=1-- "])
    sqli_verify.mark(f, "content_diff", 200)
    sent = []

    def send(value):
        sent.append(value)
        page = _sql(value)
        page.request = SimpleNamespace(method="GET", url=f"http://t/i?id={value}", headers={}, body=None)
        return page

    sqli_verify.verify_pending([f], lambda _f: (send, 200, "id"))
    assert (f.confidence, f.payload) == ("confirmed", "1 or 1=1-- ")
    assert "1 or 1=1" in f.evidence["request"]["url"]
    assert len(sent) < 12



# --- path traversal: contents against error text ------------------------------

@pytest.mark.parametrize("shown,verdict", [
    ("<p>how to use /bin/bash</p>", "suspicious"),
    ("<p>the [fonts] section</p>", "suspicious"),
    ("bin:x:2:2:bin:/bin\ndaemon:x:1:1", "vulnerable"),
    ("[fonts]\n[extensions]", "vulnerable"),
    ("Linux version 5.15.0-91 (gcc 11.4.0) #101-Ubuntu SMP", "vulnerable"),
    ("root:x:0:0:root:/root", "vulnerable"),
])
def test_one_line_a_normal_page_can_have_is_a_lead(shown, verdict):
    assert detection.detect_path_traversal(_page(shown), {"content": "<p>ok</p>", "status_code": 200})[0] == verdict


def test_error_text_is_only_suspicious():
    kind, _ = detection.detect_path_traversal(_page("Permission denied"), {"content": "<p>ok</p>", "status_code": 200})
    assert kind == "suspicious"
    kind, _ = detection.detect_path_traversal(_page("permission denied\nroot:x:0:0:root:/root"), {})
    assert kind == "vulnerable"


def test_similarity_threshold_defaults_to_the_config():
    # The adapter passes None, which raised on every page close to the baseline
    dete = controller.build_ctx(SimpleNamespace()).dete
    base = {"content": "<p>same page</p>", "status_code": 200}
    assert dete.detect_path_traversal(_page("<p>same page</p>"), base)[0] == "skip_similar"


# --- open redirect in the body ------------------------------------------------

@pytest.mark.parametrize("html,hit", [
    ("<meta http-equiv='refresh' content='0; url={}'>", True),
    ("<script>window.location = \"{}\"</script>", True),
    ("<script>location.replace('{}')</script>", True),
    ("<p>You searched for {}</p><script>if (x) window.location.href = '/home'</script>", False),
    ("<a href='{}'>next</a><script>window.location.hash</script>", False),
])
def test_body_redirect_must_go_to_the_payload(html, hit):
    point = active_checks.InjectionPoint(send=lambda v, allow_redirects=True: _page(html.format(v)),
                                         param="next", method="GET", url="http://t/go")
    assert bool(active_checks.detect_open_redirect(point)) is hit


# --- reported URL -------------------------------------------------------------

def test_collapse_keeps_the_real_url():
    out = utility.collapse_duplicates([
        Finding(type="xss_param", url="http://t/app/view.php", method="GET", param="q", indicator="a"),
        Finding(type="xss_param", url="http://t/admin/view.php", method="GET", param="q", indicator="a"),
    ])
    assert {f.url for f in out} == {"http://t/app/view.php", "http://t/admin/view.php"}


# --- DOM XSS candidates -------------------------------------------------------

def test_query_and_fragment_are_tested_in_one_load():
    from fuzzbucket.fuzzers.xss_dom import DomXSSFuzzer
    ctx = controller.build_ctx(SimpleNamespace())
    fuzzer = DomXSSFuzzer("http://t/", ctx=ctx)
    fuzzer.prepare({"forms": [], "endpoints": [{"url": "/spa", "params": ["q"]}]})
    # The fragment was built but dropped as a duplicate of the query
    assert len(fuzzer.candidates) == len(fuzzer.pre_payloads)
    for url, _raw, canaries in fuzzer.candidates:
        (q_label, in_query), (f_label, in_fragment) = canaries
        assert (q_label, f_label) == ("q", "#fragment")
        assert in_query in urlparse(url).query and in_fragment in urlparse(url).fragment


def _dom_queries(form=None, **endpoint):
    from fuzzbucket.fuzzers.xss_dom import DomXSSFuzzer
    fuzzer = DomXSSFuzzer("http://t/", ctx=controller.build_ctx(SimpleNamespace()))
    fuzzer.prepare({"forms": [form] if form else [], "endpoints": [endpoint] if endpoint else []})
    assert len(fuzzer.candidates) % len(fuzzer.pre_payloads) == 0
    # The parameters that carry a payload, and the values of the others
    out = {}
    for url, _raw, canaries in fuzzer.candidates:
        query = {k: v[0] for k, v in parse_qs(urlparse(url).query, keep_blank_values=True).items()}
        hit = tuple(n for n, v in query.items() if any(token in v for _label, token in canaries))
        out.setdefault(hit, []).append({n: v for n, v in query.items() if n not in hit})
    return {hit: others[0] for hit, others in out.items()}


def test_dom_payload_goes_in_one_parameter_and_the_others_keep_their_value():
    # In every parameter at once, ?page= no longer opened the page
    assert _dom_queries(url="/", params=["page", "q"], values={"page": "search"}) == {
        ("page",): {"q": "1"}, ("q",): {"page": "search"}}


def test_dom_check_honours_param_and_the_skip_list():
    values = {"page": "search", "q": "a", "csrf_token": "t0k"}
    only = {"form_fields": sorted(values), "values": values, "fuzz_only": {"q"}}
    assert _dom_queries(url="/", params=sorted(values), values=values, fuzz_only={"q"}) == {
        ("q",): {"page": "search", "csrf_token": "t0k"}}
    assert _dom_queries(form={"url": "/", "method": "GET", **only}) == {
        ("q",): {"page": "search", "csrf_token": "t0k"}}
    assert set(_dom_queries(url="/", params=sorted(values), values=values)) == {("page",), ("q",)}


def test_dom_fragment_is_tested_when_no_parameter_can_be():
    assert _dom_queries(url="/", params=["token"], values={"token": "t0k"}) == {(): {"token": "t0k"}}


def test_dom_check_of_a_targeted_get_is_not_doubled():
    # It is handed over as an endpoint and as a form
    from fuzzbucket.fuzzers.xss_dom import DomXSSFuzzer
    fuzzer = DomXSSFuzzer("http://t/", ctx=controller.build_ctx(SimpleNamespace()))
    fuzzer.prepare({"forms": [{"url": "http://t/", "method": "GET", "form_fields": ["q"], "values": {"q": "a"}}],
                    "endpoints": [{"url": "http://t/", "params": ["q"], "values": {"q": "a"}}]})
    assert len(fuzzer.candidates) == len(fuzzer.pre_payloads)


# --- stored XSS ----------------------------------------------------------------

class _Guestbook(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, code=200, location=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(data)

    def _handle(self):
        srv, path = self.server, urlparse(self.path).path
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if self.command == "POST":
            srv.entries.append(parse_qs(raw).get("msg", [""])[0])
            if path == "/add":
                return self._send("", 302, "/board?id=7")
        shown = path == "/same" or self.path == "/board?id=7"
        return self._send("<html>" + ("".join(srv.entries) if shown else "<form></form>") + "</html>")

    do_GET = do_POST = _handle


@pytest.fixture
def guestbook():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Guestbook)
    srv.url, srv.entries = f"http://127.0.0.1:{srv.server_address[1]}", []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    runstate.reset()
    throttle.configure({"rate": {}})
    yield srv
    srv.shutdown()
    srv.server_close()


def _fuzz(kind, url, tmp_path):
    words = tmp_path / "xss.txt"
    words.write_text("<script>alert(1)</script>\n")
    ctx = controller.build_ctx(SimpleNamespace())
    fuzzer = ctx.fuzz.create(kind, base_url=url, wordlist_path=str(words), token="XSSCanary-abc12345", ctx=ctx)
    return fuzzer.run({"forms": [{"url": url, "method": "POST", "form_fields": ["msg"]}]})


def test_stored_xss_on_the_page_the_submit_redirects_to(guestbook, tmp_path):
    found = _fuzz("xss_stored", f"{guestbook.url}/add", tmp_path)
    assert found and {f.type for f in found} == {"xss_stored"}
    assert found[0].url == f"{guestbook.url}/board?id=7"


def test_reflected_check_reports_a_payload_that_persists(guestbook, tmp_path):
    # Used to be dropped as "that is the stored check's job", also when that
    # check was not selected
    found = _fuzz("xss_form", f"{guestbook.url}/same", tmp_path)
    assert found and {f.type for f in found} == {"xss_stored"}
    assert found[0].evidence["curl"].count("curl") == 2     # the submit, then the page
