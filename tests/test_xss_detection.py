"""
    Tests for reflected-XSS detection and canary payload construction.
"""
import pytest

from fuzzbucket.core import utility
from fuzzbucket.fuzzers import detection

TOKEN = "xq7z9"

def test_xss_detected_in_script_context():
    body = f'<script>var t = "{TOKEN}"; window.__xss_canary__="{TOKEN}"</script>'
    found, ctx = detection.detect_xss(body, TOKEN)
    assert found
    assert ctx == "script_ctx"


def test_xss_not_flagged_when_token_absent():
    found, ctx = detection.detect_xss("<p>nothing to see</p>", TOKEN)
    assert not found
    assert ctx is None


def test_xss_not_flagged_for_escaped_reflection():
    # Token only appears HTML-escaped in text, not in an executable context
    body = f"<p>you searched for &lt;script&gt;{TOKEN}&lt;/script&gt;</p>"
    found, _ = detection.detect_xss(body, TOKEN)
    assert not found


@pytest.mark.parametrize("body", [
    f'<p>&lt;img src=x onerror="x({TOKEN})"&gt;</p>',               # escaped tag, quotes left as they are
    f'<p>you typed onerror="x({TOKEN})"</p>',                       # plain text
    f'<input onfocus="this.select()" value="{TOKEN}">',             # the attribute next to a handler
    f'<a onclick="go()">x</a><p>{TOKEN}</p><b class="y">',          # a handler earlier on the page
    f'<div title=\'onclick="{TOKEN}"\'>x</div>',                    # inside another attribute
    f'<textarea><img src=x onerror="x({TOKEN})"></textarea>',       # shown, not run
    f'<!-- <img src=x onerror="x({TOKEN})"> -->',
    f'<p>href="javascript:{TOKEN}"</p>',
    f'<a href="/go?u=javascript:{TOKEN}">x</a>',
])
def test_text_that_looks_like_a_handler_is_not_xss(body):
    assert detection.detect_xss(body, TOKEN) == (False, None)


@pytest.mark.parametrize("body", [
    f'<img src=x onerror="x({TOKEN})">',
    f"<IMG SRC=x ONERROR='x({TOKEN})'>",
    f'<a href=" javascript:x({TOKEN})">x</a>',
    f'<textarea></textarea><svg onload="x({TOKEN})"></svg>',
])
def test_a_real_handler_is_still_found(body):
    assert detection.detect_xss(body, TOKEN) == (True, "attr_ctx")


def test_xss_handles_empty_body():
    found, _ = detection.detect_xss("", TOKEN)
    assert not found


def test_canary_injects_into_script_block():
    out = utility.canary("<script>alert(1)</script>", TOKEN)
    assert "__XSS_CANARY__" in out
    assert TOKEN in out
    assert out.lower().startswith("<script")


def test_canary_injects_into_javascript_uri():
    out = utility.canary("javascript:alert(1)", TOKEN)
    assert "__XSS_CANARY__" in out
    assert TOKEN in out

def test_canary_roundtrips_through_detector():
    # A canary payload should be recognised by the XSS detector when reflected raw.
    payload = utility.canary("<script>alert(1)</script>", TOKEN)
    found, ctx = detection.detect_xss(payload, TOKEN)
    assert found
    assert ctx == "script_ctx"


@pytest.mark.parametrize("body", [
    f'<script>var x = "{TOKEN}";</script>',                 # inside a double-quoted string
    f"<script>var u = '/go?q={TOKEN}';</script>",           # inside a single-quoted string
    f'<script>var x = "a" + "{TOKEN}" + "b";</script>',     # concatenated, still a string
    f'<script>/* {TOKEN} */ run();</script>',               # inside a block comment
    f'<script>// note {TOKEN}\nrun();</script>',            # inside a line comment
])
def test_token_inside_a_js_string_or_comment_is_not_xss(body):
    # Correctly quoted/escaped reflection into a script is not executable
    assert detection.detect_xss(body, TOKEN) == (False, None)


@pytest.mark.parametrize("body", [
    f'<script>var x = {TOKEN};</script>',                   # unquoted: executable
    f'<script>var x = "";{TOKEN}();//";</script>',          # breaks out of the string
])
def test_token_in_executable_script_position_is_xss(body):
    assert detection.detect_xss(body, TOKEN) == (True, "script_ctx")


def test_the_tools_own_canary_inside_a_js_string_is_not_xss():
    import json

    marked = utility.canary("<b>hi</b>", TOKEN)
    inner = marked.replace("</", "<\\/")      # a browser would not close the script here
    dq = f'<script>var q = {json.dumps(inner)};</script>'
    sq = "<script>var q = '" + inner.replace("\\", "\\\\").replace("'", "\\'") + "';</script>"
    assert detection.detect_xss(dq, TOKEN) == (False, None)
    assert detection.detect_xss(sq, TOKEN) == (False, None)


def test_the_tools_own_canary_executing_is_xss():
    marked = utility.canary("<b>hi</b>", TOKEN)
    assert detection.detect_xss(f"<div>{marked}</div>", TOKEN)[0] is True
    assert detection.detect_xss(f"<script>{marked}</script>", TOKEN)[0] is True


# --- a script is read once, left to right ---------------------------------------

SET = f"window.__XSS_CANARY__='{TOKEN}'"


@pytest.mark.parametrize("body", [
    f'<script>var u = "http://t/"; var q = "x {SET}";</script>',            # the // is no comment
    f"<script>var u = '//t'; var q = \"it's {SET}\";</script>",
    f"<script>/* it's here: {SET} */ run();</script>",                      # the ' opens no string
    f"<script>// don't: {SET}\nrun();</script>",
    f"<script>var q = `{SET}`;</script>",
    f"<script>var q = `a ${{b + '{SET.replace(chr(39), chr(34))}'}} c`;</script>",
    f"<script>var r = /['\"]/; var q = \"{SET}\";</script>",                # nor does one in a regex
    f"<script>if (a) /['\"]/.test(b); var q = \"{SET}\";</script>",
    f"<script>if (a) /{SET}/.test(b);</script>",
    f"<script>var q = '\n{SET};//';</script>",                              # broken, so nothing runs
    f'<script type="application/json">{{"q": {TOKEN}}}</script>',
    f"<!-- <script>{SET}</script> -->",
    f"<textarea><script>{SET}</script></textarea>",
    f'<img src="javascript:{SET}">',
    f"<body onload=\"track('\\'{SET.replace(chr(39), chr(92) + chr(39))}')\">",
])
def test_a_canary_that_cannot_run_is_not_xss(body):
    assert detection.detect_xss(body, TOKEN) == (False, None)


@pytest.mark.parametrize("body,where", [
    (f'<script>var u = "http://t/"; var q = "x";{SET};//";</script>', "script_ctx"),
    (f"<script>/* a */{SET};/* b */</script>", "script_ctx"),
    (f"<script>var q = `a`;{SET};//`;</script>", "script_ctx"),
    (f"<script>var q = `a ${{{SET}}} b`;</script>", "script_ctx"),
    (f"<script>var q = 8 / 2; {SET}; var r = 1 / 2;</script>", "script_ctx"),
    (f"<script>if (a) /'/.test(b); {SET};</script>", "script_ctx"),       # a regex after a condition
    (f"<script>while (f(a) && (b)) /* it */ /\"/.exec(c); {SET};</script>", "script_ctx"),
    (f"<script>q = `${{(() => {{ if (a) /'/.test(b) }})()}}`; {SET};</script>", "script_ctx"),
    (f"<script>x = (a + b) / 2; {SET}; y = f(a) / 2;</script>", "script_ctx"),
    (f"<script>x = o.if(a) / 2; {SET}; y = 1 / 2;</script>", "script_ctx"),
    (f'<script type="module">{SET}</script>', "script_ctx"),
    (f'<iframe src="javascript:{SET}"></iframe>', "attr_ctx"),
    (f'<body onload="track(\'\');{SET};(\'\')">', "attr_ctx"),
    (f'<svg onload=\\"{SET}\\">', "attr_ctx"),              # its quotes are broken, the tag is ours
])
def test_a_canary_that_runs_is_xss(body, where):
    assert detection.detect_xss(body, TOKEN) == (True, where)


@pytest.mark.parametrize("around", [
    '<script>var home = "http://t/";\nvar q = %s;</script>',
    '<script>var home = "//cdn.t/a";\nvar q = %s, r = "b";</script>',
    "<script>/* what's searched */ var q = %s;</script>",
    "<script>// don't cache\nvar q = %s;</script>",
])
def test_an_escaped_payload_in_a_js_string_is_not_xss(around):
    import html
    import json

    for payload in ('<script>alert(1)</script>', '"><img src=x onerror=alert(1)>', "';alert(1);//"):
        marked = utility.canary(payload, TOKEN)
        for shown in (json.dumps(marked).replace("</", "<\\/"), f'"{html.escape(marked)}"'):
            assert detection.detect_xss(around % shown, TOKEN) == (False, None)
