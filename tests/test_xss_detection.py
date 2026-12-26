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
