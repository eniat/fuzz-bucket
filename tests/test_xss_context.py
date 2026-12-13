"""
    Tests for context-aware XSS payload selection.
"""
from fuzzbucket.fuzzers import xss_context as xc


M = "xssprobeMARK"
TOK = "XSSCanary-abcd1234"


def test_detect_html_text():
    html = "<div>hello %s world</div>" % M
    assert xc.detect_contexts(html, M) == {xc.HTML_TEXT}


def test_detect_double_quoted_attr():
    html = '<input value="%s">' % M
    assert xc.detect_contexts(html, M) == {xc.ATTR_DOUBLE}


def test_detect_single_quoted_attr():
    html = "<input value='%s'>" % M
    assert xc.detect_contexts(html, M) == {xc.ATTR_SINGLE}


def test_detect_unquoted_attr():
    html = "<input value=%s>" % M
    assert xc.detect_contexts(html, M) == {xc.ATTR_UNQUOTED}


def test_detect_script_string():
    html = '<script>var x = "%s";</script>' % M
    assert xc.detect_contexts(html, M) == {xc.SCRIPT_STRING_DOUBLE}


def test_detect_script_block():
    html = "<script>var x = %s;</script>" % M
    assert xc.detect_contexts(html, M) == {xc.SCRIPT_BLOCK}


def test_detect_comment():
    html = "<!-- %s -->" % M
    assert xc.detect_contexts(html, M) == {xc.COMMENT}


def test_detect_not_reflected_is_empty():
    assert xc.detect_contexts("<div>nothing here</div>", M) == set()


def test_context_payloads_carry_token_and_match_context():
    # a double-quoted attribute should get a quote-breakout payload
    pays = xc.context_payloads({xc.ATTR_DOUBLE}, TOK)
    marks = [m for _label, m in pays]
    assert marks
    assert all(TOK in m for m in marks)
    assert any(m.startswith('">') for m in marks)


def test_prebuilt_context_payloads_are_url_encoded_tuples():
    html = '<input value="%s">' % M
    out = xc.prebuilt_context_payloads(html, M, TOK)
    assert out
    for label, marked, enc in out:
        assert label.startswith("ctx:")
        assert TOK in marked
        assert "%" in enc  # url-encoded


def test_breakout_payload_is_detected_as_xss():
    # the attribute-breakout payload, reflected verbatim, must trip detect_xss
    from fuzzbucket.fuzzers.detection import detect_xss
    pays = xc.context_payloads({xc.ATTR_DOUBLE}, TOK)
    marked = pays[0][1]
    page = '<input value="%s">' % marked  # reflected, breaking out of the attr
    ok, _indicator = detect_xss(page, TOK)
    assert ok
