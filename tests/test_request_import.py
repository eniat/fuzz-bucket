"""
    What is read from a -r file or an OpenAPI spec is what gets sent: nothing
    dropped or mangled without a word.
"""
import json

import pytest

from fuzzbucket.core import openapi, targeting
from offline import form, path, query, scan

MULTIPART = ("POST /up HTTP/1.1\nHost: t.test\nContent-Type: multipart/form-data; boundary=X\n\n"
             '--X\nContent-Disposition: form-data; name="q"\n\nhello\n--X--\n')
XML = "POST /soap HTTP/1.1\nHost: t.test\nContent-Type: text/xml\n\n<a><id>1</id></a>\n"


@pytest.mark.parametrize("raw,kind", [(MULTIPART, "multipart/form-data"), (XML, "text/xml"),
                                      ("POST /x HTTP/1.1\nHost: t.test\n\nhello\n", "request")])
def test_a_body_that_cannot_be_read_is_refused(monkeypatch, tmp_path, raw, kind):
    with pytest.raises(ValueError, match=kind):
        targeting.parse_raw_request(raw)
    file = tmp_path / "r.txt"
    file.write_text(raw)
    run = scan(monkeypatch, tmp_path, lambda req: (200, {}, "ok"), ["-r", str(file), "--checks", "xss"])
    assert run.code == 2 and run.sent == []


def test_repeated_fields_keep_all_their_values():
    raw = ("POST /s?tag=a&tag=b&id=1 HTTP/1.1\nHost: t.test\n"
           "Content-Type: application/x-www-form-urlencoded\n\nrole=x&role=y&name=n")
    spec = targeting.parse_raw_request(raw)
    assert spec.query_values == {"tag": ["a", "b"], "id": "1"}
    assert spec.body_values == {"role": ["x", "y"], "name": "n"}


def _spec(tmp_path, body, version=3):
    root = ({"openapi": "3.0.0", "servers": [{"url": "http://t.test"}]} if version == 3
            else {"swagger": "2.0", "host": "t.test", "schemes": ["http"]})
    file = tmp_path / "spec.json"
    file.write_text(json.dumps({**root, "paths": {"/save": {"post": body}}}))
    return str(file)


FORM = {"application/x-www-form-urlencoded": {"schema": {"type": "object", "properties": {
    "name": {"type": "string", "example": "bob"}, "age": {"type": "integer", "example": 7}}}}}


@pytest.mark.parametrize("operation,version", [
    ({"requestBody": {"content": FORM}}, 3),
    ({"parameters": [{"name": "name", "in": "formData", "type": "string", "example": "bob"},
                     {"name": "age", "in": "formData", "type": "integer", "example": 7}]}, 2)])
def test_a_form_body_in_a_spec_is_imported(tmp_path, operation, version):
    spec = openapi.load_spec(_spec(tmp_path, operation, version))
    [(target, meta)] = openapi.specs_from_openapi(spec, methods=("POST",))
    assert target.json_body is None and target.body_values == {"name": "bob", "age": "7"}
    assert meta["unsupported_body"] == ""


def test_an_unsupported_body_in_a_spec_makes_the_run_incomplete(monkeypatch, tmp_path):
    operation = {"parameters": [{"name": "q", "in": "query", "schema": {"type": "string"}}],
                 "requestBody": {"content": {"multipart/form-data": {"schema": {"type": "object"}}}}}
    run = scan(monkeypatch, tmp_path, lambda req: (200, {}, "ok"),
               ["--openapi", _spec(tmp_path, operation), "--openapi-methods", "POST", "--checks", "xss",
                "--base-url", "http://t.test"])
    assert run.code == 2 and any("multipart/form-data" in why for why in run.incomplete)


def test_the_crawler_presses_the_real_submit_button(monkeypatch, tmp_path):
    page = '<form method=post action=/go><input name=q><button name=act value=save>Save</button></form>'
    run = scan(monkeypatch, tmp_path, lambda req: (200, {}, page if path(req) == "/" else "ok"),
               ["http://t.test/", "--use-crawler", "-m", "static"])
    [post] = [r for r in run.sent if r.method == "POST"]
    assert form(post) == {"q": "", "act": "save"} and query(post) == {}


@pytest.mark.parametrize("body,kind", [("null", "application/json"), ("[]x", "application/json")])
def test_json_without_a_value_to_fuzz_is_refused(body, kind):
    with pytest.raises(ValueError, match="no field was found"):
        targeting.parse_raw_request(f"POST /x HTTP/1.1\nHost: t.test\nContent-Type: {kind}\n\n{body}\n")
