"""
    OpenAPI / Swagger import: the parser (schema -> example values, parameter
    locations, $ref, method filter, server resolution) and an end-to-end run
    against a fixture API where only the spec reveals the endpoints.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

import pytest

from fuzzbucket.core import controller, openapi
from fuzzbucket.core.cli import build_parser
from offline import form, run_cli, scan, select

SQL_ERROR = "You have an error in your SQL syntax; check the manual"


def _spec(base="https://api.test"):
    return {
        "openapi": "3.0.0",
        "servers": [{"url": base}],
        "components": {
            "schemas": {
                "NewUser": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "role": {"type": "string", "enum": ["user", "admin"]},
                        "age": {"type": "integer"},
                        "profile": {"type": "object", "properties": {"bio": {"type": "string"}}},
                    },
                }
            }
        },
        "paths": {
            "/items": {
                "get": {"parameters": [{"name": "q", "in": "query", "schema": {"type": "string"}}]},
            },
            "/users/{id}": {
                "parameters": [{"name": "id", "in": "path", "required": True,
                                "schema": {"type": "integer"}}],
                "get": {},
                "delete": {},
            },
            "/users": {
                "post": {
                    "requestBody": {"content": {"application/json": {
                        "schema": {"$ref": "#/components/schemas/NewUser"}}}},
                },
            },
        },
    }


# --- parser ------------------------------------------------------------------

def test_example_for_builds_typed_values():
    s = _spec()
    schema = s["components"]["schemas"]["NewUser"]
    val = openapi._example_for(s, schema)
    assert val["role"] == "user"            # enum -> first
    assert isinstance(val["age"], int)
    assert val["profile"] == {"bio": "test"}  # nested object


def test_method_filter_defaults_to_get_head():
    targets = openapi.specs_from_openapi(_spec())
    methods = {t[0].method for t in targets}
    assert methods == {"GET"}               # no HEAD declared, DELETE/POST excluded
    paths = {urlparse(t[0].url).path for t in targets}
    assert paths == {"/items", "/users/1"}  # {id} filled with a valid integer


def test_opt_in_to_state_changing_methods():
    targets = openapi.specs_from_openapi(_spec(), methods=["GET", "POST", "DELETE"])
    by = {(t[0].method, urlparse(t[0].url).path) for t in targets}
    assert ("DELETE", "/users/1") in by
    assert ("POST", "/users") in by


def test_a_delete_is_tested_with_the_json_body_it_declares(monkeypatch, tmp_path):
    spec = _spec("http://127.0.0.1")
    spec["paths"] = {"/users": {"delete": spec["paths"]["/users"]["post"]}}
    file = tmp_path / "spec.json"
    file.write_text(json.dumps(spec))
    res = scan(monkeypatch, tmp_path / "out", lambda req: (200, {}, "ok"), [
        "--openapi", str(file), "--openapi-methods", "DELETE", "--checks", "sqli"])
    assert res.code == 0, res.incomplete
    assert {r.method for r in res.sent} == {"DELETE"}
    assert json.loads(res.sent[0].body)["role"] == "user"


def test_a_delete_without_a_json_body_is_reported_as_untested(monkeypatch, tmp_path):
    file = tmp_path / "spec.json"
    file.write_text(json.dumps(_spec("http://127.0.0.1")))
    res = scan(monkeypatch, tmp_path / "out", lambda req: (200, {}, "ok"), [
        "--openapi", str(file), "--openapi-methods", "DELETE", "--checks", "sqli"])
    assert res.code == 2 and not res.sent


def test_swagger2_body_on_the_path_is_used():
    body = {"name": "b", "in": "body", "schema": {"properties": {"email": {"type": "string"}}}}
    spec = {"swagger": "2.0", "host": "api.test", "schemes": ["https"],
            "paths": {"/users": {"parameters": [body], "post": {}}}}
    [(target, _meta)] = openapi.specs_from_openapi(spec, methods=["POST"])
    assert target.body_params == ["email"]
    # the operation's own body wins
    own = {"name": "b", "in": "body", "schema": {"properties": {"phone": {"type": "string"}}}}
    spec["paths"]["/users"]["post"] = {"parameters": [own]}
    [(target, _meta)] = openapi.specs_from_openapi(spec, methods=["POST"])
    assert target.body_params == ["phone"]


def test_json_body_becomes_leaf_params():
    targets = openapi.specs_from_openapi(_spec(), methods=["POST"])
    spec = next(t[0] for t in targets if t[0].method == "POST")
    assert spec.json_body["role"] == "user"
    assert set(spec.body_params) >= {"name", "role", "age", "profile.bio"}


def test_a_date_in_a_yaml_spec_can_be_sent(monkeypatch, tmp_path):
    # YAML reads a bare date as a date, which no JSON body can hold
    spec = tmp_path / "spec.yaml"
    spec.write_text("""
openapi: 3.0.0
servers: [{url: "http://127.0.0.1"}]
paths:
  /book:
    post:
      requestBody:
        content:
          application/json:
            schema:
              properties:
                day: {type: string, example: 2024-01-01}
                at: {type: string, example: 2024-01-01T10:00:00Z}
                name: {type: string}
""")
    res = scan(monkeypatch, tmp_path / "out", lambda req: (200, {}, "booked"), [
        "--openapi", str(spec), "--openapi-methods", "POST", "--checks", "sqli"])
    assert res.code == 0, res.incomplete
    first = json.loads(res.sent[0].body)
    assert (first["day"], first["at"]) == ("2024-01-01", "2024-01-01T10:00:00Z")


def test_path_meta_is_returned_for_injection():
    targets = openapi.specs_from_openapi(_spec())
    meta = next(m for s, m in targets if s.url.endswith("/users/1"))
    assert meta["template"] == "/users/{id}"
    assert set(meta["values"]) == {"id"}


def test_base_url_override_wins():
    targets = openapi.specs_from_openapi(_spec(), base_url="http://127.0.0.1:9/api")
    assert all(t[0].url.startswith("http://127.0.0.1:9/api") for t in targets)


def test_swagger2_host_and_basepath():
    spec = {"swagger": "2.0", "host": "api.test", "basePath": "/v1", "schemes": ["https"],
            "paths": {"/ping": {"get": {}}}}
    targets = openapi.specs_from_openapi(spec)
    assert targets[0][0].url == "https://api.test/v1/ping"


def test_spec_without_server_needs_base_url():
    spec = {"openapi": "3.0.0", "paths": {"/x": {"get": {}}}}
    with pytest.raises(openapi.OpenAPIError):
        openapi.specs_from_openapi(spec)


def test_parse_yaml_spec(tmp_path):
    y = tmp_path / "spec.yaml"
    y.write_text("openapi: 3.0.0\nservers:\n  - url: https://api.test\npaths:\n  /p:\n    get: {}\n")
    spec = openapi.load_spec(str(y))
    assert openapi.specs_from_openapi(spec)[0][0].url == "https://api.test/p"


def test_no_matching_operations_errors():
    with pytest.raises(openapi.OpenAPIError):
        openapi.specs_from_openapi({"openapi": "3.0.0", "servers": [{"url": "https://a"}],
                                    "paths": {"/x": {"post": {}}}}, methods=["GET"])


# --- end to end --------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, code=200):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        # /search?q= : reflected XSS (query param)
        if u.path == "/search":
            return self._send(f"<html>Results: {q.get('q', '')}</html>")
        # /users/<id> : error-based SQLi in the path segment
        if u.path.startswith("/users/"):
            seg = unquote(u.path.split("/users/", 1)[1])   # real servers decode the path
            if "'" in seg or '"' in seg:
                return self._send(f"<html>{SQL_ERROR}</html>")
            return self._send("<html>user ok</html>")
        return self._send("not found", 404)

    def do_POST(self):
        u = urlparse(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode()
        if u.path == "/orders":
            try:
                data = json.loads(raw)
            except Exception:
                data = {}
            if "'" in str(data.get("note", "")):   # SQLi on a JSON leaf
                return self._send(f"<html>{SQL_ERROR}</html>")
            return self._send('{"ok": true}')
        return self._send("ok")


@pytest.fixture(scope="module")
def api():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _api_spec(base):
    return {
        "openapi": "3.0.0",
        "servers": [{"url": base}],
        "paths": {
            "/search": {"get": {"parameters": [
                {"name": "q", "in": "query", "schema": {"type": "string"}}]}},
            "/users/{id}": {"get": {"parameters": [
                {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}]}},
            "/orders": {"post": {"requestBody": {"content": {"application/json": {
                "schema": {"type": "object", "properties": {"note": {"type": "string"}}}}}}}},
        },
    }


def _run(tmp_path, spec_path, extra):
    outdir = tmp_path / "out"
    argv = ["--openapi", str(spec_path), *extra, "--out", str(outdir),
            "--no-banner", "--no-progress", "--no-color", "--max-rps", "0"]
    code = controller.run(build_parser().parse_args(argv))
    folders = sorted(outdir.glob("*")) if outdir.exists() else []
    data = json.loads((folders[-1] / "findings.json").read_text()) if folders else {}
    return data.get("findings", []), code, (folders[-1] if folders else None)


def test_openapi_run_finds_query_xss_and_path_sqli(api, tmp_path):
    spec = tmp_path / "s.json"
    spec.write_text(json.dumps(_api_spec(api)))
    findings, code, _ = _run(tmp_path, spec, ["--checks", "xss,sqli", "--report-all"])
    xss = [f for f in findings if f["type"].startswith("xss") and f["param"] == "q"]
    path_sqli = [f for f in findings if f["type"].startswith("sqli") and f["param"] == "path:id"]
    assert xss, f"query XSS not found: {findings}"
    assert path_sqli, f"path-parameter SQLi not found: {findings}"
    assert code == 1


def test_openapi_default_methods_skip_post_body(api, tmp_path):
    # POST is not imported by default, so the JSON-leaf SQLi is never reached
    spec = tmp_path / "s.json"
    spec.write_text(json.dumps(_api_spec(api)))
    findings, _code, _ = _run(tmp_path, spec, ["--checks", "sqli", "--report-all"])
    assert not [f for f in findings if f["param"] == "note"]


def test_openapi_post_opt_in_finds_json_leaf_sqli(api, tmp_path):
    spec = tmp_path / "s.json"
    spec.write_text(json.dumps(_api_spec(api)))
    findings, code, _ = _run(tmp_path, spec, ["--checks", "sqli", "--report-all",
                                              "--openapi-methods", "GET,POST"])
    assert [f for f in findings if f["param"] == "note" and f["type"].startswith("sqli")], findings
    assert code == 1


def test_openapi_writes_sarif(api, tmp_path):
    spec = tmp_path / "s.json"
    spec.write_text(json.dumps(_api_spec(api)))
    _findings, _code, folder = _run(tmp_path, spec, ["--checks", "xss,sqli", "--report-all"])
    sarif = json.loads((folder / "findings.sarif").read_text())
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "FuzzBucket"
    assert sarif["runs"][0]["results"]


def test_server_variables_use_declared_default():
    spec = {
        "openapi": "3.0.0",
        "servers": [{"url": "https://{environment}.api.test/{version}",
                     "variables": {"environment": {"default": "staging"},
                                   "version": {"default": "v2", "enum": ["v1", "v2"]}}}],
        "paths": {"/health": {"get": {}}},
    }
    targets = openapi.specs_from_openapi(spec)
    assert targets[0][0].url == "https://staging.api.test/v2/health"


def test_operation_level_server_overrides_root_server():
    spec = {
        "openapi": "3.0.0",
        "servers": [{"url": "https://root.api.test"}],
        "paths": {"/health": {"get": {"servers": [{"url": "https://operation.api.test/v3"}]}}},
    }
    targets = openapi.specs_from_openapi(spec)
    assert targets[0][0].url == "https://operation.api.test/v3/health"


def test_server_variable_without_default_is_rejected():
    spec = {
        "openapi": "3.0.0",
        "servers": [{"url": "https://{environment}.api.test",
                     "variables": {"environment": {"enum": ["dev", "prod"]}}}],
        "paths": {"/health": {"get": {}}},
    }
    with pytest.raises(openapi.OpenAPIError, match="unresolved variable"):
        openapi.specs_from_openapi(spec)


def test_path_level_server_overrides_root_server():
    spec = {
        "openapi": "3.0.0",
        "servers": [{"url": "https://root.api.test"}],
        "paths": {"/health": {"servers": [{"url": "https://path.api.test/v4"}], "get": {}}},
    }
    targets = openapi.specs_from_openapi(spec)
    assert targets[0][0].url == "https://path.api.test/v4/health"


# --- specs that used to stop the import, or be sent wrong ------------------------

def _operation(operation, method="get", path="/x", **spec):
    full = {"openapi": "3.0.0", "servers": [{"url": "http://t.test"}], "paths": {path: {method: operation}}, **spec}
    return openapi.specs_from_openapi(full, methods=[method.upper()])[0]


@pytest.mark.parametrize("ctype", ["application/json", "application/x-www-form-urlencoded"])
def test_a_media_type_without_a_schema_does_not_stop_the_import(ctype):
    target, _ = _operation({"requestBody": {"content": {ctype: None}}}, "post")
    assert target.url == "http://t.test/x"


def test_a_schema_that_contains_itself_is_built_once():
    node = {"type": "object", "properties": {"name": {"type": "string"}, "next": {"$ref": "#/components/schemas/N"},
                                             "kids": {"type": "array", "items": {"$ref": "#/components/schemas/N"}}}}
    target, _ = _operation({"requestBody": {"content": {"application/json": {
        "schema": {"$ref": "#/components/schemas/N"}}}}}, "post", components={"schemas": {"N": node}})
    assert target.json_body == {"name": "test", "kids": []}


def test_schemas_that_all_name_each_other_stay_small():
    names = [f"S{i}" for i in range(30)]
    every = {"type": "object", "properties": {n: {"$ref": f"#/components/schemas/{n}"} for n in names}}
    spec = {"components": {"schemas": dict.fromkeys(names, every)}}
    body = openapi._example_for(spec, {"$ref": "#/components/schemas/S0"})
    assert len(json.dumps(body)) < 20_000


def test_values_are_written_the_way_the_api_reads_them():
    def param(name, where, example):
        return {"name": name, "in": where, "example": example}

    target, meta = _operation({"parameters": [
        param("active", "query", True), param("ids", "query", [1, 2]), param("none", "query", None),
        param("X-On", "header", False), param("name", "path", "a/b c?"), param("flag", "path", True),
    ]}, path="/u/{name}/{flag}")
    assert target.query_values == {"active": "true", "ids": ["1", "2"], "none": ""}
    assert target.headers == {"X-On": "false"}
    assert target.url == "http://t.test/u/a%2Fb%20c%3F/true"
    assert meta["values"] == {"name": "a/b c?", "flag": "true"}


def test_a_path_parameter_is_tested_with_the_form_its_operation_needs(monkeypatch, tmp_path):
    def app(req):
        if form(req) != {"text": "hi", "tag": "test"}:
            return 400, {}, "text is required"
        value = unquote(req.url.split("/items/")[1].split("/")[0])
        return (500, {}, "sqlite3.OperationalError: x") if select(f"id = '{value}'") is None else (200, {}, "ok")

    fields = {"text": {"type": "string", "example": "hi"}, "tag": {"type": "string"}}
    file = tmp_path / "spec.json"
    file.write_text(json.dumps({"openapi": "3.0.0", "paths": {"/items/{id}/comment": {"post": {
        "parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}],
        "requestBody": {"content": {"application/x-www-form-urlencoded": {
            "schema": {"type": "object", "properties": fields}}}}}}}}))
    res = scan(monkeypatch, tmp_path / "out", app, [
        "--openapi", str(file), "--base-url", "http://127.0.0.1", "--openapi-methods", "POST", "--checks", "sqli"])
    assert res.code == 1 and "path:id" in {f["param"] for f in res.findings}


def test_a_spec_that_is_not_utf8_is_refused_by_name(tmp_path, capsys):
    file = tmp_path / "spec.yaml"
    file.write_bytes("openapi: 3.0.0\ninfo: {title: café}\npaths: {/a: {get: {}}}\n".encode("latin-1"))
    assert run_cli(["--openapi", str(file), "--base-url", "http://127.0.0.1", "--checks", "sqli"]) == 2
    out = capsys.readouterr().out
    assert f"{file} is not UTF-8" in " ".join(out.split()) and "unexpected error" not in out


def test_a_path_parameter_is_one_finding_however_many_payloads_hit(monkeypatch, tmp_path):
    # The payload is in the address, which must not make every one a page of its own
    def app(req):
        org, user = (unquote(p) for p in req.url.split("/o/")[1].split("/u/"))
        broken = any(select(f"id = '{v}'") is None for v in (org, user))
        return (500, {}, "sqlite3.OperationalError: x") if broken else (200, {}, f"<p>{org}</p>")

    params = [{"name": name, "in": "path", "schema": {"type": "integer"}} for name in ("org", "id")]
    file = tmp_path / "spec.json"
    file.write_text(json.dumps({"openapi": "3.0.0", "paths": {"/o/{org}/u/{id}": {"get": {"parameters": params}}}}))
    res = scan(monkeypatch, tmp_path / "out", app, [
        "--openapi", str(file), "--base-url", "http://127.0.0.1", "--checks", "sqli,xss"])
    found = {(f["type"], f["param"]): f for f in res.findings}
    assert len(found) == len(res.findings)
    assert set(found) == {("sqli_potential", "path:org"), ("sqli_potential", "path:id"), ("xss_param", "path:org")}
    for f in res.findings:
        assert f["url"] == "http://127.0.0.1/o/{org}/u/{id}"
        assert f["count"] > 1 and len(f["payload_samples"]) > 1
        # The request to repeat still has its payload
        assert "{" not in f["evidence"]["curl"]
