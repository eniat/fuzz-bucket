"""
    Import an OpenAPI 3 or Swagger 2 spec (JSON or YAML, from a file or URL)
    and turn every operation into a RequestSpec the targeted pipeline already
    knows how to fuzz: path, query, header and cookie parameters, plus a JSON
    request body built from the schema.

    Only methods the caller allows are imported (GET and HEAD by default), so a
    spec full of DELETE/POST operations does not fire destructive calls unless
    the operator opts in with --openapi-methods.
"""
import ipaddress
import json
import logging
from urllib.parse import quote, urljoin, urlparse

import yaml

from ..runtime import throttle
from .targeting import RequestSpec, json_get, json_leaf_paths, json_path_str

log = logging.getLogger(__name__)

SAFE_METHODS = ("GET", "HEAD")
# Schemas that all name each other have millions of paths through them
_MAX_DEPTH = 8
_MAX_VALUES = 500
_ALL_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")


class OpenAPIError(ValueError):
    pass


def load_spec(source, session=None):
    """
        Read a spec from a local path or an http(s) URL. JSON first, then YAML.
    """
    parsed = urlparse(source)
    if parsed.scheme in ("http", "https"):
        if session is None:
            session = throttle.build_session()
        try:
            resp = session.get(source, timeout=30)
            resp.raise_for_status()
            text = resp.text
        except throttle.SEND_ERRORS as e:
            raise OpenAPIError(f"could not fetch spec from {source}: {e}") from e
    else:
        try:
            with open(source, encoding="utf-8") as f:
                text = f.read()
        except OSError as e:
            raise OpenAPIError(f"could not read spec file {source}: {e}") from e
    return _parse(text, source)


def _parse(text, source):
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    try:
        data = data if data is not None else yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise OpenAPIError(f"spec {source} is not valid JSON or YAML: {e}") from e
    if not isinstance(data, dict):
        raise OpenAPIError(f"spec {source} did not parse to an object")
    return data


def _resolve(spec, node, _seen=None):
    """
        Follow a local $ref ("#/components/schemas/X"). External refs are left
        as-is (returned empty) so one missing ref cannot crash the import.
    """
    if not isinstance(node, dict) or "$ref" not in node:
        return node
    ref = node["$ref"]
    _seen = _seen or set()
    if not isinstance(ref, str) or not ref.startswith("#/") or ref in _seen:
        return {}
    _seen = _seen | {ref}
    cur = spec
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(cur, dict) or part not in cur:
            return {}
        cur = cur[part]
    return _resolve(spec, cur, _seen)


# What a schema that contains itself is worth inside itself: it is left out
_AGAIN = object()


def _example_for(spec, schema):
    """
        A plausible value for a schema: its example/default/enum if given, else
        a value matching its declared type. Objects and arrays are built
        recursively so a JSON body has the right shape to be accepted.
    """
    value = _example(spec, schema, (), [_MAX_VALUES])
    return {} if value is _AGAIN else value


def _example(spec, schema, inside, left):
    """
        inside: the schemas this one is in. left: how many values may still be
        built, counted down in place.
    """
    # A tree node that holds tree nodes: one level says what it looks like
    here = schema.get("$ref") if isinstance(schema, dict) else None
    if (here and here in inside) or len(inside) > _MAX_DEPTH or left[0] <= 0:
        return _AGAIN
    inside = (*inside, here)
    left[0] -= 1
    schema = _resolve(spec, schema or {})
    if not isinstance(schema, dict):
        return "1"
    for key in ("example", "default"):
        if key in schema:
            return schema[key]
    if schema.get("enum"):
        return schema["enum"][0]
    if schema.get("allOf"):
        # Every part applies at once, the schema's own properties included
        own = {"properties": schema["properties"]} if schema.get("properties") else None
        parts = [_example(spec, part, inside, left) for part in [*schema["allOf"], *([own] if own else [])]]
        parts = [part for part in parts if part is not _AGAIN]
        objects = [part for part in parts if isinstance(part, dict)]
        return {k: v for part in objects for k, v in part.items()} if objects else parts[0] if parts else _AGAIN
    for key in ("oneOf", "anyOf"):
        if schema.get(key):
            options = (_example(spec, option, inside, left) for option in schema[key])
            return next((value for value in options if value is not _AGAIN), _AGAIN)

    typ = schema.get("type")
    if isinstance(typ, list):
        typ = next((t for t in typ if t != "null"), typ[0] if typ else None)

    if typ == "object" or "properties" in schema:
        out = {}
        for name, prop in (schema.get("properties") or {}).items():
            value = _example(spec, prop, inside, left)
            if value is not _AGAIN:
                out[name] = value
        return out
    if typ == "array":
        value = _example(spec, schema.get("items") or {}, inside, left)
        return [] if value is _AGAIN else [value]
    if typ == "integer":
        return schema.get("minimum", 1)
    if typ == "number":
        return schema.get("minimum", 1.0)
    if typ == "boolean":
        return True
    # string and unknown
    fmt = schema.get("format")
    if fmt == "uuid":
        return "00000000-0000-4000-8000-000000000000"
    if fmt in ("date-time", "date"):
        return "2024-01-01T00:00:00Z" if fmt == "date-time" else "2024-01-01"
    if fmt == "email":
        return "test@example.com"
    return "test"


def _server_base(spec, base_url, servers=None, source=""):
    """
        Where requests go. --base-url wins; otherwise use the first applicable
        OpenAPI server, expanding its declared default variable values. A
        relative server ("/v1", or none at all) means the host that served the
        spec, so it needs a spec read from a URL.
    """
    if base_url:
        return base_url.rstrip("/")
    url = _declared_server(spec, servers)
    if urlparse(url).scheme in ("http", "https"):
        return url
    if urlparse(source).scheme in ("http", "https"):
        return urljoin(source, url or "/").rstrip("/")
    if url:
        raise OpenAPIError(f"the spec's server URL {url!r} is relative; pass --base-url")
    return ""


def _declared_server(spec, servers=None):
    servers = spec.get("servers") if servers is None else servers
    servers = servers or []
    if servers and isinstance(servers[0], dict) and servers[0].get("url"):
        server = servers[0]
        url = str(server["url"])
        for name, variable in (server.get("variables") or {}).items():
            if isinstance(variable, dict) and "default" in variable:
                url = url.replace("{" + name + "}", str(variable["default"]))
        if "{" in url or "}" in url:
            raise OpenAPIError("server URL contains an unresolved variable without a default")
        return url.rstrip("/")
    host = spec.get("host")
    if host:
        scheme = (spec.get("schemes") or ["https"])[0]
        return f"{scheme}://{host}{spec.get('basePath', '').rstrip('/')}"
    return str(spec.get("basePath") or "")


def host_is_expected(url, source="", base_url=None, scope_set=False):
    """
        Whether an operation may be sent to the host the spec names. The spec
        is somebody's file, so it must not pick a host the operator never
        mentioned: --base-url, a --scope (checked separately), the host the
        spec came from and this machine count as mentioned.
    """
    host = (urlparse(url).hostname or "").lower()
    if base_url or scope_set or host == "localhost":
        return True
    try:
        if ipaddress.ip_address(host).is_loopback:
            return True
    except ValueError:
        pass        # a name, such as 127.0.0.1.example.com
    return bool(host) and host == (urlparse(source).hostname or "").lower()


def _is_openapi3(spec):
    return str(spec.get("openapi", "")).startswith("3")


def _collect_params(spec, raw_params):
    """
        Split an operation's parameters by location, with a filled-in value for
        each. Returns (query_values, header_values, cookie_values, path_values).
    """
    query, headers, cookies, path = {}, {}, {}, {}
    for p in (raw_params or []):
        p = _resolve(spec, p)
        if not isinstance(p, dict) or not p.get("name"):
            continue
        name = p["name"]
        loc = p.get("in")
        # OpenAPI 3 puts the type under schema; Swagger 2 inlines it
        val = _example_for(spec, p.get("schema") or p)
        # An example on the parameter itself wins over its schema
        examples = [_resolve(spec, e) for e in (p.get("examples") or {}).values()] if isinstance(
            p.get("examples"), dict) else []
        if "example" in p:
            val = p["example"]
        elif examples and isinstance(examples[0], dict) and "value" in examples[0]:
            val = examples[0]["value"]
        if loc == "query":
            query[name] = val
        elif loc == "header":
            headers[name] = val
        elif loc == "cookie":
            cookies[name] = val
        elif loc == "path":
            path[name] = val
    return query, headers, cookies, path


def _json_body(spec, operation):
    """
        Build a JSON request body from the operation, if it declares one.
        Returns the body object, or None.
    """
    if _is_openapi3(spec):
        rb = _resolve(spec, operation.get("requestBody") or {})
        content = (rb.get("content") or {}) if isinstance(rb, dict) else {}
        for ctype, media in content.items():
            if "json" in ctype.lower():
                media = _resolve(spec, media) or {}
                if "example" in media:
                    return media["example"]
                return _example_for(spec, media.get("schema") or {})
        return None
    # Swagger 2: a body parameter with a schema
    for p in (operation.get("parameters") or []):
        p = _resolve(spec, p)
        if isinstance(p, dict) and p.get("in") == "body":
            return _example_for(spec, p.get("schema") or {})
    return None


def _form_body(spec, operation):
    """
        The form-urlencoded body an operation declares, as {name: value}, and
        the media type of a body this tool cannot build ("" when there is none).
    """
    if _is_openapi3(spec):
        rb = _resolve(spec, operation.get("requestBody") or {})
        content = (rb.get("content") or {}) if isinstance(rb, dict) else {}
        for ctype, media in content.items():
            if ctype.lower().startswith("application/x-www-form-urlencoded"):
                media = _resolve(spec, media) or {}
                example = media["example"] if "example" in media else _example_for(spec, media.get("schema") or {})
                return (example if isinstance(example, dict) else {}), ""
        return {}, ", ".join(content)
    # Swagger 2: formData parameters, urlencoded unless the operation says otherwise
    fields = [p for p in (_resolve(spec, p) for p in operation.get("parameters") or [])
              if isinstance(p, dict) and p.get("in") == "formData" and p.get("name")]
    consumes = [c.lower() for c in operation.get("consumes") or spec.get("consumes") or []]
    urlencoded = not consumes or any(c.startswith("application/x-www-form-urlencoded") for c in consumes)
    if fields and (not urlencoded or any(p.get("type") == "file" for p in fields)):
        return {}, "multipart/form-data"
    return {p["name"]: _example_for(spec, p) for p in fields}, ""


def _text(value):
    """A value the way it stands in a URL, a header or a form: true, not Python's True."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return ",".join(_text(v) for v in value)
    if isinstance(value, dict):
        return json.dumps(value)
    return "" if value is None else str(value)


def _fields(values):
    """Query or form fields. A list is sent as one field per item, the OpenAPI default."""
    return {name: ([_text(v) for v in val] if isinstance(val, list) and len(val) > 1 else _text(val))
            for name, val in values.items()}


def _fill_path(template, path_values):
    url = template
    for name, val in path_values.items():
        url = url.replace("{" + name + "}", quote(val, safe=""))
    return url


def specs_from_openapi(spec, base_url=None, methods=SAFE_METHODS, source=""):
    """
        Turn a parsed spec into a list of (RequestSpec, path_meta) targets.
        path_meta = {"base", "template", "values", "unsupported_body"}
        describes the path parameters, so the caller can offer them as injection points (filling
        the others with valid values and the target with a payload).
    """
    if not isinstance(spec, dict):
        raise OpenAPIError("spec did not parse to an object")
    paths = spec.get("paths") or {}
    if not isinstance(paths, dict) or not paths:
        raise OpenAPIError("spec has no paths")

    base = _server_base(spec, base_url, source=source)
    if not base and not base_url:
        raise OpenAPIError("no server URL in the spec; pass --base-url")

    allowed = {m.upper() for m in methods}
    out = []
    for template, item in paths.items():
        if not isinstance(item, dict):
            continue
        shared = item.get("parameters") or []
        for method, operation in item.items():
            if method.upper() not in _ALL_METHODS or method.upper() not in allowed:
                continue
            if not isinstance(operation, dict):
                continue
            raw_params = list(shared) + list(operation.get("parameters") or [])
            query, headers, cookies, path_values = _collect_params(spec, raw_params)
            path_values = {k: _text(v) for k, v in path_values.items()}
            operation_base = _server_base(
                spec, base_url,
                operation.get("servers") or item.get("servers") or spec.get("servers"),
                source=source,
            )
            if not operation_base:
                operation_base = base
            url = urljoin(operation_base + "/", _fill_path(template, path_values).lstrip("/"))

            json_body = _json_body(spec, operation) if method.upper() in ("POST", "PUT", "PATCH") else None
            body_params, body_values, unsupported = [], {}, ""
            if json_body is None and method.upper() in ("POST", "PUT", "PATCH"):
                form, unsupported = _form_body(spec, {**operation, "parameters": raw_params})
                body_params, body_values = list(form), _fields(form)
            if json_body is not None:
                leaves = json_leaf_paths(json_body)
                body_params = [json_path_str(p) for p in leaves]
                body_values = {json_path_str(p): json_get(json_body, p) for p in leaves}

            spec_obj = RequestSpec(
                method=method.upper(),
                url=url,
                headers={k: _text(v) for k, v in headers.items()},
                cookies={k: _text(v) for k, v in cookies.items()},
                query_params=list(query.keys()),
                query_values=_fields(query),
                body_params=body_params,
                body_values=body_values,
                json_body=json_body,
            )
            path_meta = {"base": operation_base, "template": template, "values": path_values,
                         "unsupported_body": unsupported}
            out.append((spec_obj, path_meta))
    if not out:
        raise OpenAPIError(f"no operations matched the allowed methods ({', '.join(sorted(allowed))})")
    return out
