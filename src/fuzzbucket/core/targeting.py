import json
import logging
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlparse

from .run_options import Options

log = logging.getLogger(__name__)

# Headers we do not forward as run-wide defaults: requests manages these itself
# and forwarding them causes mismatches (wrong length, duplicated cookies).
_DROP_HEADERS = {"host", "content-length", "cookie", "content-type", "accept-encoding", "connection"}


@dataclass
class RequestSpec:
    """
        A single parsed target: where to send, which params are injectable, and
        their captured values so non-injected fields keep their real value.
    """
    method: str = "GET"
    url: str = ""
    headers: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)
    query_params: list = field(default_factory=list)
    body_params: list = field(default_factory=list)
    query_values: dict = field(default_factory=dict)
    body_values: dict = field(default_factory=dict)
    json_body: object = None   # parsed JSON object when the body is JSON


def json_leaf_paths(obj: Any, prefix: tuple[str | int, ...] = ()) -> list[tuple[str | int, ...]]:
    """
        Dotted paths to every scalar leaf in a JSON object (keys and array
        indices), e.g. user.name or items.0.id. A body that is only a value
        (5) has none: there is no key to inject at.
    """
    if not isinstance(obj, (dict, list)):
        return [prefix] if prefix else []
    out = []
    for k, v in obj.items() if isinstance(obj, dict) else enumerate(obj):
        out.extend(json_leaf_paths(v, prefix + (k,)))
    return out


def json_path_str(path: Sequence[str | int]) -> str:
    return ".".join(str(p) for p in path)


def json_get(obj: Any, path: Sequence[str | int]) -> Any:
    cur = obj
    for key in path:
        cur = cur[key]
    return cur


def json_set(obj: Any, path: Sequence[str | int], value: Any) -> None:
    cur = obj
    for key in path[:-1]:
        cur = cur[key]
    cur[path[-1]] = value


def _parse_cookie_header(value: str) -> dict[str, str]:
    out = {}
    for part in (value or "").split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, _, v = part.partition("=")
        k = k.strip()
        if k:
            out[k] = v.strip()
    return out


HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


def check_method(spec: RequestSpec) -> None:
    """
        Form and query fuzzing can only send GET or POST; any other method is
        only supported for JSON bodies (sent as-is). Refuse rather than quietly
        sending a different method than the operator asked for.
    """
    method = (spec.method or "GET").upper()
    if method in ("GET", "POST") or spec.json_body is not None:
        return
    raise ValueError(f"method {method} is only supported with a JSON body; "
                     "form and query targets are fuzzed with GET or POST")


def _field_values(pairs: dict[str, list[str]]) -> dict[str, Any]:
    """{name: value} of parsed fields; one sent more than once (tag=a&tag=b) keeps all its values."""
    return {name: (values if len(values) > 1 else values[0]) for name, values in pairs.items()}


def _sent_over_tls(request_line: str, host: str, headers: dict[str, str]) -> bool:
    """
        Whether a saved request came from an https page, though it does not say:
        browsers only speak HTTP/2 over TLS, and name their own page in Origin
        and Referer. Its cookies must not go out in the clear for want of --ssl.
    """
    own = [v.lower() for k, v in headers.items() if k.lower() in ("origin", "referer")
           and urlparse(v).netloc.lower() == host.lower()]
    return (request_line.rstrip().upper().endswith(("HTTP/2", "HTTP/2.0", "HTTP/3")) or host.endswith(":443")
            or any(v.startswith("https://") for v in own))


def _read_headers(lines: list[str]) -> tuple[dict[str, str], str]:
    """
        The headers after the request line, up to the first blank line, and the
        body after that
    """
    headers: dict[str, str] = {}
    seen: dict[str, str] = {}   # name in lower case: name as first sent
    last = None
    end = next((i for i, line in enumerate(lines) if not line.strip()), len(lines))
    for number, line in enumerate(lines[1:end], start=2):
        if line[:1] in (" ", "\t") and last:
            headers[last] += " " + line.strip()      # folded header continuation
            continue
        name, sep, val = line.partition(":")
        if not sep or not name.strip() or " " in name.strip():
            raise ValueError(f"Malformed header on line {number}: {line[:60]!r} "
                             "(is the blank line between the headers and the body missing, "
                             "or is the file truncated?)")
        last = seen.setdefault(name.strip().lower(), name.strip())
        # A header can be sent more than once (HTTP/2 splits Cookie into lines)
        joint = "; " if last.lower() == "cookie" else ", " if last.lower() not in _DROP_HEADERS else None
        headers[last] = headers[last] + joint + val.strip() if joint and last in headers else val.strip()
    return headers, "\n".join(lines[end + 1:]).strip()


def _header(headers: dict[str, str], name: str) -> str:
    return next((v for k, v in headers.items() if k.lower() == name), "")


def _request_url(target: str, request_line: str, headers: dict[str, str], default_scheme: str) -> str:
    """
        The absolute URL: the request line only has the path, mostly
    """
    if target.lower().startswith(("http://", "https://")):
        return target
    host = _header(headers, "host").strip()
    if not host:
        raise ValueError("Request has no Host header and a relative path")
    scheme = "https" if _sent_over_tls(request_line, host, headers) else default_scheme
    return f"{scheme}://{host}{target}"


def _read_body(body: str, ctype: str) -> tuple[dict[str, Any], Any]:
    """
        ({field or JSON leaf: value}, the parsed JSON or None) of a request
        body. One that is neither JSON nor a form is an error.
    """
    if not body:
        return {}, None
    looks_json = body.startswith(("{", "["))
    if "json" in ctype or (looks_json and "x-www-form-urlencoded" not in ctype):
        try:
            json_body = json.loads(body)
            values = {json_path_str(p): json_get(json_body, p) for p in json_leaf_paths(json_body)}
            if json_body is not None:
                return values, json_body
        except (ValueError, RecursionError):
            log.warning("Body looked like JSON but did not parse; treating as form data")

    media = ctype.split(";", 1)[0].strip()
    if media.startswith("multipart/") or "xml" in media or body.startswith("<"):
        raise ValueError(f"a {media or 'XML'} body is not supported (only form-urlencoded and JSON)")
    values = {}
    if "application/x-www-form-urlencoded" in ctype or ("=" in body and "{" not in body):
        values = _field_values(parse_qs(body, keep_blank_values=True))
    if not values:
        raise ValueError(f"no field was found in the {media or 'request'} body "
                         "(only form-urlencoded and JSON are supported)")
    return values, None


def parse_raw_request(text: str, default_scheme: str = "http") -> RequestSpec:
    """
        Parse a raw HTTP request (Burp 'Copy to file' / sqlmap -r) into a
        RequestSpec. Supports origin-form and absolute-form request lines, and
        form-urlencoded and JSON bodies. Any other body is an error: it used to
        be mangled or dropped, and the scan then tested another request.
    """
    # Normalise line endings and drop any leading blank lines
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    while lines and not lines[0].strip():
        lines.pop(0)
    if not lines:
        raise ValueError("Empty request file")

    parts = lines[0].split()
    if len(parts) < 2:
        raise ValueError(f"Malformed request line: {lines[0]!r}")
    method, target = parts[0].upper(), parts[1]
    if method not in HTTP_METHODS:
        raise ValueError(f"Unsupported HTTP method {parts[0]!r} on the request line")

    headers, body = _read_headers(lines)
    url = _request_url(target, lines[0], headers, default_scheme)
    query_values = _field_values(parse_qs(urlparse(url).query, keep_blank_values=True))
    body_values, json_body = _read_body(body, _header(headers, "content-type").lower())

    return RequestSpec(
        method=method,
        url=url,
        headers={k: v for k, v in headers.items() if k.lower() not in ("cookie", *_DROP_HEADERS)},
        cookies=_parse_cookie_header(_header(headers, "cookie")),
        query_params=list(query_values),
        body_params=list(body_values),
        query_values=query_values,
        body_values=body_values,
        json_body=json_body,
    )


def spec_from_args(args: Options) -> RequestSpec:
    """
        Build a RequestSpec for no-crawl targeted mode from the plain CLI args
        (start_url, --data, --method), when no raw request file is used.
    """
    url = args.start_url
    parsed = urlparse(url)
    query_pairs = parse_qs(parsed.query, keep_blank_values=True)
    query_params = list(query_pairs.keys())
    query_values = _field_values(query_pairs)

    body_params = []
    body_values = {}
    json_body = None
    data = args.data
    if data and data.lstrip().startswith(("{", "[")):
        try:
            json_body = json.loads(data)
            paths = json_leaf_paths(json_body)
            body_params = [json_path_str(p) for p in paths]
            body_values = {json_path_str(p): json_get(json_body, p) for p in paths}
        except ValueError as e:
            raise ValueError(f"--data looks like JSON but does not parse: {e}") from e
    if json_body is None and data:
        body_pairs = parse_qs(data, keep_blank_values=True)
        body_params = list(body_pairs.keys())
        body_values = _field_values(body_pairs)

    method = (args.method or ("POST" if data else "GET")).upper()

    return RequestSpec(
        method=method,
        url=url,
        query_params=query_params,
        body_params=body_params,
        query_values=query_values,
        body_values=body_values,
        json_body=json_body,
    )


def build_targets(spec: RequestSpec,
                  only_params: list[str] | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    """
        Turn a RequestSpec into the (endpoints, forms) the phase pipeline
        consumes, with no crawl.

        only_params (from -p) restricts which params are *fuzzed*, but every
        captured param is kept and sent with its original value, so a request
        that needs a valid id or token still succeeds (sqlmap behaviour).

        Returns (endpoints, forms, base).
    """
    parsed = urlparse(spec.url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    clean_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"

    query_params = list(spec.query_params)
    body_params = list(spec.body_params)

    fuzz_only = None
    if only_params:
        fuzz_only = {p.strip() for p in only_params if p.strip()}
        present = set(query_params) | set(body_params)
        for m in sorted(fuzz_only - present):
            log.warning("Requested param %r not found in the target", m)

    endpoints = []
    if query_params:
        # with_body: the endpoint fuzzers send a plain GET, which is another
        # request, so the query of a body request is left to fuzz_query_points
        endpoints.append({"url": clean_url, "method": "GET", "params": sorted(query_params),
                          "values": dict(spec.query_values), "fuzz_only": fuzz_only,
                          "with_body": bool(body_params)})

    # Form fuzzers consume form_fields. For a body request use the body params;
    # for a GET target reuse the query params so SQLi/XSS still run against them.
    if body_params:
        form_fields, values = body_params, dict(spec.body_values)
    else:
        # As a form each query field has one value; the endpoint above has them all
        form_fields = query_params
        values = {k: (v[0] if isinstance(v, list) else v) for k, v in spec.query_values.items()}
    # A body request keeps its query string (/api?tenant=3 with a form body)
    form_url = f"{clean_url}?{parsed.query}" if body_params and parsed.query else clean_url
    forms = []
    if form_fields:
        forms.append({"url": form_url, "method": spec.method, "form_fields": sorted(form_fields),
                      "values": values, "fuzz_only": fuzz_only})

    return endpoints, forms, base
