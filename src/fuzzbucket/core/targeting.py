import json
import logging
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlparse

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


def json_leaf_paths(obj, prefix=()):
    """
        Dotted paths to every scalar leaf in a JSON object (keys and array
        indices), e.g. user.name or items.0.id.
    """
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(json_leaf_paths(v, prefix + (k,)))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.extend(json_leaf_paths(v, prefix + (i,)))
    else:
        out.append(prefix)
    return out


def json_path_str(path):
    return ".".join(str(p) for p in path)


def json_get(obj, path):
    cur = obj
    for key in path:
        cur = cur[key]
    return cur


def json_set(obj, path, value):
    cur = obj
    for key in path[:-1]:
        cur = cur[key]
    cur[path[-1]] = value


def _parse_cookie_header(value):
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


def check_method(spec):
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


def _field_values(pairs):
    """{name: value} of parsed fields; one sent more than once (tag=a&tag=b) keeps all its values."""
    return {name: (values if len(values) > 1 else values[0]) for name, values in pairs.items()}


def _sent_over_tls(request_line, host, headers):
    """
        Whether a saved request came from an https page, though it does not say:
        browsers only speak HTTP/2 over TLS, and name their own page in Origin
        and Referer. Its cookies must not go out in the clear for want of --ssl.
    """
    own = [v.lower() for k, v in headers.items() if k.lower() in ("origin", "referer")
           and urlparse(v).netloc.lower() == host.lower()]
    return (request_line.rstrip().upper().endswith(("HTTP/2", "HTTP/2.0", "HTTP/3")) or host.endswith(":443")
            or any(v.startswith("https://") for v in own))


def parse_raw_request(text, default_scheme="http"):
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

    # Headers until the first blank line, then the body
    headers = {}
    seen = {}           # name in lower case: name as first sent
    i = 1
    last = None
    while i < len(lines) and lines[i].strip():
        line = lines[i]
        if line[:1] in (" ", "\t") and last:
            headers[last] += " " + line.strip()      # folded header continuation
            i += 1
            continue
        name, sep, val = line.partition(":")
        if not sep or not name.strip() or " " in name.strip():
            raise ValueError(f"Malformed header on line {i + 1}: {line[:60]!r} "
                             "(is the blank line between the headers and the body missing, "
                             "or is the file truncated?)")
        last = seen.setdefault(name.strip().lower(), name.strip())
        # A header can be sent more than once (HTTP/2 splits Cookie into lines)
        joint = "; " if last.lower() == "cookie" else ", " if last.lower() not in _DROP_HEADERS else None
        headers[last] = headers[last] + joint + val.strip() if joint and last in headers else val.strip()
        i += 1
    body = "\n".join(lines[i + 1:]).strip() if i < len(lines) else ""

    host = ""
    for k, v in headers.items():
        if k.lower() == "host":
            host = v.strip()
            break

    # Build the absolute URL
    if target.lower().startswith(("http://", "https://")):
        url = target
    else:
        if not host:
            raise ValueError("Request has no Host header and a relative path")
        scheme = "https" if _sent_over_tls(lines[0], host, headers) else default_scheme
        url = f"{scheme}://{host}{target}"

    cookies = {}
    clean_headers = {}
    for k, v in headers.items():
        if k.lower() == "cookie":
            cookies.update(_parse_cookie_header(v))
        elif k.lower() not in _DROP_HEADERS:
            clean_headers[k] = v

    query_pairs = parse_qs(urlparse(url).query, keep_blank_values=True)
    query_params = list(query_pairs.keys())
    query_values = _field_values(query_pairs)

    ctype = ""
    for k, v in headers.items():
        if k.lower() == "content-type":
            ctype = v.lower()
            break

    body_params = []
    body_values = {}
    json_body = None
    looks_json = body.lstrip().startswith(("{", "["))
    if body and ("json" in ctype or (looks_json and "x-www-form-urlencoded" not in ctype)):
        try:
            json_body = json.loads(body)
            paths = json_leaf_paths(json_body)
            body_params = [json_path_str(p) for p in paths]
            body_values = {json_path_str(p): json_get(json_body, p) for p in paths}
        except (ValueError, RecursionError):
            log.warning("Body looked like JSON but did not parse; treating as form data")
            json_body = None
    media = ctype.split(";", 1)[0].strip()
    if body and json_body is None and (media.startswith("multipart/") or "xml" in media or body.startswith("<")):
        raise ValueError(f"a {media or 'XML'} body is not supported (only form-urlencoded and JSON)")
    if json_body is None and body and ("application/x-www-form-urlencoded" in ctype or ("=" in body and "{" not in body)):
        body_pairs = parse_qs(body, keep_blank_values=True)
        body_params = list(body_pairs.keys())
        body_values = _field_values(body_pairs)

    if body and json_body is None and not body_params:
        raise ValueError(f"no field was found in the {media or 'request'} body "
                         "(only form-urlencoded and JSON are supported)")

    return RequestSpec(
        method=method,
        url=url,
        headers=clean_headers,
        cookies=cookies,
        query_params=query_params,
        body_params=body_params,
        query_values=query_values,
        body_values=body_values,
        json_body=json_body,
    )


def spec_from_args(args):
    """
        Build a RequestSpec for no-crawl targeted mode from the plain CLI args
        (start_url, --data, --method), when no raw request file is used.
    """
    url = args.start_url or ""
    parsed = urlparse(url)
    query_pairs = parse_qs(parsed.query, keep_blank_values=True)
    query_params = list(query_pairs.keys())
    query_values = _field_values(query_pairs)

    body_params = []
    body_values = {}
    json_body = None
    data = getattr(args, "data", None)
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

    method = (getattr(args, "method", None) or ("POST" if data else "GET")).upper()

    return RequestSpec(
        method=method,
        url=url,
        query_params=query_params,
        body_params=body_params,
        query_values=query_values,
        body_values=body_values,
        json_body=json_body,
    )


def build_targets(spec, only_params=None):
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
