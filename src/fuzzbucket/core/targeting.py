import logging

from dataclasses import dataclass, field
from urllib.parse import urlparse, parse_qs

log = logging.getLogger(__name__)

# Headers we do not forward as run-wide defaults: requests manages these itself
# and forwarding them causes mismatches (wrong length, duplicated cookies).
_DROP_HEADERS = {"host", "content-length", "cookie", "content-type", "accept-encoding", "connection"}


@dataclass
class RequestSpec:
    """
        A single parsed target: where to send and which params are injectable.
    """
    method: str = "GET"
    url: str = ""
    headers: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)
    query_params: list = field(default_factory=list)
    body_params: list = field(default_factory=list)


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


def parse_raw_request(text, default_scheme="http"):
    """
        Parse a raw HTTP request (Burp 'Copy to file' / sqlmap -r) into a
        RequestSpec. Supports origin-form and absolute-form request lines and
        form-urlencoded bodies.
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

    # Headers until the first blank line, then the body
    headers = {}
    i = 1
    while i < len(lines) and lines[i].strip():
        name, sep, val = lines[i].partition(":")
        if sep:
            headers[name.strip()] = val.strip()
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
        url = f"{default_scheme}://{host}{target}"

    cookies = {}
    cleanHeaders = {}
    for k, v in headers.items():
        if k.lower() == "cookie":
            cookies.update(_parse_cookie_header(v))
        elif k.lower() not in _DROP_HEADERS:
            cleanHeaders[k] = v

    queryParams = list(parse_qs(urlparse(url).query).keys())

    ctype = ""
    for k, v in headers.items():
        if k.lower() == "content-type":
            ctype = v.lower()
            break

    bodyParams = []
    if body and ("application/x-www-form-urlencoded" in ctype or "=" in body and "{" not in body):
        bodyParams = list(parse_qs(body).keys())
    elif body and "json" in ctype:
        log.warning("JSON request bodies are not fuzzed yet; only the URL/query will be targeted")

    return RequestSpec(
        method=method,
        url=url,
        headers=cleanHeaders,
        cookies=cookies,
        query_params=queryParams,
        body_params=bodyParams,
    )


def spec_from_args(args):
    """
        Build a RequestSpec for no-crawl targeted mode from the plain CLI args
        (start_url, --data, --method), when no raw request file is used.
    """
    url = args.start_url or ""
    parsed = urlparse(url)
    queryParams = list(parse_qs(parsed.query).keys())

    bodyParams = []
    data = getattr(args, "data", None)
    if data:
        bodyParams = list(parse_qs(data).keys())

    method = (getattr(args, "method", None) or ("POST" if data else "GET")).upper()

    return RequestSpec(
        method=method,
        url=url,
        query_params=queryParams,
        body_params=bodyParams,
    )


def build_targets(spec, onlyParams=None):
    """
        Turn a RequestSpec into the (endpoints, forms) the phase pipeline
        consumes, with no crawl. onlyParams (from -p) restricts the injection
        points by name.

        Returns (endpoints, forms, base).
    """
    parsed = urlparse(spec.url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    cleanUrl = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"

    queryParams = list(spec.query_params)
    bodyParams = list(spec.body_params)

    if onlyParams:
        keep = {p.strip() for p in onlyParams if p.strip()}
        present = set(queryParams) | set(bodyParams)
        missing = keep - present
        for m in sorted(missing):
            log.warning("Requested param %r not found in the target", m)
        queryParams = [p for p in queryParams if p in keep]
        bodyParams = [p for p in bodyParams if p in keep]

    # Query params drive endpoint fuzzers (path/param/xss-param)
    endpoints = []
    if queryParams:
        endpoints.append({"url": cleanUrl, "method": "GET", "params": sorted(queryParams)})

    # Form fuzzers (sqli, xss-form/stored) consume formFields. For a body
    # request use the body params; for a GET target reuse the query params so
    # SQLi/XSS still run against them.
    formFields = bodyParams if bodyParams else queryParams
    forms = []
    if formFields:
        forms.append({"url": cleanUrl, "method": spec.method, "formFields": sorted(formFields)})

    return endpoints, forms, base
