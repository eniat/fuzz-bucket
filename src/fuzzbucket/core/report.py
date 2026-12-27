import html as _html
import json
import logging
import re
import shlex
from datetime import datetime, timezone
from itertools import count
from pathlib import Path
from urllib.parse import urlparse, urlsplit, urlunsplit

from ..runtime import console, engine
from ..runtime.private import write_private

log = logging.getLogger(__name__)

# Confidence tiers for findings.
CONFIRMED_TYPES = {"xss_dom", "sqli_inj", "sqli_blind", "path", "param",
                   "cmdi", "cmdi_time", "ssti", "open_redirect", "crlf", "oob"}
# These read the response only: a CSP can still stop the script. xss_dom ran it.
FIRM_TYPES = {"sqli_potential", "xss_param", "xss_form", "xss_stored"}

_CONF_STYLE = {
    "confirmed": ("red", "bold"),
    "firm": ("yellow",),
    "tentative": ("cyan",),
}


def classify_confidence(finding):
    typ = (getattr(finding, "type", "") or "").lower()
    if typ in CONFIRMED_TYPES:
        return "confirmed"
    if typ in FIRM_TYPES:
        return "firm"
    return "tentative"


# Header values that are credentials. Redacted in every report file (findings
# JSON, Markdown, HTML, curl) unless the operator passes --no-redact, because
# reports are shared with clients and teammates.
SENSITIVE_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie",
                     "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token"}
# -H / -r headers with nothing secret in them, kept so a replay still works
_PLAIN_HEADERS = {"accept", "accept-language", "accept-encoding", "cache-control", "connection", "content-type",
                  "origin", "pragma", "referer", "upgrade-insecure-requests", "user-agent", "x-requested-with"}
# Field, parameter and header names that hold a credential
_SECRET_NAME = re.compile(
    r"passw|passphrase|(?:^|[_\-.])(?:pwd|pass|auth|sid|jwt|key|sig|signature)(?:$|[_\-.])|secret|token|credential|"
    r"session|api[_\-]?key|access[_\-]?key|private[_\-]?key|authorization", re.I)
_JSON_PAIR = re.compile(r"""("([^"\\]{1,80})"\s*:\s*)("(?:[^"\\]|\\.)*"?|-?\d[\d.eE+\-]*)""")
REDACTED = "<redacted>"
# A value in the other shapes a body can have
_TAG = re.compile(r"<(?:input|meta)\b[^>]*>", re.I)
_ATTR = re.compile(r"""([\w:-]+)\s*=\s*("[^"]*"|'[^']*'|[^\s"'>]+)""")
_ELEMENT = re.compile(r"(<([\w:.-]{1,80})(?:\s[^<>]*)?>)([^<]+)")
_PART = re.compile(r"""(name="([^"\r\n]*)"[^\r\n]*(?:\r?\n[^\r\n]+)*\r?\n\r?\n)(.*?)(?=\r?\n--|\Z)""", re.S)
_JSON_NESTED = re.compile(r"""("([^"\\]{1,80})"\s*:\s*)([\[{])""")


def set_redaction(enabled):
    engine.current().redact = bool(enabled)


def _redact_headers(headers):
    out = dict(headers or {})
    if not engine.current().redact:
        return out
    # Whatever the operator passed with -H is treated as a credential
    given = {k.lower() for k in engine.current().throttle_config.get("headers") or {}} - _PLAIN_HEADERS
    for k in list(out):
        if k.lower() in SENSITIVE_HEADERS or k.lower() in given or _SECRET_NAME.search(k):
            out[k] = REDACTED
        elif k.lower() in ("location", "referer"):
            out[k] = redact_url(out[k])
    return out


def _redact_pairs(text):
    """name=value&... with the value of every secret name left out."""
    out = []
    for pair in text.split("&"):
        name, sep, _value = pair.partition("=")
        out.append(f"{name}={REDACTED}" if sep and _SECRET_NAME.search(name) else pair)
    return "&".join(out)


def redact_url(url):
    """The URL with secret query values left out (?api_key=<redacted>)."""
    if not engine.current().redact or "?" not in str(url or ""):
        return url
    try:
        parts = urlsplit(url)
        return urlunsplit(parts._replace(query=_redact_pairs(parts.query)))
    except ValueError:
        return url


def _redact_tag(m):
    """An <input> or <meta> of a secret name, or a password input, without its value."""
    attrs = [(a.group(1).lower(), a.group(2).strip("\"'"), a.span(2)) for a in _ATTR.finditer(m.group(0))]
    if not any((k in ("name", "id", "property") and _SECRET_NAME.search(v)) or (k == "type" and v.lower() == "password")
               for k, v, _span in attrs):
        return m.group(0)
    out = m.group(0)
    for _k, _v, (start, end) in reversed([a for a in attrs if a[0] in ("value", "content")]):
        out = f'{out[:start]}"{REDACTED}"{out[end:]}'
    return out


def _json_end(text, start):
    """Where the array or object that opens at start ends, or the end of a text cut short."""
    depth, in_string, i = 0, False, start
    while i < len(text):
        c = text[i]
        if in_string:
            if c == "\\":
                i += 1
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
        elif c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
            if not depth:
                return i + 1
        i += 1
    return len(text)


def _redact_nested(text):
    """{"tokens": ["a", "b"]} with the whole array or object of a secret name left out."""
    out, pos = [], 0
    while m := _JSON_NESTED.search(text, pos):
        if _SECRET_NAME.search(m.group(2)):
            out += [text[pos:m.end(1)], f'"{REDACTED}"']
            pos = _json_end(text, m.start(3))
        else:
            out.append(text[pos:m.end()])
            pos = m.end()
    return "".join(out) + text[pos:]


def redact_body(text):
    """
        A request or response body with secret values left out: form fields,
        JSON, multipart parts, XML elements and HTML inputs.
    """
    if not engine.current().redact or not text:
        return text
    if re.match(r"[^\s<>{}=&]{1,200}=", text):
        return _redact_pairs(text)

    def named(m):
        return m.group(1) + REDACTED if _SECRET_NAME.search(m.group(2)) else m.group(0)

    if "form-data" in text:
        text = _PART.sub(named, text)
    text = _ELEMENT.sub(named, _TAG.sub(_redact_tag, _redact_nested(text)))
    return _JSON_PAIR.sub(lambda m: m.group(1) + f'"{REDACTED}"' if _SECRET_NAME.search(m.group(2)) else m.group(0),
                          text)


def _curl(req):
    parts = ["curl", "-i", "-X", (req.method or "GET"), shlex.quote(redact_url(req.url) or "")]
    for k, v in _redact_headers(req.headers).items():
        if k.lower() == "content-length":
            continue
        parts += ["-H", shlex.quote(f"{k}: {v}")]
    body = req.body
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    if body:
        # --data would read a body that starts with @ from a file
        parts += ["--data-raw", shlex.quote(redact_body(body))]
    return " ".join(parts)


def _request_dict(req):
    body = req.body
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    return {"method": req.method, "url": redact_url(req.url),
            "headers": _redact_headers(req.headers), "body": redact_body(body)}


def build_evidence(response, body_cap=4000, setup=None):
    """
        Capture the full request, response and a replayable curl for a finding.
        `setup` is an earlier response whose request must be replayed first
        (e.g. the submit of a stored XSS before the page that shows it); its
        curl is chained in front so the replay reproduces the finding.
    """
    try:
        req = response.request
        ev = {
            "request": _request_dict(req),
            "response": {
                "status": response.status_code,
                "headers": _redact_headers(response.headers),
                "body": redact_body((response.text or "")[:body_cap]),
            },
            "curl": _curl(req),
        }
        if setup is not None and getattr(setup, "request", None) is not None:
            ev["setup_request"] = _request_dict(setup.request)
            ev["curl"] = _curl(setup.request) + " && " + ev["curl"]
        return ev
    except Exception:
        # A finding is worth more than its evidence
        log.debug("evidence capture failed", exc_info=True)
        return None


def _shown(findings, show_tentative):
    out = []
    for f in (findings or []):
        conf = getattr(f, "confidence", None) or classify_confidence(f)
        if conf == "tentative" and not show_tentative:
            continue
        out.append((conf, f))
    return out


def print_findings_table(findings, show_tentative=False, stream=None):
    """
        Compact end-of-run table. Shows confirmed + firm by default; tentative
        leads are summarised unless show_tentative.
    """
    import sys
    stream = stream or sys.stdout
    rows = _shown(findings, show_tentative)
    tentative = sum(1 for f in (findings or [])
                    if (getattr(f, "confidence", None) or classify_confidence(f)) == "tentative")

    if not rows:
        stream.write(console.colorize("\n[-] No findings to report.", "yellow") + "\n")
        if tentative and not show_tentative:
            stream.write(f"    ({tentative} tentative lead(s) in the report; --report-all to show)\n")
        return

    stream.write(console.colorize(f"\n[+] Findings ({len(rows)}):", "green", "bold") + "\n")
    stream.write(f"  {'CONF':<9} {'TYPE':<16} {'METHOD':<6} {'PARAM':<14} URL\n")
    for conf, f in rows:
        tag = console.colorize(f"{conf:<9}", *_CONF_STYLE.get(conf, ("white",)))
        param = console.plain(f.param or "-").replace("\n", "?")[:14]
        stream.write(f"  {tag} {(f.type or ''):<16} {(f.method or ''):<6} {param:<14} {console.plain(f.url)}\n")
    if tentative and not show_tentative:
        stream.write(f"  ({tentative} tentative lead(s) hidden; --report-all to show, full detail in the report)\n")


def exit_code(findings):
    """
        0 = clean, 1 = real findings (confirmed or firm). Errors (2) are the
        caller's to signal.
    """
    for f in (findings or []):
        if (getattr(f, "confidence", None) or classify_confidence(f)) in ("confirmed", "firm"):
            return 1
    return 0


def _summary_counts(findings):
    counts = {"confirmed": 0, "firm": 0, "tentative": 0}
    for f in (findings or []):
        counts[(getattr(f, "confidence", None) or classify_confidence(f))] += 1
    return counts


def output_dir(out_base, target_url):
    """
        A timestamped folder named after the target host. Always a new one: two
        scans started in the same second must not write over each other.
    """
    parts = urlparse(target_url or "")
    host = re.sub(r"[^\w.\-]", "_", parts.hostname or "target")
    if parts.port:
        host += f"_{parts.port}"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    Path(out_base).mkdir(parents=True, exist_ok=True)
    for n in count(1):
        folder = Path(out_base) / (f"{host}_{ts}" if n == 1 else f"{host}_{ts}-{n}")
        try:
            folder.mkdir(mode=0o700)
            return folder
        except FileExistsError:
            continue


def _code(text):
    """
        A Markdown code span that payloads cannot end: one backtick more than
        the longest run inside, on one line.
    """
    text = str(text).replace("\r", "\\r").replace("\n", "\\n")
    ticks = "`" * (max((len(run) for run in re.findall(r"`+", text)), default=0) + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{ticks}{pad}{text}{pad}{ticks}"


def _plain(text):
    """Target-controlled text outside a code span: no HTML, links or line breaks."""
    text = _html.escape(" ".join(str(text).split()), quote=False)
    return re.sub(r"([\\`*_\[\]|])", r"\\\1", text)


def write_reports(folder, target_url, findings, stats=None):
    """
        Write findings.json, report.md, report.html and findings.sarif into folder.
    """
    folder = Path(folder)
    target_url = redact_url(target_url)
    for f in (findings or []):
        f.url, f.response_snippet = redact_url(f.url), redact_body(f.response_snippet)
    counts = _summary_counts(findings)
    generated = datetime.now(timezone.utc).isoformat()

    data = {
        "generated_at": generated,
        "target": target_url,
        "summary": {"findings": len(findings or []), **counts, "requests": (stats or {}).get("requests"),
                    "interrupted": bool((stats or {}).get("interrupted")),
                    "incomplete": list((stats or {}).get("incomplete") or [])},
        "findings": [
            {**f.to_dict(), "confidence": getattr(f, "confidence", None) or classify_confidence(f)}
            for f in (findings or [])
        ],
    }
    write_private(folder / "findings.json", json.dumps(data, indent=2, ensure_ascii=False))
    write_private(folder / "report.md", _markdown(target_url, generated, findings, counts, stats))
    write_private(folder / "report.html", _html_report(target_url, generated, findings, counts, stats))
    from .sarif import build_sarif
    sarif = build_sarif(target_url, findings, classify_confidence, stats)
    write_private(folder / "findings.sarif", json.dumps(sarif, indent=2, ensure_ascii=False))
    return folder


def write_crawl(folder, target_url, endpoints, forms, problems=()):
    """
        crawl.json: what a crawl on its own found. Field names only, the values
        a page fills in are often tokens.
    """
    pages = [{"url": e.get("url"), "params": list(e.get("params") or [])} for e in endpoints]
    found = [{"url": redact_url(f.get("url")), "method": f.get("method"), "fields": list(f.get("form_fields") or [])}
             for f in forms]
    write_private(folder / "crawl.json", json.dumps(
        {"target": redact_url(target_url), "endpoints": pages, "forms": found, "incomplete": list(problems)}, indent=2))


def _markdown(target, generated, findings, counts, stats):
    lines = [f"# FuzzBucket report: {target}", "",
             f"Generated {generated}  ",
             f"Confirmed {counts['confirmed']} | Firm {counts['firm']} | Tentative {counts['tentative']}", ""]
    if (stats or {}).get("interrupted"):
        lines += ["**Interrupted: partial results only.**", ""]
    for why in (stats or {}).get("incomplete") or []:
        lines.append(f"**Scan incomplete:** {_plain(why)}  ")
    if (stats or {}).get("incomplete"):
        lines.append("")
    for conf in ("confirmed", "firm", "tentative"):
        group = [f for f in findings if (getattr(f, "confidence", None) or classify_confidence(f)) == conf]
        if not group:
            continue
        lines.append(f"## {conf.capitalize()} ({len(group)})")
        for f in group:
            lines.append(f"- **{f.type}** {f.method} {_code(f.url)}" + (f" param {_code(f.param)}" if f.param else ""))
            if f.payload:
                lines.append(f"  - payload: {_code(f.payload)}")
            if f.indicator:
                lines.append(f"  - indicator: {_plain(f.indicator)}")
            ev = getattr(f, "evidence", None)
            if ev and ev.get("curl"):
                lines.append(f"  - replay: {_code(ev['curl'])}")
        lines.append("")
    return "\n".join(lines)


def _html_report(target, generated, findings, counts, stats):
    css = ("body{font:14px/1.5 system-ui,sans-serif;margin:2rem;background:#0f1115;color:#d7dae0}"
           "h1{font-size:1.3rem}h2{margin-top:1.5rem}"
           ".f{border:1px solid #2a2f3a;border-radius:6px;padding:.6rem .8rem;margin:.5rem 0;background:#161a22}"
           ".confirmed{border-left:4px solid #e5534b}.firm{border-left:4px solid #d9a441}"
           ".tentative{border-left:4px solid #3fb0c9}"
           "code,pre{background:#0b0d12;color:#c8e1ff;border-radius:4px;padding:.1rem .3rem}"
           "pre{padding:.6rem;overflow:auto;white-space:pre-wrap;word-break:break-all}"
           ".tag{font-weight:700;text-transform:uppercase;font-size:.75rem}"
           "summary{cursor:pointer;color:#9aa4b2}")
    parts = ["<!doctype html><html><head><meta charset='utf-8'><title>FuzzBucket report</title>",
             f"<style>{css}</style></head><body>",
             f"<h1>FuzzBucket report</h1><p>Target: <code>{_html.escape(str(target))}</code><br>",
             f"Generated {generated}<br>",
             f"Confirmed {counts['confirmed']} &middot; Firm {counts['firm']} &middot; Tentative {counts['tentative']}</p>"]
    if (stats or {}).get("interrupted"):
        parts.append("<p><b>Interrupted: partial results only.</b></p>")
    for why in (stats or {}).get("incomplete") or []:
        parts.append(f"<p><b>Scan incomplete:</b> {_html.escape(str(why))}</p>")
    for conf in ("confirmed", "firm", "tentative"):
        group = [f for f in findings if (getattr(f, "confidence", None) or classify_confidence(f)) == conf]
        if not group:
            continue
        parts.append(f"<h2>{conf.capitalize()} ({len(group)})</h2>")
        for f in group:
            parts.append(f"<div class='f {conf}'><span class='tag'>{_html.escape(f.type or '')}</span> "
                         f"{_html.escape(f.method or '')} <code>{_html.escape(f.url or '')}</code>"
                         + (f" param <code>{_html.escape(str(f.param))}</code>" if f.param else ""))
            if f.payload:
                parts.append(f"<div>payload: <code>{_html.escape(str(f.payload))}</code></div>")
            if f.indicator:
                parts.append(f"<div>indicator: {_html.escape(str(f.indicator))}</div>")
            ev = getattr(f, "evidence", None)
            if ev:
                if ev.get("curl"):
                    parts.append(f"<div>replay:</div><pre>{_html.escape(ev['curl'])}</pre>")
                resp = ev.get("response") or {}
                if resp.get("body"):
                    parts.append("<details><summary>response</summary>"
                                 f"<pre>{_html.escape(str(resp.get('status')))} "
                                 f"{_html.escape((resp.get('body') or '')[:2000])}</pre></details>")
            parts.append("</div>")
    parts.append("</body></html>")
    return "".join(parts)
