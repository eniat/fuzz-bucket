import html as _html
import json
import shlex
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from ..runtime import console

# Confidence tiers for findings.
CONFIRMED_TYPES = {"xss_param", "xss_form", "xss_stored", "xss_dom",
                   "sqli_inj", "sqli_blind", "path", "param",
                   "cmdi", "cmdi_time", "ssti", "open_redirect", "crlf", "oob"}
FIRM_TYPES = {"sqli_potential"}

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
REDACTED = "<redacted>"
_REDACT = {"on": True}


def set_redaction(enabled):
    _REDACT["on"] = bool(enabled)


def _redact_headers(headers):
    out = dict(headers or {})
    if not _REDACT["on"]:
        return out
    for k in list(out):
        if k.lower() in SENSITIVE_HEADERS:
            out[k] = REDACTED
    return out


def _curl(req):
    parts = ["curl", "-i", "-X", (req.method or "GET"), shlex.quote(req.url or "")]
    for k, v in _redact_headers(req.headers).items():
        if k.lower() == "content-length":
            continue
        parts += ["-H", shlex.quote(f"{k}: {v}")]
    body = req.body
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    if body:
        parts += ["--data", shlex.quote(body)]
    return " ".join(parts)


def _request_dict(req):
    body = req.body
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    return {"method": req.method, "url": req.url,
            "headers": _redact_headers(req.headers), "body": body}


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
                "body": (response.text or "")[:body_cap],
            },
            "curl": _curl(req),
        }
        if setup is not None and getattr(setup, "request", None) is not None:
            ev["setup_request"] = _request_dict(setup.request)
            ev["curl"] = _curl(setup.request) + " && " + ev["curl"]
        return ev
    except Exception:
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
        param = (f.param or "-")[:14]
        stream.write(f"  {tag} {(f.type or ''):<16} {(f.method or ''):<6} {param:<14} {f.url}\n")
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
        A timestamped folder named after the target host.
    """
    host = urlparse(target_url or "").netloc or "target"
    host = host.replace(":", "_")
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    folder = Path(out_base) / f"{host}_{ts}"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def write_reports(folder, target_url, findings, stats=None):
    """
        Write findings.json, report.md, report.html and findings.sarif into folder.
    """
    folder = Path(folder)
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
    (folder / "findings.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    (folder / "report.md").write_text(_markdown(target_url, generated, findings, counts, stats), encoding="utf-8")
    (folder / "report.html").write_text(_html_report(target_url, generated, findings, counts, stats), encoding="utf-8")
    from .sarif import build_sarif
    sarif = build_sarif(target_url, findings, classify_confidence, stats)
    (folder / "findings.sarif").write_text(json.dumps(sarif, indent=2, ensure_ascii=False), encoding="utf-8")
    return folder


def _markdown(target, generated, findings, counts, stats):
    lines = [f"# FuzzBucket report: {target}", "",
             f"Generated {generated}  ",
             f"Confirmed {counts['confirmed']} | Firm {counts['firm']} | Tentative {counts['tentative']}", ""]
    if (stats or {}).get("interrupted"):
        lines += ["**Interrupted: partial results only.**", ""]
    for why in (stats or {}).get("incomplete") or []:
        lines.append(f"**Scan incomplete:** {why}  ")
    if (stats or {}).get("incomplete"):
        lines.append("")
    for conf in ("confirmed", "firm", "tentative"):
        group = [f for f in findings if (getattr(f, "confidence", None) or classify_confidence(f)) == conf]
        if not group:
            continue
        lines.append(f"## {conf.capitalize()} ({len(group)})")
        for f in group:
            lines.append(f"- **{f.type}** {f.method} `{f.url}`" + (f" param `{f.param}`" if f.param else ""))
            if f.payload:
                lines.append(f"  - payload: `{f.payload}`")
            if f.indicator:
                lines.append(f"  - indicator: {f.indicator}")
            ev = getattr(f, "evidence", None)
            if ev and ev.get("curl"):
                lines.append(f"  - replay: `{ev['curl']}`")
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
