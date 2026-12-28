"""
    SARIF 2.1.0 output (findings.sarif), so results load into GitHub code
    scanning, DefectDojo, VS Code's SARIF viewer and other tools that read the
    standard. One rule per finding type, one result per finding.

    A web scanner has no source file or line to point at, so each result's
    location is the URL that was tested. GitHub shows such alerts but cannot
    link them to a line of code.
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from .. import __version__

if TYPE_CHECKING:
    from ..core.reporting import Finding

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/eniat/fuzz-bucket"

# type -> (rule name, short description, CWE, security-severity for GitHub)
RULES = {
    "sqli_inj": ("SQLInjection", "SQL injection (response content changed)", 89, "9.8"),
    "sqli_potential": ("SQLInjectionError", "SQL injection (database error)", 89, "9.8"),
    "sqli_blind": ("BlindSQLInjection", "Blind SQL injection (boolean or timing)", 89, "9.8"),
    "xss_param": ("ReflectedXSS", "Reflected cross-site scripting", 79, "6.1"),
    "xss_form": ("ReflectedXSSForm", "Reflected cross-site scripting in a form", 79, "6.1"),
    "xss_stored": ("StoredXSS", "Stored cross-site scripting", 79, "7.2"),
    "xss_dom": ("DomXSS", "DOM-based cross-site scripting", 79, "6.1"),
    "dom_taint": ("DomTaintLead", "Possible DOM XSS source-to-sink flow (lead)", 79, "4.0"),
    "path": ("PathTraversal", "Path traversal", 22, "7.5"),
    "param": ("PathTraversalParam", "Path traversal through a parameter", 22, "7.5"),
    "interesting": ("InterestingPath", "Interesting path response (lead)", 22, "3.0"),
    "interesting_200": ("InterestingPage", "Path that answered with a page of its own (lead)", 22, "3.0"),
    "cmdi": ("CommandInjection", "OS command injection", 78, "9.8"),
    "cmdi_time": ("CommandInjectionTiming", "OS command injection (timing)", 78, "9.8"),
    "ssti": ("TemplateInjection", "Server-side template injection", 1336, "9.8"),
    "open_redirect": ("OpenRedirect", "Open redirect", 601, "6.1"),
    "crlf": ("CRLFInjection", "CRLF / HTTP response header injection", 113, "6.1"),
    "oob": ("OutOfBandInteraction", "Out-of-band interaction (payload reached a collaborator)", 918, "8.6"),
}

LEAD_SEVERITY = 3.0
LEVEL = {"confirmed": "error", "firm": "warning", "tentative": "note"}


def _rule(rule_id: str) -> dict[str, Any]:
    ftype, _, lead = rule_id.partition("/")
    name, short, cwe, sev = RULES.get(
        ftype, (ftype.title().replace("_", ""), ftype.replace("_", " "), None, "5.0"))
    if lead and float(sev) > LEAD_SEVERITY:
        name, short, sev = f"{name}Lead", f"{short} (lead, not proven)", str(LEAD_SEVERITY)
    tags = ["security"] + ([f"external/cwe/cwe-{cwe}"] if cwe else [])
    rule = {
        "id": rule_id,
        "name": name,
        "shortDescription": {"text": short},
        "fullDescription": {"text": f"FuzzBucket finding type '{ftype}': {short}."},
        "helpUri": f"https://cwe.mitre.org/data/definitions/{cwe}.html" if cwe else INFO_URI,
        "properties": {"tags": tags, "security-severity": sev},
    }
    return rule


def _rule_id(f: Finding, confidence: str) -> str:
    """
        A tentative finding gets a rule of its own. Tools take the severity from
        the rule, and showed a lead as critical as a proven SQL injection.
    """
    return (f.type or "unknown") + ("/lead" if confidence == "tentative" else "")


def _fingerprint(f: Finding) -> str:
    key = "|".join(str(getattr(f, k, "") or "") for k in ("type", "method", "url", "param"))
    return hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()


def _message(f: Finding, confidence: str) -> str:
    where = f"{f.method} {f.url}"
    param = f" parameter '{f.param}'" if f.param else ""
    payload = f" with payload {f.payload!r}" if f.payload else ""
    return f"[{confidence}] {f.type} at {where}{param}{payload} ({f.indicator or 'n/a'})."


def build_sarif(target_url: str, findings: list[Finding], confidence_of: Callable[[Finding], str],
                stats: dict[str, Any] | None = None) -> dict[str, Any]:
    """
        Return the SARIF log as a dict. confidence_of(f) gives the tier.
    """
    findings = list(findings or [])
    tiers = [getattr(f, "confidence", None) or confidence_of(f) for f in findings]
    types = sorted({_rule_id(f, conf) for f, conf in zip(findings, tiers, strict=True)})
    rules = [_rule(t) for t in types]
    index = {t: i for i, t in enumerate(types)}

    results = []
    for f, conf in zip(findings, tiers, strict=True):
        rule_id = _rule_id(f, conf)
        props = {"confidence": conf, "method": f.method, "param": f.param,
                 "payload": f.payload, "indicator": f.indicator,
                 "status_code": f.status_code, "count": f.count}
        ev = getattr(f, "evidence", None) or {}
        if ev.get("curl"):
            props["curl"] = ev["curl"]
        results.append({
            "ruleId": rule_id,
            "ruleIndex": index[rule_id],
            "level": LEVEL.get(conf, "warning"),
            "message": {"text": _message(f, conf)},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.url}}}],
            "partialFingerprints": {"fuzzbucket/v1": _fingerprint(f)},
            "properties": {k: v for k, v in props.items() if v not in (None, "")},
        })

    stats = stats or {}
    incomplete = list(stats.get("incomplete") or [])
    invocation: dict[str, Any] = {"executionSuccessful": not incomplete and not stats.get("interrupted")}
    notes = incomplete + (["interrupted by user"] if stats.get("interrupted") else [])
    if notes:
        invocation["toolExecutionNotifications"] = [{"level": "warning", "message": {"text": n}} for n in notes]

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "FuzzBucket", "version": __version__,
                                "semanticVersion": __version__, "informationUri": INFO_URI,
                                "rules": rules}},
            "invocations": [invocation],
            "properties": {"target": target_url},
            "results": results,
        }],
    }
