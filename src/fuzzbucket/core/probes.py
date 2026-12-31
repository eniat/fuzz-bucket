import logging
import re
from collections.abc import Collection, Sequence
from html import unescape
from typing import Any

import requests

from ..core.utility import get_cfg, query_string
from ..runtime.throttle import SEND_ERRORS

cfg = get_cfg()
log = logging.getLogger(__name__)

# Patterns that make an otherwise-identical page look different on every request
# (nonces, CSRF tokens, timestamps, cache-buster digits). Stripped before two
# bodies are compared so a dynamic page does not read as "reactive", and so a
# genuine one-character content change (a row counter) is not drowned out.
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
_HIDDEN_TOKEN = re.compile(
    r'(name\s*=\s*["\'](?:[^"\']*?(?:csrf|xsrf|token|nonce|authenticity)[^"\']*?)["\'][^>]*?value\s*=\s*["\'])[^"\']*(["\'])',
    re.I)
_ATTR_TOKEN = re.compile(r'\b(nonce|csrf[-_]?token|data-nonce)\s*=\s*["\'][^"\']*["\']', re.I)
_TIMESTAMP = re.compile(r"\b\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}:\d{2}\b", re.I)
_CLOCK = re.compile(r"\b\d{2}:\d{2}:\d{2}\b")
# Collapse long digit runs (6+), the shape of a random cache-buster or nonce,
# while leaving short values (a row count, an id) intact so they still register.
_LONGNUM = re.compile(r"\d{6,}")


def _normalise_body(body: str) -> str:
    """
        Strip the per-request noise (comments, nonces, timestamps, long random
        numbers) so two bodies can be compared for a *stable* textual change.
    """
    s = body or ""
    s = _HTML_COMMENT.sub("", s)
    s = _HIDDEN_TOKEN.sub(r"\1\2", s)
    s = _ATTR_TOKEN.sub("", s)
    s = _TIMESTAMP.sub("", s)
    s = _CLOCK.sub("", s)
    s = _LONGNUM.sub("#", s)
    return s


def _error_signatures(body: str) -> set[str]:
    """ Set of configured SQL-error signatures present in a body. """
    low = (body or "").lower()
    return {sig for sig in cfg["sqli"]["error_signatures"] if sig in low}


def _send_get(session: requests.Session, url: str, fields: Sequence[str], fuzz_field: Collection[str], inject: str,
              headers: dict | None, values: dict[str, Any] | None) -> tuple[str, int]:
    """ One GET with `inject` in the fuzzed fields, others at their value/1. """
    vals = values or {}
    params = {f: (inject if f in fuzz_field else vals.get(f, "1")) for f in fields}
    sep = "&" if "?" in url else "?"
    full = f"{url}{sep}{query_string(params)}"
    res = session.get(full, headers=headers, timeout=cfg["http"]["timeout_get_seconds"],
                      allow_redirects=cfg["http"]["redirects"]["fuzz_get"])
    return res.text or "", res.status_code


def _error_probe(session: requests.Session, url: str, fields: Sequence[str], fuzz_field: Collection[str],
                 headers: dict | None, vals: dict[str, Any], body: str, status: int) -> str | None:
    """
        A single quote / double quote that produces a SQL error the control
        value did not, or a 5xx the control did not, means the value reaches a
        query even when the tautology closed cleanly. Returns the signal.
    """
    ctrl_errors = _error_signatures(body)
    for inject in ("'", '"'):
        e_body, e_status = _send_get(session, url, fields, fuzz_field, inject, headers, vals)
        if _error_signatures(e_body) - ctrl_errors:
            return "error_probe"
        if e_status >= 500 and e_status != status:
            return "error_5xx"
    return None


def reactivity_verdict(session: requests.Session, url: str, method: str, fields: Sequence[str], fuzz_field: Collection[str], dete: Any, headers: dict | None, values: dict[str, Any] | None = None) -> dict[str, Any]:
    """
        Decide whether a parameter is worth the full SQLi payload list.

        Returns a dict: {"reactive": bool, "signal": str|None, "dynamic": bool,
        "failed": bool}. "reactive" True means give it the full list; False means
        the caller should fall back to a short probe set rather than skip it (the
        gate is a priority hint, not a hard filter). "dynamic" True means the page
        changes on its own between identical requests, so the content diff is not
        trusted, and "failed" True that a probe got no answer: either way the gate
        could not tell, so the caller should not cut the list. Timing is
        deliberately never part of this verdict.
    """
    verdict: dict[str, Any] = {"reactive": False, "signal": None, "dynamic": False, "failed": False}
    try:
        if not fields or not fuzz_field:
            return verdict

        if method == "POST":
            # A form is worth the full list whatever a probe would say, and
            # each probe is one more submit
            verdict.update(reactive=True, signal="post")
            return verdict

        # --- GET: the path the size/structure gate used to drop silently ---
        vals = values or {}
        # A: a working tautology.  B: a benign control value.
        base_body, base_status = _send_get(session, url, fields, fuzz_field, "' OR 1=1--", headers, vals)
        body, status = _send_get(session, url, fields, fuzz_field, "2", headers, vals)

        if base_status != status:
            verdict.update(reactive=True, signal="status")
            return verdict

        if dete.detect_sqli_diff(base_body, body, payload=None):
            verdict.update(reactive=True, signal="diff")
            return verdict

        signal = _error_probe(session, url, fields, fuzz_field, headers, vals, body, status)
        if signal:
            verdict.update(reactive=True, signal=signal)
            return verdict

        # Compare content, not size. Normalise both bodies, then guard with
        # a noise check: fetch the control twice and, if the two normalised
        # copies differ, the page is dynamic and the diff cannot be trusted.
        ctrl2_body, _ = _send_get(session, url, fields, fuzz_field, "2", headers, vals)
        norm_a, norm_b, norm_b2 = _normalise_body(base_body), _normalise_body(body), _normalise_body(ctrl2_body)
        if norm_b != norm_b2:
            verdict["dynamic"] = True
            log.debug("reactivity: page is dynamic, content diff untrusted for %s", url)
            return verdict
        if norm_a != norm_b:
            verdict.update(reactive=True, signal="content_diff")
            return verdict

        return verdict

    except SEND_ERRORS:
        log.debug("reactivity_verdict failed for %s %s", method, url, exc_info=True)
        verdict["failed"] = True
        return verdict


def probe_dom(driver: Any, token_low: str) -> dict[str, Any]:
    """
        Check dom side effects of payloads
    """
    return driver.execute_script("""
        const L = s => (s||'').toLowerCase();
        const t = arguments[0];
        let gflag = '', ls = '', ss = '';
        try { gflag = L(window.__XSS_CANARY__); } catch(e){}
        try { ls = L(JSON.stringify(Object.values(localStorage))); } catch(e){}
        try { ss = L(JSON.stringify(Object.values(sessionStorage))); } catch(e){}
        let el = false;
        try { el = !!document.querySelector(`x-canary[data-t="${t}"]`); } catch(e){}
        return { gflag: gflag.includes(t), ls: ls.includes(t), ss: ss.includes(t), el };""", token_low) or {}

def _reflected_page(session: requests.Session, url: str, method: str, fields: Sequence[str], field: str, probe: str,
                    headers: dict | None, values: dict[str, Any]) -> str:
    """
        Send the probe in one field once, and return the page if it shows it
    """
    sent = {f: (probe if f == field else values.get(f, "test")) for f in fields}
    redirects = cfg["http"]["redirects"]
    if method == "POST":
        skip: dict[str, Any] = {"csrf_skip": [field]}
        res = session.post(url, data=sent, headers=headers, timeout=cfg["http"]["timeout_get_seconds"],
                           allow_redirects=redirects["submit"], **skip)
    else:
        separator = "&" if "?" in url else "?"
        full_url = f"{url}{separator}{query_string(sent)}"
        res = session.get(full_url, headers=headers, timeout=cfg["http"]["timeout_get_seconds"],
                          allow_redirects=redirects["fuzz_get"])
    body = res.text or ""
    return body if probe.lower() in body.lower() or probe.lower() in unescape(body).lower() else ""


def probe_reflexivity(session: requests.Session, url: str, method: str, fields: Sequence[str], field: str, token: str,
                      headers: dict | None, values: dict[str, Any] | None = None) -> str:
    """
        The page when it reflects what the field is sent, else "". One field at
        a time: a form that rejects the marker in one field (an email, a date)
        shows none of the others.

        Tries twice on a network error; if both tries raise it re-raises, so the
        caller reports the field as untested rather than skipping it silently.
    """
    probe = f"xssprobe-{token}"
    try:
        return _reflected_page(session, url, method, fields, field, probe, headers, values or {})
    except SEND_ERRORS:
        log.debug("probe_reflexivity attempt failed for %s %s", method, url, exc_info=True)
        return _reflected_page(session, url, method, fields, field, probe, headers, values or {})
