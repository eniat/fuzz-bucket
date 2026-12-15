import logging
import re
from html import unescape
from urllib.parse import quote

from ..core.utility import get_cfg
from ..runtime.ports import DeteService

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


def _normalise_body(body):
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


def _error_signatures(body):
    """ Set of configured SQL-error signatures present in a body. """
    low = (body or "").lower()
    return {sig for sig in cfg["sqli"]["error_signatures"] if sig in low}


def _send_get(session, url, fields, fuzz_field, inject, headers, values):
    """ One GET with `inject` in the fuzzed fields, others at their value/1. """
    vals = values or {}
    params = [f"{f}=" + (quote(inject, safe="") if f in fuzz_field
                         else quote(str(vals.get(f, "1")), safe="")) for f in fields]
    sep = "&" if "?" in url else "?"
    full = f"{url}{sep}{'&'.join(params)}"
    res = session.get(full, headers=headers, timeout=cfg["http"]["timeout_get_seconds"],
                      allow_redirects=cfg["http"]["redirects"]["fuzz_get"])
    return res.text or "", res.status_code


def reactivity_verdict(session, url, method, fields, fuzz_field, dete: "DeteService", headers, values=None):
    """
        Decide whether a parameter is worth the full SQLi payload list.

        Returns a dict: {"reactive": bool, "signal": str|None, "dynamic": bool}.
        "reactive" True means give it the full list; False means the caller
        should fall back to a short probe set rather than skip it (the gate is a
        priority hint, not a hard filter). "dynamic" True means the page changes
        on its own between identical requests, so the content diff is not
        trusted. Timing is deliberately never part of this verdict.
    """
    verdict = {"reactive": False, "signal": None, "dynamic": False}
    try:
        if not fields or not fuzz_field:
            return verdict

        if method == "POST":
            # Build POST
            # Only the fields being fuzzed get the probe; the rest keep their
            # captured value so a field excluded with -p is never touched
            vals = values or {}
            base_data = {f: ("' OR 1=1--" if f in fuzz_field else vals.get(f, "1")) for f in fields}

            base_res = session.post(url, data=base_data, headers=headers, timeout=cfg["http"]["timeout_post_seconds"],allow_redirects=cfg["http"]["redirects"]["submit"])
            base_body = base_res.text or ""
            base_status = base_res.status_code

            # Flip the 1 to 2
            data = {f: ("2" if f in fuzz_field else vals.get(f, "1")) for f in fields}

            res = session.post(url, data=data, headers=headers,timeout=cfg["http"]["timeout_post_seconds"],allow_redirects=cfg["http"]["redirects"]["submit"])
            body = res.text or ""
            status = res.status_code

            # Status change or a structural/size difference is enough on its own.
            if base_status != status:
                verdict.update(reactive=True, signal="status")
                return verdict
            if dete and dete.detect_sqli_diff(base_body, body, payload=None):
                verdict.update(reactive=True, signal="diff")
                return verdict
            # A POST form that round-trips at all is worth the full list (the
            # body comparison for GET noise does not apply the same way here).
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

        if dete and dete.detect_sqli_diff(base_body, body, payload=None):
            verdict.update(reactive=True, signal="diff")
            return verdict

        # (1) Error probes. A single quote / double quote that produces a SQL
        # error the control value did not, or a 5xx the control did not, means
        # the value reaches a query even when the tautology closed cleanly.
        ctrl_errors = _error_signatures(body)
        for inject in ("'", '"'):
            e_body, e_status = _send_get(session, url, fields, fuzz_field, inject, headers, vals)
            new_errors = _error_signatures(e_body) - ctrl_errors
            if new_errors:
                verdict.update(reactive=True, signal="error_probe")
                return verdict
            if e_status >= 500 and e_status != status:
                verdict.update(reactive=True, signal="error_5xx")
                return verdict

        # (3) Compare content, not size. Normalise both bodies, then guard with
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

    except Exception:
        log.debug("reactivity_verdict failed for %s %s", method, url, exc_info=True)
        return verdict


def probe_reactivity(session, url, method, fields, fuzz_field, dete: "DeteService", headers, values=None):
    """
        Backwards-compatible boolean wrapper around reactivity_verdict.
    """
    return reactivity_verdict(session, url, method, fields, fuzz_field, dete, headers, values=values)["reactive"]

def probe_dom(driver, token_low):
    """
        Check dom side effects of payloads
    """
    try:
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

    except Exception:
        log.debug("probe_dom JS execution failed", exc_info=True)
        return {}

def probe_reflexivity(session, url, method, fields, fuzz_field, token, headers, values=None):
    """
        Probe to check if reflected back for form fuzzing
    """
    probe = f"xssprobe-{token}"

    try:
        if method == "POST":
            data = {f: (probe if f in fuzz_field else (values or {}).get(f, "test")) for f in fields}
            res = session.post(url, data=data, headers=headers, timeout=cfg["http"]["timeout_get_seconds"],allow_redirects=cfg["http"]["redirects"]["submit"])

        else:
            params = [f"{f}={quote(probe, safe='')}" if f in fuzz_field
                      else f"{f}=" + quote(str((values or {}).get(f, "test")), safe="") for f in fields]
            separator = "&" if "?" in url else "?"
            full_url = f"{url}{separator}{'&'.join(params)}"

            res = session.get(full_url, headers=headers, timeout=cfg["http"]["timeout_get_seconds"], allow_redirects=cfg["http"]["redirects"]["fuzz_get"])

        body = res.text or ""
        low = body.lower()

        if probe.lower() in low or unescape(body).lower().find(probe.lower()) != -1:
            return True

    except Exception:
        log.debug("probe_reflexivity failed for %s %s", method, url, exc_info=True)
        pass

    return False
