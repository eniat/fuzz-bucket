from __future__ import annotations

from typing import TYPE_CHECKING, Any

import requests

from ..core.reporting import Finding
from . import sqli_verify

if TYPE_CHECKING:
    from ..runtime.context import AppContext


def analyze_injection(ctx: AppContext, response: requests.Response, *, kind: str, param: str, payload: str,
                      method: str, token: str, token_b: bytes, base_text: str, base_status: int,
                      base_url: str = "") -> Finding | None:
    """
        Shared SQLi / reflected-XSS analysis for the generic injection fuzzers
        (JSON body, headers, cookies). `param` names the injection location.
    """
    body = response.text or ""
    signal = weak = None
    if kind == "sqli":
        signal, weak = _sqli_signal(ctx, response, body, payload, base_text, base_status)
    elif kind == "xss":
        signal = _xss_signal(ctx, response, body, token, token_b)
    if signal is None:
        return None

    typ, indicator = signal
    f = Finding(type=typ, url=(getattr(response, "url", "") or base_url).split("?", 1)[0], method=method, param=param,
                payload=payload, indicator=indicator, status_code=getattr(response, "status_code", 0),
                count=1, payload_samples=[payload] if payload is not None else [],
                response_snippet=body[:200])
    if weak:
        # Does not prove SQL on its own: the fuzzer verifies it after the batch
        sqli_verify.mark(f, weak, f.status_code)
    if kind == "xss":
        f.bail = True
    elif typ == "sqli_potential":
        f.bail = False
    return f


def _sqli_signal(ctx: AppContext, response: requests.Response, body: str, payload: str, base_text: str,
                 base_status: int) -> tuple[tuple[str, str] | None, str | None]:
    """
        ((finding type, indicator) or None, the signal that still needs a check)
    """
    status_c = getattr(response, "status_code", 0)
    is_err, indicator = ctx.dete.detect_sql_error(body)
    # The page shows that error without a payload too: not caused by it
    if is_err and ctx.dete.detect_sql_error(base_text or "")[0]:
        is_err = False
    if is_err:
        return ("sqli_potential", indicator or "sql_error"), None
    # A 4xx without a SQL error (validation / WAF) is not SQLi
    if 400 <= status_c < 500:
        return None, None
    if status_c >= 500 and status_c != base_status:
        return ("sqli_potential", "sql_error"), "server_error"
    if not base_status:
        return None, None
    if ctx.dete.detect_sqli_diff(base_text, body, payload=payload):
        return ("sqli_inj", "detected_sql_content"), "content_diff"
    if status_c != base_status:
        return ("sqli_inj", "detected_sql_content"), "status_change"
    return None, None


def _xss_signal(ctx: AppContext, response: requests.Response, body: str, token: str,
                token_b: bytes) -> tuple[str, str] | None:
    # A browser does not run markup in JSON or plain text
    ctype = (getattr(response, "headers", None) or {}).get("Content-Type", "").lower()
    if ctype and all(t not in ctype for t in ("html", "xml", "javascript", "svg")):
        return None
    if token_b not in (response.content or b""):
        return None
    ok, indicator = ctx.dete.detect_xss(body, token)
    return ("xss_param", indicator or "N/A") if ok else None


def analyze_traversal(ctx: AppContext, response: requests.Response, *, param: str, payload: str, method: str,
                      baseline: dict[str, Any]) -> Finding | None:
    """
        The path traversal verdict on one response, as a finding or None
    """
    verdict, indicator = ctx.dete.detect_path_traversal(response, baseline)
    if verdict not in ("vulnerable", "suspicious"):
        return None
    f = Finding(type="param", url=response.url.split("?", 1)[0], method=method, param=param, payload=payload,
                status_code=response.status_code, indicator=indicator)
    if verdict == "suspicious":
        f.confidence = "tentative"
    f.bail = verdict == "vulnerable"
    return f
