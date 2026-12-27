from ..core.reporting import Finding
from . import sqli_verify


def analyze_injection(ctx, response, *, kind, param, payload, method, token, token_b,
                      base_text, base_status, base_url=""):
    """
        Shared SQLi / reflected-XSS analysis for the generic injection fuzzers
        (JSON body, headers, cookies). `param` names the injection location.
    """
    body = response.text or ""
    status_c = getattr(response, "status_code", 0)
    page_key = (getattr(response, "url", "") or base_url).split("?", 1)[0]

    if kind == "sqli":
        is_err, indicator = ctx.dete.detect_sql_error(body)
        # The page shows that error without a payload too: not caused by it
        if is_err and ctx.dete.detect_sql_error(base_text or "")[0]:
            is_err, indicator = False, None
        # A 4xx without a SQL error (validation / WAF) is not SQLi
        if 400 <= status_c < 500 and not is_err:
            return None
        if is_err or (status_c >= 500 and status_c != base_status):
            f = Finding(type="sqli_potential", url=page_key, method=method, param=param,
                        payload=payload, indicator=indicator or "sql_error", status_code=status_c,
                        count=1, payload_samples=[payload] if payload is not None else [],
                        response_snippet=body[:200])
            f.bail = False
            if not is_err:
                # 5xx with no SQL error text: the fuzzer verifies it after the batch
                sqli_verify.mark(f, "server_error", status_c)
            return f
        content_diff = bool(base_status) and ctx.dete.detect_sqli_diff(base_text, body, payload=payload)
        if base_status and (status_c != base_status or content_diff):
            f = Finding(type="sqli_inj", url=page_key, method=method, param=param,
                        payload=payload, indicator="detected_sql_content", status_code=status_c,
                        count=1, payload_samples=[payload] if payload is not None else [],
                        response_snippet=body[:200])
            # Neither proves SQL on its own: the fuzzer verifies it after the batch
            sqli_verify.mark(f, "content_diff" if content_diff else "status_change", status_c)
            return f
        return None

    if kind == "xss":
        # A browser does not run markup in JSON or plain text
        ctype = (getattr(response, "headers", None) or {}).get("Content-Type", "").lower()
        if ctype and all(t not in ctype for t in ("html", "xml", "javascript", "svg")):
            return None
        if token_b not in (response.content or b""):
            return None
        ok, indicator = ctx.dete.detect_xss(body, token)
        if not ok:
            return None
        f = Finding(type="xss_param", url=page_key, method=method, param=param,
                    payload=payload, indicator=(indicator or "N/A"), status_code=status_c,
                    count=1, payload_samples=[payload] if payload is not None else [],
                    response_snippet=body[:200])
        f.bail = True
        return f

    return None


def analyze_traversal(ctx, response, *, param, payload, method, baseline):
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
