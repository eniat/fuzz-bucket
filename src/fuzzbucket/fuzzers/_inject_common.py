from ..core.reporting import Finding
from . import sqli_verify


def analyze_injection(ctx, response, *, kind, param, payload, method, token, tokenB,
                      base_text, base_status, base_url=""):
    """
        Shared SQLi / reflected-XSS analysis for the generic injection fuzzers
        (JSON body, headers, cookies). `param` names the injection location.
    """
    body = response.text or ""
    statusC = getattr(response, "status_code", 0)
    pageKey = (getattr(response, "url", "") or base_url).split("?", 1)[0]

    if kind == "sqli":
        isErr, indicator = ctx.dete.detect_sql_error(body)
        # A 4xx without a SQL error (validation / WAF) is not SQLi
        if 400 <= statusC < 500 and not isErr:
            return None
        if isErr or (statusC >= 500 and statusC != base_status):
            f = Finding(type="sqli_potential", url=pageKey, method=method, param=param,
                        payload=payload, indicator=indicator or "sql_error", status_code=statusC,
                        count=1, payload_samples=[payload] if payload is not None else [],
                        response_snippet=body[:200])
            setattr(f, "bail", False)
            if not isErr:
                # 5xx with no SQL error text: the fuzzer verifies it after the batch
                sqli_verify.mark(f, "server_error", statusC)
            return f
        contentDiff = bool(base_status) and ctx.dete.detect_sqli_diff(base_text, body, payload=payload)
        if base_status and (statusC != base_status or contentDiff):
            f = Finding(type="sqli_inj", url=pageKey, method=method, param=param,
                        payload=payload, indicator="detected_sql_content", status_code=statusC,
                        count=1, payload_samples=[payload] if payload is not None else [],
                        response_snippet=body[:200])
            setattr(f, "bail", True)
            if not contentDiff:
                # status change alone: the fuzzer verifies it after the batch
                sqli_verify.mark(f, "status_change", statusC)
            return f
        return None

    if kind == "xss":
        if tokenB not in (response.content or b""):
            return None
        ok, indicator = ctx.dete.detect_xss(body, token)
        if not ok:
            return None
        f = Finding(type="xss_param", url=pageKey, method=method, param=param,
                    payload=payload, indicator=(indicator or "N/A"), status_code=statusC,
                    count=1, payload_samples=[payload] if payload is not None else [],
                    response_snippet=body[:200])
        setattr(f, "bail", True)
        return f

    return None
