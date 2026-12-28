import logging
from collections.abc import Sequence
from typing import Any
from urllib.parse import urljoin, urlparse

import requests

from ..core.utility import auto_submits, get_cfg
from ..runtime import runstate
from ..runtime.throttle import SEND_ERRORS, net_elapsed_ms

cfg = get_cfg()
log = logging.getLogger(__name__)

def no_baseline(method: str, url: str) -> None:
    """
        Without its normal page there is nothing to compare a response with
    """
    runstate.problem(f"{method} {url.split('?', 1)[0]} did not answer without a payload, so only SQL error "
                     "messages were looked for there")

def baseline_form(session: requests.Session, url: str, headers: dict | None) -> dict[str, Any]:
    """
        Fetch form to deduce summit buttons
    """
    try:
        res = session.get(
            url,
            headers=headers,
            timeout=cfg["http"]["timeout_get_seconds"],
            allow_redirects=cfg["http"]["redirects"]["baseline_get"],
        )
        return {"content": res.text or ""}

    except SEND_ERRORS:
        log.debug("baseline_form GET failed for %s", url, exc_info=True)
        return {"content": ""}

def get_baseline(session: requests.Session, base_url: str, headers: dict | None) -> dict[str, Any]:
    """
        Help path fuzzing with false positives
    """
    # Probe a missing page next to the URL being fuzzed rather than at the
    # site root, so the baseline request stays inside --scope.
    test_path = cfg["fuzz"]["baseline_404_path"].lstrip("/")
    parsed = urlparse(base_url)
    last = parsed.path.rsplit("/", 1)[-1]
    if parsed.path.endswith("/"):
        folder = parsed.path
    elif "." in last:                       # a file: probe next to it
        folder = parsed.path.rsplit("/", 1)[0] + "/"
    else:                                   # a directory-like path: probe inside it
        folder = (parsed.path or "") + "/"
    test_url = urljoin(f"{parsed.scheme}://{parsed.netloc}{folder}", test_path)

    try:
        res = session.get(test_url, headers=headers, timeout=cfg["http"]["timeout_get_seconds"], allow_redirects=cfg["http"]["redirects"]["baseline_get"])
        return {
            "status_code": res.status_code,
            "content": res.text
        }
    except SEND_ERRORS:
        log.debug("get_baseline request failed for %s", test_url, exc_info=True)
        return {"content": ""}

def baseline_values(fields: Sequence[str], values: dict[str, Any] | None = None,
                    target: str | None = None) -> dict[str, Any]:
    """
        The field values a baseline sends: the fuzz request with a plain "1" in
        place of the payload. Every other field keeps its captured value, so
        the only difference between the two requests is the payload.
    """
    vals = values or {}
    return {f: ("1" if f == target else vals.get(f, "1")) for f in fields}

def sqli_baseline(session: requests.Session, endpoint: str, method: str, fields: Sequence[str], headers: dict | None = None, values: dict[str, Any] | None = None, target: str | None = None) -> tuple[str, int]:
    """
        Get baseline to compare if SQLi worked. Uses the same redirect policy
        and timeout as the fuzz requests it is compared with, so a normal
        post-redirect-get (302) is not mistaken for a SQLi difference.
    """
    try:
        if method == "POST":
            base_data = baseline_values(fields, values, target)

            res = session.post(
                endpoint,
                data=base_data,
                headers=headers,
                timeout=cfg["http"]["timeout_post_seconds"],
                allow_redirects=cfg["http"]["redirects"]["fuzz_post"]
            )

            base_text, base_status = res.text or "", res.status_code

        else:
            res = session.get(
                endpoint,
                headers=headers,
                timeout=cfg["http"]["timeout_get_seconds"],
                allow_redirects=cfg["http"]["redirects"]["baseline_get"]
            )

            html = res.text or ""

            params = baseline_values(fields, values, target)
            params = auto_submits(html, params)

            res = session.get(
                endpoint,
                params=params,
                headers=headers,
                timeout=cfg["http"]["timeout_get_seconds"],
                allow_redirects=cfg["http"]["redirects"]["fuzz_get"]
            )

            base_text, base_status = res.text or "", res.status_code

        return base_text, base_status

    except SEND_ERRORS:
        log.debug("sqli_baseline failed for %s %s", method, endpoint, exc_info=True)
        no_baseline(method, endpoint)
        return "",0

def get_blind_baseline(session: requests.Session, endpoint: str, method: str, fields: Sequence[str], probes: int, headers: dict | None = None, values: dict[str, Any] | None = None, target: str | None = None) -> float:
    """
        Get time baseline for blind SQLi timing
    """
    try:
        elapses = []

        if method == "POST":
            res = session.post(
                endpoint,
                headers=headers,
                timeout=cfg["sqli"]["timeout_blind"],
                allow_redirects=cfg["http"]["redirects"]["baseline_post"]
            )

            html = res.text or ""

            base_data = baseline_values(fields, values, target)
            base_data = auto_submits(html, base_data)

            for _ in range(max(1, int(probes))):
                res = session.post(
                    endpoint,
                    data=base_data,
                    headers=headers,
                    timeout=cfg["sqli"]["timeout_blind"],
                    allow_redirects=cfg["http"]["redirects"]["baseline_post"]
                )
                elapses.append(net_elapsed_ms(res))


        else:
            res = session.get(
                endpoint,
                headers=headers,
                timeout=cfg["sqli"]["timeout_blind"],
                allow_redirects=cfg["http"]["redirects"]["baseline_get"]
            )

            html = res.text or ""

            params = baseline_values(fields, values, target)
            params = auto_submits(html, params)

            for _ in range(max(1, int(probes))):
                res = session.get(
                    endpoint,
                    params=params,
                    headers=headers,
                    timeout=cfg["sqli"]["timeout_blind"],
                    allow_redirects=cfg["http"]["redirects"]["baseline_get"]
                )
                elapses.append(net_elapsed_ms(res))

        if not elapses:
            return 0.0

        elapses.sort()
        mid = len(elapses) //2
        return elapses[mid] if len(elapses) %2 == 1 else (elapses[mid - 1] + elapses[mid]) /2.0

    except SEND_ERRORS:
        log.debug("get_blind_baseline failed for %s %s", method, endpoint, exc_info=True)
        runstate.problem(f"{method} {endpoint.split('?', 1)[0]} did not answer without a payload, so timing SQLi was not tested there")
        return 0.0
