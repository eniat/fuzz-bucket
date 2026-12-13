import logging

from urllib.parse import urljoin, urlparse

from ..core.utility import get_cfg
from ..runtime.throttle import netElapsedMs
from ..runtime.ports import UtilService

cfg = get_cfg()
log = logging.getLogger(__name__)

def baselineForm(session, url, headers):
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

    except Exception:
        log.debug("baselineForm GET failed for %s", url, exc_info=True)
        return {"content": ""}

def getBaseline(session, baseUrl, headers):
    """
        Help path fuzzing with false positives
    """
    # Probe a missing page next to the URL being fuzzed rather than at the
    # site root, so the baseline request stays inside --scope.
    testPath = cfg["fuzz"]["baseline_404_path"].lstrip("/")
    parsed = urlparse(baseUrl)
    last = parsed.path.rsplit("/", 1)[-1]
    if parsed.path.endswith("/"):
        folder = parsed.path
    elif "." in last:                       # a file: probe next to it
        folder = parsed.path.rsplit("/", 1)[0] + "/"
    else:                                   # a directory-like path: probe inside it
        folder = (parsed.path or "") + "/"
    testUrl = urljoin(f"{parsed.scheme}://{parsed.netloc}{folder}", testPath)

    try:
        res = session.get(testUrl, headers=headers, timeout=cfg["http"]["timeout_get_seconds"], allow_redirects=cfg["http"]["redirects"]["baseline_get"])
        return {
            "status_code": res.status_code,
            "content": res.text
        }
    except Exception:
        log.debug("getBaseline request failed for %s", testUrl, exc_info=True)
        return {"content": ""}

def sqliBaseline( session, headers, endpoint, method, fields, util: "UtilService"):
    """
        Get baseline to compare if SQLi worked. Uses the same redirect policy
        and timeout as the fuzz requests it is compared with, so a normal
        post-redirect-get (302) is not mistaken for a SQLi difference.
    """
    try:
        if method == "POST":
            baseData = {f: "1" for f in fields}

            res = session.post(
                endpoint,
                data=baseData,
                headers=headers,
                timeout=cfg["http"]["timeout_post_seconds"],
                allow_redirects=cfg["http"]["redirects"]["fuzz_post"]
            )

            baseText, baseStatus = res.text or "", res.status_code

        else:
            res = session.get(
                endpoint,
                headers=headers,
                timeout=cfg["http"]["timeout_get_seconds"],
                allow_redirects=cfg["http"]["redirects"]["baseline_get"]
            )

            html = res.text or ""

            params = {f: "1" for f in fields}
            params = util.auto_submits(html, params)

            res = session.get(
                endpoint,
                params=params,
                headers=headers,
                timeout=cfg["http"]["timeout_get_seconds"],
                allow_redirects=cfg["http"]["redirects"]["fuzz_get"]
            )

            baseText, baseStatus = res.text or "", res.status_code

        return baseText, baseStatus

    except Exception:
        log.debug("sqliBaseline failed for %s %s", method, endpoint, exc_info=True)
        return "",0

def getBlindBaseline(session, headers, endpoint, method, fields, util: "UtilService", probes):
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

            baseData = {f: "1" for f in fields}
            baseData = util.auto_submits(html, baseData)

            for _ in range(max(1, int(probes))):
                res = session.post(
                    endpoint,
                    data=baseData,
                    headers=headers,
                    timeout=cfg["sqli"]["timeout_blind"],
                    allow_redirects=cfg["http"]["redirects"]["baseline_post"]
                )
                elapses.append(netElapsedMs(res))


        else:
            res = session.get(
                endpoint,
                headers=headers,
                timeout=cfg["sqli"]["timeout_blind"],
                allow_redirects=cfg["http"]["redirects"]["baseline_get"]
            )

            html = res.text or ""

            params = {f: "1" for f in fields}
            params = util.auto_submits(html, params)

            for _ in range(max(1, int(probes))):
                res = session.get(
                    endpoint,
                    params=params,
                    headers=headers,
                    timeout=cfg["sqli"]["timeout_blind"],
                    allow_redirects=cfg["http"]["redirects"]["baseline_get"]
                )
                elapses.append(netElapsedMs(res))

        if not elapses:
            return 0.0

        elapses.sort()
        mid = len(elapses) //2
        return elapses[mid] if len(elapses) %2 == 1 else (elapses[mid - 1] + elapses[mid]) /2.0

    except Exception:
        log.debug("getBlindBaseline failed for %s %s", method, endpoint, exc_info=True)
        return 0.0