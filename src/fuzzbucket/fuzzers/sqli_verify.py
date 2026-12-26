"""
    Second opinion for the SQLi signals that are not a SQL error:

    - a 5xx response with no SQL error text in it,
    - a status change (e.g. 200 -> 302) with no content difference, and
    - a page that changed size or grew a table.

    All of them also happen on apps that simply reject bad input: an int() parse
    that crashes on anything non-numeric, a redirect chosen by a loosely parsed
    number, or a "no such item" page. So before one is reported, the same
    parameter is sent a control value that contains no SQL at all (letters only:
    no quote, digit, space or keyword). If the control gets the same reaction,
    it is input handling, not SQL, and the finding drops to tentative. If only
    the SQL payloads trigger it, it stays firm. A changed page is confirmed only
    when the same payload with a false condition gives a different page. A real
    SQL error signature is never touched by this module.
"""

import logging
import random
import re
import string

from . import detection

log = logging.getLogger(__name__)

# Marker set on a finding that still needs verifying: "server_error", "status_change" or "content_diff"
_PENDING = "_sqli_verify"
_OBSERVED = "_sqli_observed_status"

# Payloads re-tested per parameter before a content difference is given up on
MAX_CONTENT_CHECKS = 6


def control_value(rng=None):
    """A harmless value with nothing SQL can react to: letters only."""
    rng = rng or random
    return "fzctl" + "".join(rng.choice(string.ascii_lowercase) for _ in range(8))


def mark(finding, kind, observed_status=None):
    """Flag a finding as resting on a weak signal that run() must verify."""
    setattr(finding, _PENDING, kind)
    setattr(finding, _OBSERVED, observed_status)
    # A weak signal must not stop the thread before a stronger one is seen
    finding.bail = False


def clear(finding):
    """A stronger signal (SQL error text) was seen."""
    setattr(finding, _PENDING, None)


def pending(finding):
    return getattr(finding, _PENDING, None)


def _status(resp):
    if resp is None:
        return None
    return getattr(resp, "status_code", 0) or 0


def _as_int(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def verify_server_error(send, base_status, base_value="1", rng=None):
    """
        A payload produced a 5xx with no SQL error text. Returns
        (confidence, indicator).
    """
    ctrl = _status(send(control_value(rng)))
    if ctrl is None:
        return "tentative", "server_error (unverified: control request failed)"
    if ctrl < 500:
        return "firm", ("server_error (SQL payloads cause a 5xx; a plain non-SQL "
                        "value returned %d)" % ctrl)

    # The plain value crashes too. Either the input is parsed as a number (an
    # int() crash), or it is a numeric SQL context with errors hidden. Only SQL
    # evaluates arithmetic, so n+1-1 must behave exactly like n.
    n = _as_int(base_value)
    if n is not None:
        arith = _status(send("%d-1" % (n + 1)))
        if arith is not None and arith < 500 and arith == base_status:
            return "firm", ("server_error (numeric context: '%d-1' was evaluated "
                            "like %d)" % (n + 1, n))

    return "tentative", ("server_error_not_sql (a plain non-SQL value also "
                         "returns %d: input validation, not SQL)" % ctrl)


def verify_status_change(send, base_status, changed_status, rng=None):
    """
        A payload changed the response status with no content difference.
        Returns (confidence, indicator).
    """
    ctrl = _status(send(control_value(rng)))
    if ctrl is None:
        return "tentative", "status_change (unverified: control request failed)"
    if ctrl == changed_status:
        return "tentative", ("status_change_not_sql (a plain non-SQL value also "
                             "gets %s: input handling, not SQL)" % ctrl)
    if ctrl == base_status:
        return "firm", ("status_change (%s -> %s only for SQL payloads; a plain "
                        "value kept %s)" % (base_status, changed_status, ctrl))
    return "tentative", ("status_change (unstable: baseline %s, payload %s, "
                         "plain value %s)" % (base_status, changed_status, ctrl))


def _unlike(a, b):
    """Whether two responses differ by as much as a content hit has to."""
    if _status(a) != _status(b):
        return True
    one, two = getattr(a, "text", "") or "", getattr(b, "text", "") or ""
    return detection.detect_sqli_diff(one, two) or detection.detect_sqli_diff(two, one)


def _false_twin(payload):
    """
        The payload with its one always-true comparison made false (1=1 to
        1=2), or None when it has none to flip.
    """
    text = str(payload or "")
    if text.count("=") != 1:
        return None
    twin = re.sub(r"(?<!\d)1(['\"]?)=(['\"]?)1(?!\d)", r"1\1=\g<2>2", text)
    return twin if twin != text else None


def verify_content_diff(send, payload, rng=None):
    """
        A payload changed the page itself. Returns (confidence, indicator).
    """
    hit = send(payload)
    plain, again = send(control_value(rng)), send(control_value(rng))
    if hit is None or plain is None or again is None:
        return "tentative", "content_change (unverified: control request failed)"
    if _unlike(plain, again):
        return "tentative", "content_change (unstable: the page changes on its own)"
    if not _unlike(plain, hit):
        return "tentative", ("content_change_not_sql (a plain non-SQL value gives the "
                             "same page: input handling, not SQL)")
    twin = _false_twin(payload)
    other = send(twin) if twin else None
    if other is None:
        return "firm", "detected_sql_content (a plain value does not change the page this way)"
    if _unlike(hit, other):
        return "confirmed", "detected_sql_content (a true and a false condition give different pages)"
    return "tentative", ("content_change_not_sql (a false condition gives the same page: "
                         "a filter or block page, not SQL)")


_RANK = {"confirmed": 0, "firm": 1, "tentative": 2}


def _best_content_verdict(finding, send, key, cache, rng=None):
    """
        Try the finding's payloads until one holds up. A parameter costs at
        most MAX_CONTENT_CHECKS payloads, however many hits it had.
    """
    tried = cache.setdefault((key, "content_diff"), {})
    for payload in dict.fromkeys([finding.payload, *(finding.payload_samples or [])]):
        best = min(tried.values(), key=lambda v: _RANK[v[0]], default=None)
        if (best and best[0] != "tentative") or len(tried) >= MAX_CONTENT_CHECKS:
            break
        if payload is not None and payload not in tried:
            tried[payload] = verify_content_diff(send, payload, rng)
            if tried[payload][0] != "tentative" and payload != finding.payload:
                # Report the payload that held up, with its own request
                from ..core.report import build_evidence
                finding.payload = payload
                finding.evidence = build_evidence(send(payload))
    return min(tried.values(), key=lambda v: _RANK[v[0]], default=("tentative", "content_change (unverified)"))


def verify_pending(findings, make_send, rng=None):
    """
        Verify every finding flagged by mark(). make_send(finding) returns
        (send, base_status, key) or None; send(value) returns a response or
        None. Results are cached per (key, kind, observed status), so many
        hits on one parameter cost one set of control requests.
    """
    cache = {}
    for f in list(findings or []):
        kind = pending(f)
        if not kind:
            continue
        made = None
        try:
            made = make_send(f)
        except Exception:
            log.debug("make_send failed for %s", getattr(f, "url", ""), exc_info=True)
        if not made:
            f.confidence, f.indicator = "tentative", "%s (unverified)" % kind
            clear(f)
            continue
        send, base_status, key = made
        observed = getattr(f, _OBSERVED, None) or getattr(f, "status_code", None)
        ck = (key, kind, observed)
        if kind == "content_diff":
            try:
                f.confidence, f.indicator = _best_content_verdict(f, send, key, cache, rng)
            except Exception:
                log.debug("SQLi verification crashed", exc_info=True)
                f.confidence, f.indicator = "tentative", "%s (unverified)" % kind
            clear(f)
            continue
        if ck not in cache:
            try:
                if kind == "server_error":
                    cache[ck] = verify_server_error(send, base_status, rng=rng)
                else:
                    cache[ck] = verify_status_change(send, base_status, observed, rng=rng)
            except Exception:
                log.debug("SQLi verification crashed", exc_info=True)
                cache[ck] = ("tentative", "%s (unverified)" % kind)
        f.confidence, f.indicator = cache[ck]
        clear(f)
        log.debug("SQLi %s on %s param=%s -> %s", kind, f.url, f.param, f.confidence)
    return findings
