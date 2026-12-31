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
    it is input handling, not SQL, and the finding drops to tentative. A status
    change also has to go away when the SQL is made false or broken, since a
    filter on quotes lets the control value through. A changed page is
    confirmed only when the same payload with a false condition gives a
    different page, also when both are made of the same characters. A real SQL
    error signature is never touched by this module.
"""
from __future__ import annotations

import logging
import random
import re
import string
from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING, Any

import requests

from ..runtime import runstate
from . import detection

if TYPE_CHECKING:
    from ..core.reporting import Finding

log = logging.getLogger(__name__)

# Marker set on a finding that still needs verifying: "server_error", "status_change" or "content_diff"
_PENDING = "_sqli_verify"
_OBSERVED = "_sqli_observed_status"

# 1=1, 2>3 or '1'='1
_COMPARISON = re.compile(r"(?<!\d)\d+(['\"]?)\s*[=<>]\s*(['\"]?)\d+(?!\d)")

# Payloads re-tested per parameter before a content difference is given up on
MAX_CONTENT_CHECKS = 6


def control_value(rng: random.Random | None = None) -> str:
    """A harmless value with nothing SQL can react to: letters only."""
    pick = rng or random
    return "fzctl" + "".join(pick.choice(string.ascii_lowercase) for _ in range(8))


def mark(finding: Finding, kind: str, observed_status: int | None = None) -> None:
    """Flag a finding as resting on a weak signal that run() must verify."""
    setattr(finding, _PENDING, kind)
    setattr(finding, _OBSERVED, observed_status)
    # A weak signal must not stop the thread before a stronger one is seen
    finding.bail = False


def clear(finding: Finding) -> None:
    """A stronger signal (SQL error text) was seen."""
    setattr(finding, _PENDING, None)


def pending(finding: Finding) -> str | None:
    return getattr(finding, _PENDING, None)


def _status(resp: requests.Response | None) -> int | None:
    if resp is None:
        return None
    return getattr(resp, "status_code", 0) or 0


def _as_int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _plain_value(value: Any) -> str:
    """The parameter's own value as text, or "1" when none was captured."""
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    return "1" if value is None or value == "" else str(value)


def verify_server_error(send: Callable[..., Any], base_status: int, base_value: Any = "1",
                        rng: random.Random | None = None) -> tuple[str, str]:
    """
        A payload produced a 5xx with no SQL error text. Returns
        (confidence, indicator). The checks are built on the parameter's own
        value: an app that knows no item 1 answers them all the same.
    """
    base_value = _plain_value(base_value)
    ctrl = _status(send(control_value(rng)))
    if ctrl is None:
        return "tentative", "server_error (unverified: control request failed)"

    if ctrl < 500:
        # A plain letters-only value is fine and only the SQL payloads 5xx. That
        # alone is not proof: a template, shell or XML layer chokes on quotes
        # too. Confirm with the quote-balance test: in SQL an unbalanced quote
        # breaks the query while a balanced (escaped) one does not, but a parser
        # that just rejects any quote errors on both.
        one = _status(send("%s'" % base_value))
        two = _status(send("%s''" % base_value))
        if one is not None and two is not None and one >= 500 and two < 500:
            return "firm", ("server_error (string context: an unbalanced quote errors, "
                            "a balanced one does not)")
        return "tentative", ("server_error (SQL payloads 5xx but a plain value returned "
                             "%d and no SQL-specific check confirmed it)" % ctrl)

    # The plain value crashes too. Either the input is parsed as a number (an
    # int() crash), or it is a numeric SQL context with errors hidden. Only SQL
    # evaluates arithmetic, so n+1-1 must behave exactly like n.
    n = _as_int(base_value)
    if n is not None:
        arith = _status(send("%d-1" % (n + 1)))
        # The baseline was taken with a "1", which can be another page
        plain = base_status if n == 1 else _status(send(base_value))
        if arith is not None and arith < 500 and arith == plain:
            return "firm", ("server_error (numeric context: '%d-1' was evaluated "
                            "like %d)" % (n + 1, n))

    return "tentative", ("server_error_not_sql (a plain non-SQL value also "
                         "returns %d: input validation, not SQL)" % ctrl)


def _unlike(a: requests.Response | None, b: requests.Response | None) -> bool:
    """Whether two responses differ by as much as a content hit has to."""
    if _status(a) != _status(b):
        return True
    one, two = getattr(a, "text", "") or "", getattr(b, "text", "") or ""
    return detection.detect_sqli_diff(one, two) or detection.detect_sqli_diff(two, one)


def _false_twin(payload: str) -> str | None:
    """
        The payload with its one always-true comparison made false (1=1 to
        1=2), or None when it has none to flip.
    """
    text = str(payload or "")
    if text.count("=") != 1:
        return None
    twin = re.sub(r"(?<!\d)1(['\"]?)=(['\"]?)1(?!\d)", r"1\1=\g<2>2", text)
    return twin if twin != text else None


def reworded(payload: str, truth: bool) -> str | None:
    """
        The payload with its comparison (1=1, 2>3, '1'='1) swapped for one that
        is true or false, but made of the same characters either way. Only SQL
        tells the two apart: a word search finds the same words in both, and a
        filter on the text blocks both. None when there is no comparison.
    """
    def swap(m: re.Match[str]) -> str:
        close, open_ = m.group(1), m.group(2)
        if close or open_:
            return f"1{close}<{open_}2" if truth else f"2{close}<{open_}1"
        return "5=7-2" if truth else "7=5-2"

    text, swapped = _COMPARISON.subn(swap, str(payload or ""), count=1)
    return text if swapped else None


def _broken(payload: str) -> str:
    """
        The payload with a syntax error added, so a database rejects it while
        a filter that looks for words or quotes still sees all of them.
    """
    text = str(payload or "")
    quote = re.search(r"['\"]", text)
    at = quote.end() if quote else 0
    return text[:at] + ")(" + text[at:]


def _verify_without_condition(send: Callable[..., Any], payload: str, hit: requests.Response,
                              plain: requests.Response, rng: random.Random | None = None) -> tuple[str, str]:
    """A payload with nothing to make false, such as a lone quote or a UNION."""
    broken = send(_broken(payload))
    if broken is not None and _unlike(hit, broken):
        return "firm", "detected_sql_content (neither a plain value nor broken SQL changes the page this way)"
    # With hidden errors the page changes because the query broke. A doubled
    # quote mends it, a filter on quotes blocks that too.
    value = control_value(rng)
    one, two = send(value + "'"), send(value + "''")
    if one is not None and two is not None and _unlike(one, two) and not _unlike(plain, two):
        return "firm", "detected_sql_content (an unbalanced quote changes the page, a balanced one does not)"
    return "tentative", ("content_change_not_sql (broken SQL gives the same page: "
                         "a filter or block page, not SQL)")


def _sql_moves(send: Callable[..., Any], payload: str, changed_status: int | None) -> bool:
    """
        Whether the payload gets this status for what it means to a database,
        not for the characters and words in it, which a filter reads too.
    """
    true, false = reworded(payload, True), reworded(payload, False)
    if true is not None and false is not None:
        return _status(send(true)) == changed_status and _status(send(false)) not in (None, changed_status)
    # Nothing to make false (a lone quote, a UNION): the same text in a query
    # that cannot run
    return _status(send(payload)) == changed_status and _status(send(_broken(payload))) not in (None, changed_status)


def verify_status_change(send: Callable[..., Any], base_status: int, changed_status: int | None,
                         payloads: Iterable[Any] = (), rng: random.Random | None = None) -> tuple[str, str]:
    """
        A payload changed the response status with no content difference.
        payloads are the ones that did. Returns (confidence, indicator).
    """
    value = control_value(rng)
    ctrl = _status(send(value))
    if ctrl is None:
        return "tentative", "status_change (unverified: control request failed)"
    if ctrl == changed_status:
        return "tentative", ("status_change_not_sql (a plain non-SQL value also "
                             "gets %s: input handling, not SQL)" % ctrl)
    if ctrl != base_status:
        return "tentative", ("status_change (unstable: baseline %s, payload %s, "
                             "plain value %s)" % (base_status, changed_status, ctrl))
    # The control is letters only, so a filter that redirects on a quote or a
    # keyword lets it through as well
    for payload in list(dict.fromkeys(p for p in payloads if p is not None))[:MAX_CONTENT_CHECKS]:
        if _sql_moves(send, str(payload), changed_status):
            return "firm", ("status_change (%s -> %s only when the SQL is valid and true; a plain "
                            "value kept %s)" % (base_status, changed_status, ctrl))
    # With hidden errors the status changes because the query broke. A doubled
    # quote mends it, a filter on quotes stops that too.
    if _status(send(value + "'")) == changed_status and _status(send(value + "''")) == base_status:
        return "firm", ("status_change (%s -> %s on an unbalanced quote, a balanced one kept %s)"
                        % (base_status, changed_status, base_status))
    return "tentative", ("status_change_not_sql (false or broken SQL gets %s too: "
                         "a filter on the input, not SQL)" % changed_status)


def verify_content_diff(send: Callable[..., Any], payload: str, rng: random.Random | None = None) -> tuple[str, str]:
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
    if twin is None:
        return _verify_without_condition(send, payload, hit, plain, rng)

    other = send(twin)
    if other is None:
        return "tentative", "content_change (unverified: control request failed)"
    if not _unlike(hit, other):
        return "tentative", ("content_change_not_sql (a false condition gives the same page: "
                             "a filter or block page, not SQL)")
    # 1=1 and 1=2 are also different words, and a filter may only know 1=1
    true, false = send(reworded(payload, True)), send(reworded(payload, False))
    if true is None or false is None:
        return "tentative", "content_change (unverified: control request failed)"
    if _unlike(true, false):
        return "confirmed", "detected_sql_content (a true and a false condition give different pages)"
    return "tentative", ("content_change_not_sql (a true and a false condition with the same "
                         "characters give the same page: a search or a filter, not SQL)")


_RANK = {"confirmed": 0, "firm": 1, "tentative": 2}


def _best_content_verdict(finding: Finding, send: Callable[..., Any], key: tuple | str, cache: dict[Any, Any],
                          rng: random.Random | None = None) -> tuple[str, str]:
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


def _verdict(finding: Finding, kind: str, send: Callable[..., Any], base_status: int, key: tuple | str,
             observed: int | None, cache: dict[Any, Any], rng: random.Random | None = None,
             base_value: Any = "1", payloads: Iterable[Any] = ()) -> tuple[str, str]:
    """
        (confidence, indicator) for one pending finding, cached per signal.
        payloads are all the ones that gave it, from other findings too.
    """
    if kind == "content_diff":
        return _best_content_verdict(finding, send, key, cache, rng)
    ck = (key, kind, observed)
    if ck not in cache:
        if kind == "server_error":
            cache[ck] = verify_server_error(send, base_status, base_value, rng=rng)
        else:
            cache[ck] = verify_status_change(send, base_status, observed, payloads, rng=rng)
    return cache[ck]


def verify_pending(findings: Iterable[Finding], make_send: Callable[..., tuple | None],
                   rng: random.Random | None = None) -> Iterable[Finding]:
    """
        Verify every finding flagged by mark(). make_send(finding) returns
        (send, base_status, key[, the parameter's own value]) or None;
        send(value) returns a response or None. Results are cached per (key, kind, observed status), so many
        hits on one parameter cost one set of control requests.
    """
    cache: dict = {}
    waiting = []
    # Some fuzzers report every payload as a finding of its own, and the first
    # one may not be the one that can prove it
    payloads: dict[Any, list[Any]] = {}
    for f in list(findings or []):
        kind = pending(f)
        if not kind:
            continue
        made = make_send(f)
        if not made:
            f.confidence, f.indicator = "tentative", "%s (unverified)" % kind
            clear(f)
            continue
        observed = getattr(f, _OBSERVED, None) or getattr(f, "status_code", None)
        same = payloads.setdefault((made[2], kind, observed), [])
        same += [f.payload, *(f.payload_samples or [])]
        waiting.append((f, kind, observed, made, same))

    for f, kind, observed, (send, base_status, key, *own), same in waiting:
        try:
            f.confidence, f.indicator = _verdict(f, kind, send, base_status, key, observed, cache, rng,
                                                 base_value=own[0] if own else "1", payloads=same)
        except Exception:
            # The finding is real enough to keep, only unproven
            log.debug("SQLi verification crashed", exc_info=True)
            runstate.problem("a SQLi finding could not be verified (see --log), so it is reported as tentative")
            f.confidence, f.indicator = "tentative", "%s (unverified)" % kind
        clear(f)
        log.debug("SQLi %s on %s param=%s -> %s", kind, f.url, f.param, f.confidence)
    return findings
