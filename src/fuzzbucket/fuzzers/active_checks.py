"""
    Active injection checks that prove themselves rather than pattern-match:
    command injection, server-side template injection (SSTI), open redirect and
    CRLF/header injection.

    Each detector drives an `InjectionPoint` (a thing that can set one value and
    send the request) and only reports when the server gives back proof the
    payload actually executed, redirected or split a header. That keeps these
    noisy classes at a confirmed/firm confidence instead of guesswork.
"""
import logging
import random
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

import requests

from ..core import confirm
from ..core.report import build_evidence
from ..core.reporting import Finding
from ..runtime import engine, runstate
from ..runtime.throttle import net_elapsed_ms

log = logging.getLogger(__name__)


@dataclass
class InjectionPoint:
    """
        One place a value can be injected. `send(value, allow_redirects=True,
        timeout=None)` returns a response-like object (or None on a transport error). `param`
        labels the point for reporting; `method`/`url` describe the request and
        `value` is what the parameter held before, None when that is unknown.
    """
    send: Callable[..., Any]
    param: str
    method: str = "GET"
    url: str = ""
    value: Any = None


def _body(resp: requests.Response | None) -> str:
    if resp is None:
        return ""
    return getattr(resp, "text", "") or ""


def _page_key(point: InjectionPoint, resp: requests.Response | None) -> str:
    url = point.url or getattr(resp, "url", "") or ""
    return url.split("?", 1)[0].split("#", 1)[0]


def _finding(ftype: str, point: InjectionPoint, payload: str, indicator: str, resp: requests.Response,
             confidence: str, extra: dict[str, Any] | None = None) -> Finding:
    f = Finding(
        type=ftype,
        url=_page_key(point, resp),
        method=point.method,
        param=point.param,
        payload=payload,
        indicator=indicator,
        status_code=getattr(resp, "status_code", None),
        count=1,
        payload_samples=[payload],
        response_snippet=_body(resp)[:200],
        confidence=confidence,
    )
    ev = build_evidence(resp)
    if extra:
        ev = {**(ev or {}), **extra}
    f.evidence = ev
    f.bail = True
    return f


# --- command injection -----------------------------------------------------

def detect_cmdi(point: InjectionPoint, baseline_text: str = "", rng: random.Random | None = None) -> Finding | None:
    """
        Echo/arithmetic proof of OS command injection. We ask the shell to print
        a unique marker wrapped around the result of an arithmetic expansion; if
        the computed number comes back between the markers the command ran (a
        plain reflection would echo the literal `$((a*b))` instead).
    """
    pick = rng or random
    marker = "Fz" + uuid4().hex[:8]
    a, b = pick.randint(21, 99), pick.randint(21, 99)
    product = a * b
    cmd = "echo %s$((%d*%d))%s" % (marker, a, b, marker)
    proof = "%s%d%s" % (marker, product, marker)

    wrappers = [
        ";%s" % cmd,
        "| %s" % cmd,
        "|| %s" % cmd,
        "&& %s" % cmd,
        "\n%s" % cmd,
        "`%s`" % cmd,
        "$(%s)" % cmd,
        "';%s;'" % cmd,
        '";%s;"' % cmd,
    ]
    for w in wrappers:
        resp = point.send(w)
        if resp is None:
            continue
        body = _body(resp)
        if proof in body and proof not in baseline_text:
            return _finding("cmdi", point, w, "command_output_reflected", resp,
                            "confirmed", extra={"proof": proof})
    return None


def detect_cmdi_time(point: InjectionPoint, delay_s: float = 5, rng: random.Random | None = None) -> Finding | None:
    """
        Blind command injection via timing, confirmed by linear scaling: the
        server must sleep ~delay on one probe, ~2x on the next, and not at all
        when the same command is told to sleep 0. Pure maths lives in
        core.confirm; here we just drive the requests and measure.
    """
    # Baseline (no injected sleep).
    base = point.send("1")
    if base is None:
        return None
    base_ms = net_elapsed_ms(base)
    # The usual timeout is about as long as one sleep
    patience = base_ms / 1000.0 + 2 * delay_s + 10

    seps = ("; sleep %d", "| sleep %d", "&& sleep %d", "$(sleep %d)", "`sleep %d`")
    for tmpl in seps:
        p1 = tmpl % delay_s
        r1 = point.send(p1, timeout=patience)
        if r1 is None:
            continue
        d1 = net_elapsed_ms(r1)
        # Only pay for the other probes if the first one looks delayed.
        if d1 - base_ms < 0.6 * delay_s * 1000.0:
            continue
        # A server that is busy just now is as slow without the sleep
        r0 = point.send(tmpl % 0, timeout=patience)
        p2 = tmpl % (delay_s * 2)
        r2 = point.send(p2, timeout=patience)
        if r0 is None or r2 is None:
            continue
        none_ms, d2 = max(base_ms, net_elapsed_ms(r0)), net_elapsed_ms(r2)
        if confirm.time_scales_linearly(none_ms, d1, delay_s, d2, delay_s * 2):
            return _finding("cmdi_time", point, p2, "command_timing_scaled", r2,
                            "confirmed",
                            extra={"base_ms": round(none_ms, 1),
                                   "delay_ms": round(d1, 1),
                                   "double_ms": round(d2, 1)})
    return None


# --- server-side template injection ----------------------------------------

_SSTI_ENGINES = (
    ("Jinja2/Twig", "{{%d*%d}}"),
    ("Mako/Freemarker/JSP-EL", "${%d*%d}"),
    ("ERB", "<%%= %d*%d %%>"),
    ("Smarty", "{%d*%d}"),
    ("Razor", "@(%d*%d)"),
)


def detect_ssti(point: InjectionPoint, baseline_text: str = "", rng: random.Random | None = None) -> Finding | None:
    """
        Prove template evaluation with an arithmetic marker. We send
        PREFIX<expr>PREFIX; an engine that evaluates the expression returns
        PREFIX<product>PREFIX, while plain reflection returns the literal expr.
    """
    pick = rng or random
    a, b = pick.randint(100, 999), pick.randint(100, 999)
    product = a * b
    pref = "Fz" + uuid4().hex[:6]
    hit = "%s%d%s" % (pref, product, pref)

    for family, tmpl in _SSTI_ENGINES:
        expr = tmpl % (a, b)
        value = "%s%s%s" % (pref, expr, pref)
        resp = point.send(value)
        if resp is None:
            continue
        body = _body(resp)
        if hit in body and hit not in baseline_text:
            return _finding("ssti", point, value, "template_eval (%s)" % family,
                            resp, "confirmed", extra={"engine": family, "proof": hit})
    return None


# --- open redirect ----------------------------------------------------------

_REDIRECT_SENTINEL = "fuzzbucket-redirect.example"


# A meta refresh or a JavaScript navigation whose own target is the sentinel.
# The value merely being on a page that also has a window.location is not one.
_TO_SENTINEL = r"(?:https?:)?\\?/\\?/" + re.escape(_REDIRECT_SENTINEL)
_BODY_REDIRECT = re.compile(
    r"<meta\b(?=[^>]*http-equiv\s*=\s*['\"]?refresh)[^>]*url\s*=\s*['\"]?\s*" + _TO_SENTINEL
    + r"|\blocation(?:\.href)?\s*=\s*['\"`]" + _TO_SENTINEL
    + r"|\blocation\.(?:replace|assign)\(\s*['\"`]" + _TO_SENTINEL, re.I)


def _redirect_host(location: str, page: str) -> str:
    """
        The host a browser on this page would go to, "" for the page's own
    """
    if not location:
        return ""
    loc = location.strip()
    scheme = urlparse(page).scheme.lower()
    # Protocol-relative //host/... and https:/host handled by normalising to
    # something urlparse can read.
    if loc.startswith("//"):
        parsed = urlparse("http:" + loc)
    elif one_slash := re.match(r"(?i)(https?):/[^/]", loc):
        # Under the page's own scheme a browser reads one slash as a path
        if one_slash[1].lower() == scheme:
            return ""
        parsed = urlparse(loc.replace(":/", "://", 1))
    else:
        parsed = urlparse(loc)
    return (parsed.netloc or "").lower()


def detect_open_redirect(point: InjectionPoint, rng: random.Random | None = None) -> Finding | None:
    """
        Inject an off-site URL and, without following it, confirm the server
        hands back a 3xx Location (confirmed) or a meta/JS redirect (firm) that
        points at our unique sentinel host.
    """
    rand = uuid4().hex[:8]
    targets = [
        "https://%s/%s" % (_REDIRECT_SENTINEL, rand),
        "//%s/%s" % (_REDIRECT_SENTINEL, rand),
        "https:/%s/%s" % (_REDIRECT_SENTINEL, rand),
        "https://%s%%2f%s" % (_REDIRECT_SENTINEL, rand),
    ]
    for t in targets:
        resp = point.send(t, allow_redirects=False)
        if resp is None:
            continue
        status = getattr(resp, "status_code", 0) or 0
        headers = getattr(resp, "headers", {}) or {}
        loc = headers.get("Location") or headers.get("location") or ""
        page = getattr(resp, "url", None) or point.url
        if loc and 300 <= status < 400 and _REDIRECT_SENTINEL in _redirect_host(loc, page):
            return _finding("open_redirect", point, t,
                            "location_header -> %s" % loc[:120], resp, "confirmed",
                            extra={"location": loc, "status": status})
        # Body-based redirect (meta refresh / JS assignment) is weaker.
        body = _body(resp)
        if body and _BODY_REDIRECT.search(body):
            return _finding("open_redirect", point, t, "body_redirect", resp,
                            "firm", extra={"sentinel": _REDIRECT_SENTINEL})
    return None


# --- CRLF / header injection ------------------------------------------------

_CRLF_HEADER = "X-Fuzzbucket-Crlf"


def detect_crlf(point: InjectionPoint, rng: random.Random | None = None) -> Finding | None:
    """
        Try to split the response headers: inject CR/LF followed by a marker
        header and confirm that header comes back in the response (proof the
        value broke out of its header line).
    """
    token = "Fz" + uuid4().hex[:8]
    hdr = _CRLF_HEADER
    injections = [
        "%%0d%%0a%s: %s" % (hdr, token),
        "%%0a%s: %s" % (hdr, token),
        "\r\n%s: %s" % (hdr, token),
        # Unicode-encoded CR/LF that some stacks fold back to real CR/LF.
        "%%E5%%98%%8A%%E5%%98%%8D%s: %s" % (hdr, token),
        "x%%0d%%0a%s:%s" % (hdr, token),
        # Raw characters: when the point sends through a query/JSON value the
        # transport percent-encodes these for us, so a pre-encoded %0d%0a would
        # arrive double-encoded and never decode. The real U+560A/U+560D pair is
        # the well-known overlong-UTF-8 trick for stacks that fold it to CR/LF.
        "嘊嘍%s: %s" % (hdr, token),
    ]
    for inj in injections:
        resp = point.send(inj, allow_redirects=False)
        if resp is None:
            continue
        headers = getattr(resp, "headers", {}) or {}
        val = headers.get(hdr) or headers.get(hdr.lower()) or ""
        if val and token in val:
            return _finding("crlf", point, inj, "response_header_split", resp,
                            "confirmed", extra={"injected_header": hdr, "token": token})
    return None


# --- registry ---------------------------------------------------------------

# check token -> (detector, needs_baseline_text)
DETECTORS: dict[str, tuple[Callable, bool]] = {
    "cmdi": (detect_cmdi, True),
    "ssti": (detect_ssti, True),
    "redirect": (detect_open_redirect, False),
    "crlf": (detect_crlf, False),
}


def still_to_do(point: InjectionPoint, selected: Iterable[str]) -> set[str]:
    """
        The selected checks an earlier --resume run has not finished here
    """
    resume = engine.current().resume
    return {name for name in selected if not (resume and resume.is_done(resume.point_key(point, name)))}


def run_point(point: InjectionPoint, selected: Iterable[str], baseline_text: str = "", cmdi_time: bool = False,
              cmdi_delay: float = 5) -> list[Finding]:
    """
        Run the selected detectors against one injection point and return the
        findings (one per class that fired).
    """
    out = []
    resume = engine.current().resume
    send, lost = point.send, []

    def watched(value: str, **kwargs: Any) -> Any:
        resp = send(value, **kwargs)
        if resp is None:
            lost.append(value)
        return resp

    point.send = watched
    for name in ("cmdi", "ssti", "redirect", "crlf"):
        if name not in selected:
            continue
        detector, needs_base = DETECTORS[name]
        lost.clear()
        try:
            res = detector(point, baseline_text) if needs_base else detector(point)
            if res is None and name == "cmdi" and cmdi_time:
                res = detect_cmdi_time(point, delay_s=cmdi_delay)
        except Exception:
            # One broken detector must not cost the others
            log.debug("Active check %s crashed on %s", name, point.param, exc_info=True)
            runstate.problem(f"the {name} check crashed on one parameter (see --log), so it was not fully tested")
            res = None
            lost.append(name)
        if res is not None:
            out.append(res)
        # Only a check that got every answer is done for a resumed run
        if resume and not lost:
            resume.mark(resume.point_key(point, name))
    point.send = send
    return out
