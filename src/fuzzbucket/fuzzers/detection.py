import logging
import re
from difflib import SequenceMatcher
from html import escape, unescape
from html.parser import HTMLParser
from typing import Any
from urllib.parse import unquote_plus

import requests

from ..core.utility import get_cfg

cfg = get_cfg()
log = logging.getLogger(__name__)

# What a slash after one of these starts is a regex, not a division
_BEFORE_REGEX = re.compile(r"(?:^|[(,=:\[!&|?{};+\-*%~^<>]|\b(?:return|typeof|case|in|of|delete|void|do|else))\s*$")
# ...and so is one after the brackets of these: if (a) /b/.test(c)
_CONTROL = re.compile(r"(?<![\w$.])(?:if|while|for|with)\s*$")
_REGEX = re.compile(r"/(?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+/")
_STRING = re.compile(r"""(['"])(?:\\(?:\r\n|[\s\S])|(?!\1)[^\\\r\n])*(\1)?""")
_COMMENT = re.compile(r"/\*[\s\S]*?(?:\*/|$)|(?://|<!--)[^\r\n]*")

# The canary assignment the tool's own payload makes when it runs
_CANARY = r"(?:^|[^a-z0-9_])(?:window\.)?(__xss_canary__)\s*[:=]\s*[\"']?\s*%s\s*[\"']?"

# SQLi detection config (error signatures, timing thresholds, boolean keyword
# lists) is read through get_cfg() at call time rather than snapshotted here at
# import. These keys are not CLI-overridable today, so a snapshot works, but
# the moment one became overridable the override would silently not apply.

def _template_text(script: str, i: int, templates: list[int]) -> tuple[int, bool]:
    """
        Where the next piece of a template literal's text ends, and whether the
        text goes on after it
    """
    if script[i] == "\\":
        return min(i + 2, len(script)), True
    if script.startswith("${", i):
        templates.append(0)
        return i + 2, False
    return i + 1, script[i] != "`"


def _enters_template(c: str, templates: list[int]) -> bool:
    """
        Whether the text of a template literal starts after this character: a
        backtick opens one, and the } that closes a ${ goes back to it
    """
    if templates and c == "{":
        templates[-1] += 1
    elif templates and c == "}":
        if templates[-1] == 0:
            templates.pop()
            return True
        templates[-1] -= 1
    return c == "`"


def _code_before(out: list[str], i: int) -> str:
    """The last bit of code before this place, enough to tell what comes next."""
    return "".join(out[max(0, i - 40):i])


def _note_bracket(c: str, out: list[str], i: int, control: list[bool]) -> None:
    """
        Keep count of the round brackets. control says for each open one whether
        it belongs to an if, while, for or with. The first entry is the last one
        that was closed.
    """
    if c == "(":
        control.append(bool(_CONTROL.search(_code_before(out, i))))
    elif c == ")" and len(control) > 1:
        control[0] = control.pop()


def _literal(script: str, i: int, out: list[str], control: list[bool]) -> re.Match[str] | None:
    """
        The match of the string, comment or regex that starts here, or None
    """
    if script[i] in "'\"":
        return _STRING.match(script, i)
    if script[i] not in "/<":
        return None
    m = _COMMENT.match(script, i)
    if m is None and script[i] == "/":
        before = _code_before(out, i)
        if _BEFORE_REGEX.search(before) or (control[0] and before.rstrip().endswith(")")):
            m = _REGEX.match(script, i)
    return m


def js_code(script: str) -> str:
    """
        The script with everything that is not code (strings, comments, the
        text of template literals, regexes) blanked out, at its old length. Read
        once from left to right, as a browser does: a // inside a string is no
        comment, and a quote inside a comment opens no string.
    """
    out = list(script)

    def blank(start: int, end: int) -> None:
        out[start:end] = " " * (end - start)

    i, in_template = 0, False
    templates: list[int] = []       # one brace count per ${ that is open
    control = [False]               # see _note_bracket
    while i < len(script):
        if in_template:
            end, in_template = _template_text(script, i, templates)
            blank(i, end)
            i = end
            continue

        m = _literal(script, i, out, control)
        if m and m.re is _STRING and not m.group(2):
            # A line break in a string is a syntax error, so none of it runs
            blank(0, len(script))
            break
        if m:
            blank(m.start(), m.end())
            i = max(m.end(), i + 1)
            continue

        _note_bracket(script[i], out, i, control)
        in_template = _enters_template(script[i], templates)
        if in_template:
            blank(i, i + 1)
        i += 1
    return "".join(out)


class _Page(HTMLParser):
    """
        What runs on a page: its scripts, and the attributes that hold script
        (an on* handler, or a javascript: link). Read tag by tag as a browser
        does, so an escaped tag shown as text, a script in a comment or a text
        box, or the token in the attribute next to a handler, is not taken for
        one.
    """
    # The browser shows what is inside these as text
    TEXT_ONLY = ("textarea", "title")
    # Loading one of these runs a javascript: address, an <img> ignores it
    FRAMES = ("iframe", "frame", "embed")
    JS_TYPES = ("", "module", "text/javascript", "application/javascript", "text/ecmascript",
                "application/ecmascript", "application/x-javascript", "text/jscript", "text/livescript")

    def __init__(self, token: str) -> None:
        super().__init__(convert_charrefs=True)
        self.token = token
        self.live_attribute = False
        self.scripts: list[str] = []
        self.inside: str | None = None
        self.script: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.inside:
            return
        for name, value in attrs:
            does = (value or "").strip().lower()
            runs = (name.startswith("on") and len(name) > 2) or (does.startswith("javascript:") and (
                name in ("href", "xlink:href") or (name == "src" and tag in self.FRAMES)))
            if runs and self.token in does and self._handler_runs(does):
                self.live_attribute = True
        if tag in self.TEXT_ONLY:
            self.inside = tag
        elif tag == "script":
            kind = next((v or "" for k, v in attrs if k == "type"), "").split(";")[0].strip().lower()
            self.script = [] if kind in self.JS_TYPES else None

    def _handler_runs(self, value: str) -> bool:
        """
            False for a payload the page put, escaped, in a string of its own
            handler. One that is the handler got a tag of its own on the page,
            and counts even when the page broke its quotes.
        """
        value = value.removeprefix("javascript:")
        return ("__xss_canary__" not in value or _runs_token(value, self.token)
                or re.match(r"[\\\"'\s]*(?:window\.)?__xss_canary__", value) is not None)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # <title/> still opens the element in HTML
        self.handle_starttag(tag, attrs)

    def handle_data(self, data: str) -> None:
        if self.script is not None:
            self.script.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == self.inside:
            self.inside = None
        elif tag == "script" and self.script is not None:
            self.scripts.append("".join(self.script))
            self.script = None


def _runs_token(script: str, token: str) -> bool:
    """Whether the token is code in this script, or the canary is set to it."""
    low = script.lower()
    if token not in low:
        return False
    # Lowering can change the length of a few letters, and with it every offset
    code = js_code(low if len(low) != len(script) else script).lower()
    if token in code:
        return True
    return any(code[m.start(1):m.end(1)] == m.group(1)
               for m in re.finditer(_CANARY % re.escape(token), low))


def detect_xss(body: str | None, token: str | None) -> tuple[bool, str | None]:
    """
        If token appears then it's worked
    """
    raw = body or ""
    token = (token or "").lower()

    # Token needs to appear in executable
    if not any(token in text.lower() for text in (raw, unescape(raw), unquote_plus(raw))):
        return False, None

    page = _Page(token)
    page.feed(raw)
    if any(_runs_token(script, token) for script in page.scripts):
        log.debug("XSS detected: script_ctx (token=%s)", token)
        return True, "script_ctx"
    if page.live_attribute:
        log.debug("XSS detected: attr_ctx (token=%s)", token)
        return True, "attr_ctx"

    return False, None


def detect_sql_error(body: str | None, baseline: str | None = None) -> tuple[bool, str | None]:
    """
        Detects SQL errors which highlights potential vulnerabilities. One that
        the baseline shows too was not caused by the payload, so it is passed
        over for the next.
    """
    lower, always = (body or "").lower(), (baseline or "").lower()

    for err in get_cfg()["sqli"]["error_signatures"]:
        if err in lower and err not in always:
            log.debug("SQL error signature matched: %s", err)
            return True, err

    return False, None

def detect_sqli_blind(base_ms: float, test_ms: float, threshold_ms: float | None = None) -> bool:
    """
        Whether a response took so much longer than its baseline that the delay
        may have worked. Only a first look: a page that is slow by itself does
        this too, so the fuzzer confirms it with other delays.
    """
    if threshold_ms is None:
        threshold_ms = get_cfg()["sqli"]["timing_threshold_ms"]
    ok = (test_ms - base_ms) >= threshold_ms
    if ok:
        log.debug("SQLi blind: base=%.1fms test=%.1fms thr=%dms", base_ms, test_ms, threshold_ms)
    return ok

def detect_sqli_diff(base_html: str | None, html: str | None, payload: str | None = None) -> bool:
    """
        Whether a page gained rows, or changed size, against its baseline
    """
    b = (base_html or "").lower()
    h = (html or "").lower()

    # A reflected (escaped) payload makes the page bigger by its own text. That
    # must not trip the size signal below, but a reflected payload does not add
    # table rows or <pre> blocks, so the structural signals are still trusted
    # when it is reflected. Blanket-dropping every content signal on reflection
    # hid a real SQLi whose page both echoed the payload and returned rows.
    esc = escape(str(payload or ""), quote=True).lower()
    reflected = bool(esc) and (esc in h or esc in b)

    pre_b, pre_h = b.count("<pre"), h.count("<pre")
    tr_b, tr_h = b.count("<tr"), h.count("<tr")
    td_b, td_h = b.count("<td"), h.count("<td")

    if (pre_h - pre_b) >= 2:
        log.debug("SQLi content: <pre> block count increased")
        return True
    if (tr_h - tr_b) >= 2 and (td_h - td_b) >= 2:
        log.debug("SQLi content: table row/col count increased")
        return True

    if reflected:
        return False

    # Size change on its own is a weak signal. Require both an absolute floor
    # and a meaningful change relative to the baseline, so a large dynamic page
    # drifting by a couple hundred bytes does not read as SQLi.
    delta = abs(len(h) - len(b))
    floor = int(cfg["sqli"]["confirm_min_size_delta"])
    ratio = float(cfg["sqli"].get("confirm_min_size_ratio", 0.3))
    rel_delta = delta / max(1, len(b))
    if delta >= floor and rel_delta >= ratio:
        log.debug("SQLi content: size delta %d (%.0f%% of baseline) >= thresholds", delta, rel_delta * 100)
        return True

    return False

def _shows(content: str, indicator: str) -> bool:
    """
        Whether a page has an indicator as a word of its own. An edge that is a
        letter or a digit needs a boundary, so "bin:x" is not found in
        "robin:xi"; one that is not ("[fonts]") has none to look for.
    """
    ind = indicator.lower()
    left = r"(?<![0-9A-Za-z])" if ind[:1].isalnum() else ""
    right = r"(?![0-9A-Za-z])" if ind[-1:].isalnum() else ""
    return re.search(left + re.escape(ind) + right, content) is not None

def detect_path_traversal(response: requests.Response, baseline: dict[str, Any] | None = None, similarity_skip_threshold: float | None = None) -> tuple[str, Any]:
    """
        Detect success based on response. "vulnerable" needs the contents of a
        known file; an error text that only shows the path reached a file call,
        or one line that other pages can have too, is "suspicious". What the
        baseline page shows as well (it always prints a stack trace) is neither.
    """
    if similarity_skip_threshold is None:
        similarity_skip_threshold = cfg["fuzz"]["similarity_skip_threshold"]
    content = response.text.lower()
    status = response.status_code
    baseline_low = ((baseline or {}).get("content", "") or "").lower()

    def new(kind: str) -> list[str]:
        """The indicators of a kind the page shows now and its baseline did not"""
        return [i for i in cfg["path_traversal"].get(kind) or [] if _shows(content, i) and i.lower() not in baseline_low]

    strong, weak = new("indicators"), new("weak_indicators")
    if strong or len(weak) > 1:
        log.debug("Path traversal indicators matched: %s", strong or weak)
        return "vulnerable", strong[0] if strong else ", ".join(weak[:2])
    leads = weak + new("error_indicators")
    if leads:
        log.debug("Path traversal lead: %s", leads)
        return "suspicious", leads[0]

    # if status is 200 baseline check
    if status == 200:
        if baseline:

            baseline_t = baseline.get("content", "")
            baseline_s = baseline.get("status_code")
            similarity = SequenceMatcher(None, baseline_t, response.text or "").quick_ratio()

            # Skip if similar to baseline
            if status == baseline_s and similarity >= similarity_skip_threshold:
                log.debug("Path traversal skipped by similarity: %.3f", similarity)
                return "skip_similar", similarity

            log.debug("Path traversal interesting (status=%s, similarity=%.3f)", status, similarity if baseline else -1.0)
            # If not mark interesting
            return "interesting_200", similarity
        return "interesting", None
    return "none", None
