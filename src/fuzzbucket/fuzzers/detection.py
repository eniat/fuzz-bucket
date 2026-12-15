import logging
import re
from difflib import SequenceMatcher
from html import escape, unescape
from urllib.parse import unquote_plus

from ..core.utility import get_cfg

cfg = get_cfg()
log = logging.getLogger(__name__)

# Regex templates for XSS injections
JS_STRINGS   = re.compile(r"""(['"])(?:\\.|(?!\1).)*\1""", re.S)
JS_LINECOM   = re.compile(r"//[^\n\r]*")
JS_BLOCKCOM  = re.compile(r"/\*.*?\*/", re.S)
SCRIPT_BLOCK = re.compile(r"<script[^>]*>(.*?)</script>", re.I | re.S)

# SQLi detection config (error signatures, timing thresholds, boolean keyword
# lists) is read through get_cfg() at call time rather than snapshotted here at
# import. These keys are not CLI-overridable today, so a snapshot works, but
# the moment one became overridable the override would silently not apply.

def detect_xss(body, token):
    """
        If token appears then it's worked
    """
    raw = body or ""
    raw_low = raw.lower()
    token = (token or "").lower()
    lower_body_q = unquote_plus(raw).lower()
    lower_body_u = unescape(raw).lower()

    # Token needs to appear in executable
    if token not in raw_low and token not in lower_body_u and token not in lower_body_q:
        return False, None

    # Check raw non escaped block
    blocks = SCRIPT_BLOCK.findall(raw)
    if blocks:
        for blk in blocks:
            cleaned = JS_BLOCKCOM.sub("", blk)
            cleaned = JS_LINECOM.sub("", cleaned)
            cleaned = JS_STRINGS.sub("", cleaned)
            if token in cleaned.lower():
                log.debug("XSS detected: script_ctx (token=%s) [RAW script block]", token)
                return True, "script_ctx"

        # Checks if canary is inside JS String
        canary_js = re.compile(r'(?:^|[^a-z0-9_])(?:window\.)?__xss_canary__\s*[:=]\s*["\']?\s*' + re.escape(token) + r'\s*["\']?',re.I)
        for blk in blocks:
            if canary_js.search(blk.lower()):
                log.debug("XSS detected: script_ctx (token=%s) [RAW canary in script]", token)
                return True, "script_ctx"

    attr_tpl = cfg["xss"]["regex"]["attr"]
    jsurl_tpl = cfg["xss"]["regex"]["jsurl"]

    attr_re = re.compile(attr_tpl.format(token=re.escape(token)), re.I | re.S)
    jsurl_re = re.compile(jsurl_tpl.format(token=re.escape(token)), re.I | re.S)
    # Check if xss is in dangerous contexts
    if attr_re.search(raw_low) or jsurl_re.search(raw_low):
        log.debug("XSS detected: attr_ctx (token=%s) [RAW attribute/jsurl]", token)
        return True, "attr_ctx"

    return False, None


def detect_sql_error(body):
    """
        Detects SQL errors which highlights potential vulnerabilities
    """
    lower = (body or "").lower()

    for err in get_cfg()["sqli"]["error_signatures"]:
        if err in lower:
            log.debug("SQL error signature matched: %s", err)
            return True, err

    return False, None

def detect_sqli_blind(base_ms, test_ms, threshold_ms=None, factor=None):
    """
        Detects SQLi blind by checking timing difference
    """
    if threshold_ms is None:
        threshold_ms = get_cfg()["sqli"]["timing_threshold_ms"]
    if factor is None:
        factor = get_cfg()["sqli"]["blind_timing_factor"]
    ok = (test_ms >= base_ms * factor) and ((test_ms - base_ms) >= threshold_ms)
    if ok:
        log.debug("SQLi blind: base=%.1fms test=%.1fms factor=%.2f thr=%dms", base_ms, test_ms, factor, threshold_ms)
    return ok

def detect_sqli_diff(base_html, html, is_not_sqli_blind=True, true= None, false=None, payload=None):
    """
        Detect SQLi content by comparing the basehtml with the html after and assessing differences/
        Detect blind SQLi by checking two word lists
    """
    b = (base_html or "").lower()
    h = (html or "").lower()

    if not is_not_sqli_blind:
        # Check if payloads are reflected
        if (true and true.lower() in h) or (true and true.lower() in b):
            return False
        if (false and false.lower() in h) or (false and false.lower() in b):
            return False

        success_keywords = cfg["sqli"]["boolean_success_keywords"]
        failure_keywords = cfg["sqli"]["boolean_failure_keywords"]
        has_succ_b = any(s in b for s in success_keywords)
        has_fail_b = any(f in b for f in failure_keywords)
        has_succ_h = any(s in h for s in success_keywords)
        has_fail_h = any(f in h for f in failure_keywords)

        # True page shows success whilst other shows fail or opposite
        if (has_succ_b and has_fail_h) or (has_fail_b and has_succ_h):
            log.debug("SQLi boolean content: success/fail divergence detected")
            return True

        return False

    if is_not_sqli_blind:
        esc = escape(str(payload or ""), quote=True).lower()
        if esc and (esc in h or esc in b):
            return False

    pre_b, pre_h = b.count("<pre"), h.count("<pre")
    tr_b, tr_h = b.count("<tr"), h.count("<tr")
    td_b, td_h = b.count("<td"), h.count("<td")

    pres = (pre_h - pre_b) >= 2
    tabs = (tr_h - tr_b) >= 2 and (td_h - td_b) >= 2

    if pres or tabs:

        if pres:
            log.debug("SQLi content: <pre> block count increased")
            return True

        if (tr_h > tr_b) and (td_h > td_b):
            log.debug("SQLi content: table row/col count increased")
            return True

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

def detect_path_traversal(response, baseline=None, similarity_skip_threshold=cfg["fuzz"]["similarity_skip_threshold"]):
    """
        Detect success based on response
    """
    # Below set in config/defaults.yaml
    indicators = cfg["path_traversal"]["indicators"]
    content = response.text.lower()
    status = response.status_code
    baseline_content = (baseline or {}).get("content", "") or ""
    baseline_low = baseline_content.lower()

    # Check for indicators in response, but ignore any that already appear on the
    # baseline page (e.g. a site that always shows a stack trace or PHP source),
    # so only payload-induced indicators count.
    for indicator in indicators:
        # A plain \b...\b fails for indicators that start/end with a non-word
        # character ("[extensions]", "[boot loader]"): there is no word boundary
        # between a newline and "[", so win.ini / boot.ini markers never matched.
        # Only require an alphanumeric boundary on an edge that is itself
        # alphanumeric (so "bin:x" still isn't matched inside "robin:xi").
        ind = indicator.lower()
        left = r"(?<![0-9A-Za-z])" if ind[:1].isalnum() else ""
        right = r"(?![0-9A-Za-z])" if ind[-1:].isalnum() else ""
        if re.search(left + re.escape(ind) + right, content):
            if baseline_low and indicator.lower() in baseline_low:
                log.debug("Path traversal indicator %s ignored (present in baseline)", indicator)
                continue
            log.debug("Path traversal indicator matched: %s", indicator)
            return "vulnerable", indicator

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
