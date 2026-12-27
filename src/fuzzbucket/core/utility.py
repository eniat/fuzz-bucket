import copy
import logging
import posixpath
import re
from collections.abc import MutableMapping
from functools import lru_cache
from pathlib import Path, PurePosixPath
from urllib.parse import quote, unquote, urlparse

import yaml
from bs4 import BeautifulSoup
from bs4.builder import ParserRejectedMarkup

from ..core.reporting import Finding
from ..runtime import engine
from .scope import DEFAULT_EXCLUDE

log = logging.getLogger(__name__)

@lru_cache(maxsize=1)
def _load_defaults():
    """
        Parse defaults.yaml once. Never handed out: callers get a copy.
    """
    here = Path(__file__).resolve().parent.parent / "config" / "defaults.yaml"
    with open(here, encoding="utf-8") as f:
        return yaml.safe_load(f)


def _engine_cfg():
    """
        The active run's config dict, seeded from defaults the first time it is
        touched (see runtime/engine.py). Each run gets its own, so one run's
        CLI overrides never bleed into the next.
    """
    eng = engine.current()
    if eng.cfg is None:
        eng.cfg = copy.deepcopy(_load_defaults())
    return eng.cfg


class _CfgProxy(MutableMapping):
    """
        Stands in for the live config. Modules bind `cfg = get_cfg()` at import
        time, so get_cfg() must return one stable object; this proxy forwards
        every access to the active engine's config, so the same bound name sees
        the current run's config rather than a process-wide singleton.
    """

    def __getitem__(self, key):
        return _engine_cfg()[key]

    def __setitem__(self, key, value):
        _engine_cfg()[key] = value

    def __delitem__(self, key):
        del _engine_cfg()[key]

    def __iter__(self):
        return iter(_engine_cfg())

    def __len__(self):
        return len(_engine_cfg())

    def __repr__(self):
        return repr(_engine_cfg())


_PROXY = _CfgProxy()


def get_cfg():
    """
        The live config for the current run. One stable proxy object, so
        modules that bind it at import time keep seeing the active run's config.
    """
    return _PROXY


def reset_cfg():
    """
        Put the live config back to a fresh copy of the defaults, in place.
        run() calls this first so CLI overrides never carry over to the next
        run in the same process.
    """
    live = _engine_cfg()
    live.clear()
    live.update(copy.deepcopy(_load_defaults()))
    return _PROXY


# Module-level handle to the live config. It is the one persistent dict that
# get_cfg() hands out and reset_cfg() refills in place, so dict lookups through
# it stay live across runs. (Only value-binding snapshots like `X = cfg[...]`
# froze the defaults; those have been changed to read through get_cfg().)
cfg = get_cfg()


def is_fuzzable_field(field):
    """
        Check if form field is fuzzable
    """

    if not field:
        return False

    lowered = field.lower()
    cfg = get_cfg()

    # Broad mode: fuzz everything, skip nothing
    if cfg["fuzz"].get("fuzz_all_fields"):
        return True

    # Small generic skip list to avoid breaking requests (tokens, captcha ...)
    skips = cfg["fuzz"]["skipped_fields"]

    for skip in skips:
        if skip in lowered:
            log.debug("Skipping field %r (matched skip rule %r)", field, skip)
            return False
    return True

def _mutate(words):
    """
        Apply the configured payload mutation (--mutate / --tamper) to a loaded
        wordlist. No-op unless apply_overrides put a 'mutate' block on the cfg.
    """
    mut = get_cfg().get("mutate")
    if not mut:
        return words
    tamper = mut.get("tamper") or []
    expand = bool(mut.get("expand"))
    if not tamper and not expand:
        return words
    from ..mutators import mutate_wordlist
    return mutate_wordlist(words, tamper=tamper, expand=expand,
                           cap=mut.get("cap"))

def load_wordlist(path):
    """
        Load payload from wordlist
    """
    # Check if list is passed
    if isinstance(path, list):
        return _mutate(path)

    try:
        with open(path, encoding='utf-8', errors='ignore') as f:
            # Only the line ending goes: "' OR 1=1-- " needs its last space
            words = [line.rstrip("\r\n") for line in f if line.strip()]
    except OSError as e:
        raise RuntimeError(f"[-] Failed to load wordlist from {path}: {e}") from e
    # Fill the timing placeholder for every check, not only blind SQLi
    words = [expand_time_token(w) if "__TIME__" in w else w for w in words]
    return _mutate(words)

def _finding_group(item, raw_url, sensitive_files, file_extensions):
    """
        The normalised identity of one finding for de-duplication: returns
        (type, indicator, param, method, page_url, key). Findings that share a
        key (class, host, grouped path, method, param) are merged into one.
    """
    typ = (getattr(item, "type", "") or "").lower()
    indicator = (getattr(item, "indicator", "") or "N/A").strip()
    param = getattr(item, "param", None)

    # Consistent normalization
    parsed = urlparse(raw_url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.netloc or "").lower()
    path = unquote(parsed.path or "/")
    path = posixpath.normpath(path)

    if not path.startswith("/"):
        path = "/" + path

    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")

    # Work out a group path
    base_c = path.rsplit("/", 1)[-1].lower()
    query_l = (parsed.query or "").lower()

    files = (base_c.endswith(file_extensions) or base_c in sensitive_files)
    query = None

    if not files and query_l:
        for name in sensitive_files:
            if name in query_l:
                query = name
                break

    # A path finding has its payload in the URL, so one hole gives many
    # variants: group those by the file they reached
    group_path = path
    if typ == "path":
        # but only within the directory (or page) that was fuzzed, since
        # another directory reading the same file is another hole
        fuzzed = getattr(item, "fuzzed_path", None)
        if files:
            group_path = "/" + base_c
        elif query:
            group_path = f"{path} -> {query}"
        if fuzzed and unquote(parsed.path or "").startswith(unquote(fuzzed)):
            group_path = f"{fuzzed} -> {group_path}"

    # Where it was found, never the group's name: /view.php is not the URL
    # of a finding on /app/view.php. A path finding keeps its payload as sent.
    page_url = raw_url if typ == "path" else f"{scheme}://{host}{path}"

    method = (getattr(item, "method", "GET") or "GET").upper()
    # One finding per (class, page, method, param): several contexts or
    # payloads that hit the same param are merged into its indicator
    # A GET form built from a URL's query and the URL param itself are the
    # same reflected XSS, so they share a key
    key_type = "xss_reflected" if (typ in ("xss_param", "xss_form") and method == "GET") else typ
    key = (key_type, host, group_path, method, param)
    return typ, indicator, param, method, page_url, key


def collapse_duplicates (items: list[Finding]) -> list[Finding]:
    """
        Collapses duplicates that go into the same normalised path
    """
    groups = {}
    emitted: list[Finding] = []

    cfg = get_cfg()

    # List of vuln files
    sensitive_files = cfg["paths"]["sensitive_files"]
    file_extensions = tuple(cfg["paths"]["file_extensions"] or ())
    xss_max_samples = cfg["xss"]["max_samples_per_group"]
    path_max_samples = cfg["path_traversal"]["max_samples_per_group"]
    sqli_max_samples =cfg["sqli"]["max_samples_per_group"]

    counted = set()
    for item in (items or []):
        raw_url = (getattr(item, "url", "") or "").strip()

        # A fuzzer that updates one finding hands it in once per hit
        if not raw_url or id(item) in counted:
            continue
        counted.add(id(item))

        typ, indicator, param, method, page_url, key = _finding_group(
            item, raw_url, sensitive_files, file_extensions)

        if key not in groups:
            rep = Finding(
                type=typ or "unknown",
                url=page_url,
                method=(getattr(item, "method", "GET") or "GET"),
                param=param,
                payload=getattr(item, "payload", None),
                indicator=indicator,
                status_code=getattr(item, "status_code", None),
                count=0,
                payload_samples=[],
                response_snippet=((getattr(item, "response_snippet", "") or "")[:200])
            )
            from ..core.report import classify_confidence
            rep.confidence = getattr(item, "confidence", None) or classify_confidence(rep)
            rep.evidence = getattr(item, "evidence", None)
            # The run collapses twice, and this decides the group of a path finding
            if getattr(item, "fuzzed_path", None):
                rep.fuzzed_path = item.fuzzed_path  # type: ignore[attr-defined]
            groups[key] = rep
            emitted.append(rep)

        rep = groups[key]
        # Merge indicators and keep the strongest confidence seen
        if indicator and indicator != "N/A" and indicator not in (rep.indicator or "").split(", "):
            rep.indicator = indicator if rep.indicator in ("", "N/A", None) else f"{rep.indicator}, {indicator}"
        _rank = {"confirmed": 3, "firm": 2, "tentative": 1}
        item_conf = getattr(item, "confidence", None)
        if item_conf and _rank.get(item_conf, 0) > _rank.get(rep.confidence or "", 0):
            rep.confidence = item_conf
            # The proof goes with the confidence it earned, or the report shows
            # "confirmed" next to a payload that did not confirm anything
            rep.payload = getattr(item, "payload", None) or rep.payload
            rep.evidence = getattr(item, "evidence", None) or rep.evidence
            rep.response_snippet = (getattr(item, "response_snippet", "") or rep.response_snippet or "")[:200]
        # Else keep the first captured evidence for the group
        if getattr(rep, "evidence", None) is None and getattr(item, "evidence", None) is not None:
            rep.evidence = item.evidence

        rep.count = (rep.count or 0) + (item.count or 1)

        # Keep highest status code achieved
        if (item.status_code or 0) > (rep.status_code or 0):
            rep.status_code = item.status_code

        if not rep.payload:
            rep.payload = getattr(item, "payload", None)

        # Assign sample caps
        if typ.startswith("xss"):
            cap = xss_max_samples
        elif "sqli" in typ:
            cap = sqli_max_samples
        elif ("path" in typ) or ("param" in typ):
            cap = path_max_samples
        else:
            cap = 3

        samples = list(getattr(item, "payload_samples", []) or [])
        if not samples and getattr(item, "payload", None) is not None:
            samples = [item.payload]

        if samples:
            seen = set(rep.payload_samples or [])
            for samp in samples:
                if samp is None:
                    continue
                if len(rep.payload_samples) >= cap:
                    break
                if samp not in seen:
                    rep.payload_samples.append(samp)
                    seen.add(samp)

        if (rep.indicator or "N/A") == "N/A":
            ind = (getattr(item, "indicator", "") or "").strip()
            if ind:
                rep.indicator = ind
    return emitted

def parse_html(html):
    """
        A page as a soup, empty when the parser gives up on broken markup
    """
    try:
        return BeautifulSoup(html or "", "html.parser")
    except ParserRejectedMarkup:
        log.debug("unparseable HTML", exc_info=True)
        return BeautifulSoup("", "html.parser")


def auto_submits(html, params):
    """
        Some targets only act on a request when the form's submit control is
        present (its name=value), so add that control to the parameters. The
        control is read from the parsed form rather than guessed from page
        text: only a real submit <input>/<button> that carries a name is added,
        and the caller's dict is never mutated (a copy is returned).

        Only for a form these parameters belong to, one button per form, and
        never one the denylist covers: the "Delete" button of the form next to
        it has no place in the request.
    """
    out = dict(params)
    if not html:
        return out

    for form in parse_html(html).find_all("form"):
        # Without a type a <button> submits, but an <input> is a text field
        controls = [(el, (el.get("type") or ("submit" if el.name == "button" else "text")).lower(), (el.get("name") or "").strip())
                    for el in form.find_all(["input", "button", "select", "textarea"])]
        buttons = [(el, name) for el, typ, name in controls if name and typ in ("submit", "image")]
        fields = {name for _el, typ, name in controls if name and typ not in ("submit", "image", "button", "reset")}
        if any(name in out for _el, name in buttons) or (params and fields and fields.isdisjoint(params)):
            continue
        for el, name in buttons:
            text = el.get_text(strip=True) if el.name == "button" else name
            value = text if el.get("value") is None else el["value"]
            if not DEFAULT_EXCLUDE.search(f"{name} {value} {text}"):
                out[name] = value
                break
    return out

WORDLIST_DIR = Path(__file__).resolve().parent.parent / "resources" / "wordlists"

def sort_wordlist(name):
    """
        Allows wordlist to be passed by name as well as full file location
    """
    # if it's a path that's valid return path
    p = Path(name)
    if p.exists():
        return p

    # Check resources/wordlists by short name
    candidate = WORDLIST_DIR / f"{name}.txt"
    if candidate.exists():
        return candidate

    bundled = ", ".join(sorted(x.stem for x in WORDLIST_DIR.glob("*.txt")))
    raise FileNotFoundError(f"Wordlist '{name}' not found: it is not a file and not a bundled "
                            f"list ({bundled}). Not starting the scan")

def get_directories(path):
    """
        Helper for stripping filenames and only leaving directories
    """

    cfg = get_cfg()
    exts = cfg["paths"]["file_extensions"]

    segments = path.rstrip("/").split("/")

    if segments and any(segments[-1].lower().endswith(ext) for ext in exts):
        segments = segments[:-1]

    return "/" + "/".join(s for s in segments if s)

def get_parents(path):
    """
        Gets the parents of the given URL
    """
    p = PurePosixPath(urlparse(path).path or "/")

    chain = []
    for parent in p.parents:
        if str(parent) != ".":
            chain.append(str(parent) if str(parent).startswith("/") else f"/{parent}")

    chain.append(str(p) if str(p).startswith("/") else f"/{p}")

    # normalize and dedupe
    seen, out = set(), []

    for x in chain:
        n = str(PurePosixPath(x)).rstrip("/") or "/"
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out

def is_blind_payload(payload):
    """
        Checks if payload is a blind payload
    """
    low = (payload or "").lower()
    # Read live: these keys are not CLI-overridable today, but reading them at
    # call time means an override would apply instead of using an import-time
    # snapshot of the defaults.
    markers = get_cfg()["sqli"]["blind_markers"]
    return any(mark in low for mark in markers)

def build_boolean_payloads():
    """
        Builds boolean true/false payload pairs for blind sqli boolean tests
    """
    cfg = get_cfg()
    wrappers = cfg["sqli"]["boolean_wrappers"]
    trues = cfg["sqli"]["boolean_true"]
    falses = cfg["sqli"]["boolean_false"]
    payload_pairs = []
    for wrap in wrappers:
        for true, false in zip(trues, falses, strict=False):
            payload_pairs.append((
                wrap.format(cond=true),
                wrap.format(cond=false)
            ))
    return payload_pairs

def expand_time_token(payload, seconds=None):
    """
        Replaces __TIME__ in payload strings with the configured number of seconds
    """
    if seconds is None:
        seconds = get_cfg()["sqli"]["blind_time"]
    return (payload or "").replace("__TIME__", str(seconds))

_DELAY = re.compile(r"(?i)(sleep\s*\(\s*|benchmark\s*\(\s*|delay\s*'(?:\d+:)*|receive_message\s*\([^,]*,\s*)(\d+)")

def scale_delay(payload, factor):
    """
        A blind payload with its delay (seconds, or BENCHMARK rounds) times
        factor, or None when it has no delay to change
    """
    text, found = _DELAY.subn(lambda m: m.group(1) + str(int(m.group(2)) * factor), payload or "")
    return text if found else None

# Tampers that only encode characters: safe to apply to the canary statement
# without changing what it does once decoded (case/space/comment tampers would
# break the JavaScript, so they are not applied to it).
_ENCODING_TAMPERS = ("urlencode", "doubleurlencode", "charencode", "htmlencode", "htmlencodehex")


def canary(payload, token):
    """
        Append payload with unique token. With --tamper, the appended canary is
        encoded the same way as the payload so nothing goes out raw.
    """
    striped = (payload or "").strip()
    marked = _canary_core(payload, token)
    chain = [t for t in ((get_cfg().get("mutate") or {}).get("tamper") or []) if t in _ENCODING_TAMPERS]
    if chain and marked.startswith(striped) and len(marked) > len(striped):
        from ..mutators import apply_chain
        marked = striped + apply_chain(marked[len(striped):], chain)
    return marked


def _canary_core(payload, token):
    """
        Append payload with unique token
    """
    striped = (payload or "").strip()
    low = striped.lower()
    # Javascript
    if low.startswith("javascript:"):
        return striped + ("" if striped.rstrip().endswith(";") else ";") + 'window.__XSS_CANARY__="' + token + '"'

    # <script>
    mes = re.search(r'(<\s*script\b[^>]*>)(.*?)(</\s*script\s*>)', striped, re.I | re.S)
    if mes:
        body = mes.group(2)
        sep = "" if body.rstrip().endswith(";") else ";"
        return mes.group(1) + body + sep + 'window.__XSS_CANARY__="' + token + '"' + mes.group(3)

    # inline handlers
    new = re.sub(r'(\bon[a-z]+\s*=\s*)(["\'])(.*?)\2', r'\1\2\3;window.__XSS_CANARY__="' + token + r'"\2', striped, flags=re.I | re.S)
    if new != striped:
        return new
    new = re.sub(r'(\bon[a-z]+\s*=\s*)([^\'"\s>]+)', r'\1\2;window.__XSS_CANARY__="' + token + r'"', striped, flags=re.I)
    if new != striped:
        return new

    # HTML
    if "<" in striped and ">" in striped:
        mes = re.search(r'\s*<\s*(?!/)([a-z0-9:-]+)([^>]*)>', striped, re.I)
        if mes:
            index_at = mes.end() - 1
            striped = striped[:index_at] + ' data-canary="' + token + '"' + striped[index_at:]
        return striped + '<script>window.__XSS_CANARY__="' + token + '"</script>'

    # plain
    return striped + ';window.__XSS_CANARY__="' + token + '";'

def query_string(params, quote_keys=False):
    """
        Encode a {name: value} mapping as a query string. A list or tuple value
        (multi-select, repeated checkbox) becomes one name=value pair per item,
        the same way requests encodes it, instead of the str() of the list
    """
    pairs = []
    for name, value in params.items():
        key = quote(str(name), safe="") if quote_keys else name
        for item in (value if isinstance(value, (list, tuple)) else [value]):
            pairs.append(f"{key}={quote(str(item), safe='')}")
    return "&".join(pairs)


def extract_identifier(el):
    """
        Extract identifier finds and filters identifiers for input fields
        -- Can be edited depending on what to filter/ find
        return identifier
    """

    # Selenium
    if hasattr(el, "get_attribute")and callable(getattr(el, "get_attribute", None)):
        raw = (
                el.get_attribute("name") or
                el.get_attribute("formcontrolname") or
                el.get_attribute("id") or
                el.get_attribute("aria-label") or
                el.get_attribute("placeholder")
        )
    # beautiful soup
    else:
        raw = (
                el.get("name") or
                el.get("formcontrolname") or
                el.get("id") or
                el.get("aria-label") or
                el.get("placeholder")
        )

    if not raw:
        return None

    normalized = raw.lower()

    junk_keywords = cfg["crawler"]["junk_keywords"]

    for junk in junk_keywords:
        if normalized.startswith(junk):
            log.debug("Dropping identifier %r as UI noise (matched %r)", raw, junk)
            return None

    return raw.strip()

def status (msg, *args):
    """
        To avoid duplicates when console logging is on
    """
    from ..runtime import console

    # Prepare message
    text = console.plain((msg % args) if args else msg, colour=True)

    root_logger = logging.getLogger()
    is_configured = getattr(root_logger, "_uf_configured", False)
    has_console = False

    # if it is configured then check if console stderr is attached
    if is_configured:
        for hand in root_logger.handlers:
            if isinstance(hand, logging.StreamHandler) and not hasattr(hand, "baseFilename"):
                has_console = True
                break

    # If it is configured then send to logger
    if is_configured:
        logging.getLogger("status").info(text)

    # If not then print to console so user can see (routed through the console
    # layer so it prints cleanly above an active progress bar)
    if not is_configured or not has_console:
        console.emit(text)


# A hidden form field that carries a per-request anti-CSRF token or nonce: a
# crawl captures one value, but single-use tokens change on every submit, so a
# captured one is refreshed before each payload (see base_fuzzer.send_request).
_TOKEN_FIELD = re.compile(r"csrf|xsrf|_?token|nonce|authenticity|verification|viewstate|__eventvalidation", re.I)


def token_fields(names):
    """Which of these field names look like an anti-CSRF token / nonce."""
    return [n for n in (names or []) if n and _TOKEN_FIELD.search(n)]


def fresh_tokens_from_html(html, field_names):
    """
        The current value of each named hidden field on the page, so a submit
        carries a fresh token instead of the one captured during the crawl.
    """
    out = {}
    soup = parse_html(html)
    for name in field_names:
        el = soup.find(["input", "textarea"], attrs={"name": name})
        if el is not None and el.get("value") is not None:
            out[name] = el.get("value")
    return out
