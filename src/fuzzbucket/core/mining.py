"""
    Discovery: mine extra parameters and endpoints out of HTML and JavaScript,
    and flag likely DOM-XSS source->sink flows by static inspection.

    All functions here are pure (text in, data out) so they are easy to test and
    carry no network or browser dependency. The crawler feeds them page HTML and
    the bodies of linked scripts; the results widen the set of things to fuzz.
"""
import re
from collections.abc import Iterable
from urllib.parse import urljoin, urlparse

from ..runtime.redirects import keep_https

# Parameter names worth fuzzing: 1-40 chars, not purely numeric.
_PARAM_RE = re.compile(r"^[A-Za-z_][\w\-\.]{0,39}$")

_QUERY_KEY = re.compile(r"[?&]([A-Za-z_][\w\-]{0,39})=")
_INPUT_NAME = re.compile(r"(?is)<(?:input|select|textarea|button)\b[^>]*?\b(?:name|id)\s*=\s*[\"']?([\w\-\.]{1,40})")
_JS_PARAM = re.compile(
    r"""(?x)
    (?: searchParams | params | query | qs | url ) \s* \. \s*
        (?: get | set | has | append | getAll ) \s* \( \s* ['"]([\w\-\.]{1,40})['"]
    | URLSearchParams \s* \([^)]*\) \s* \. \s* (?: get | getAll | has ) \s* \( \s* ['"]([\w\-\.]{1,40})['"]
    | getParameter \s* \( \s* ['"]([\w\-\.]{1,40})['"]
    | (?: FormData[^;]*? | formData[^;]*? ) \. append \s* \( \s* ['"]([\w\-\.]{1,40})['"]
    """)

# Endpoints / URLs.
# Form actions are left out on purpose: the crawler records forms with their
# real method and applies the form-field denylist; mining them as GET endpoints
# would fuzz e.g. a password-change action over GET.
_HTML_URL = re.compile(r"""(?i)\b(?:href|src)\s*=\s*["']([^"'#>\s]+)""")
_FORM_ACTION = re.compile(r"""(?i)\baction\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)""")
_JS_URL = re.compile(
    r"""(?x)
    (?: fetch | axios(?:\.\w+)? | \.open ) \s* \( \s* (?:['"][A-Z]+['"]\s*,\s*)? ['"]([^'"]{1,300})['"]
    | (?: url | endpoint | path | action ) \s* : \s* ['"]([^'"]{1,300})['"]
    | ['"](/[A-Za-z0-9_\-./]{1,200})['"]
    """)

# DOM-XSS taint: untrusted sources and dangerous sinks.
_SOURCES = (
    "location.hash", "location.search", "location.href", "location.pathname",
    "document.URL", "document.documentURI", "document.referrer",
    "window.name", "document.cookie", "localStorage", "sessionStorage",
)
_SINKS = (
    "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "document.writeln",
    "eval(", "setTimeout(", "setInterval(", "Function(", ".html(", ".src", "execScript",
)


def _clean_params(names: Iterable[str]) -> set[str]:
    out = set()
    for n in names:
        if not n:
            continue
        n = n.strip()
        if _PARAM_RE.match(n) and not n.isdigit():
            out.add(n)
    return out


def mine_params(*texts: str, links: bool = True) -> set[str]:
    """
        Candidate parameter names found across the given HTML/JS blobs.
        links=False leaves out query keys of URLs in the text (those belong to
        the linked endpoint, not to the page the link sits on).
    """
    found: set[str] = set()
    for text in texts:
        if not text:
            continue
        if links:
            found.update(m.group(1) for m in _QUERY_KEY.finditer(text))
        found.update(m.group(1) for m in _INPUT_NAME.finditer(text))
        for m in _JS_PARAM.finditer(text):
            found.update(g for g in m.groups() if g)
    return _clean_params(found)


def resolve(base: str, address: str) -> str | None:
    """An address on a page as a full URL, or None for one that is broken (http://[x)."""
    try:
        return keep_https(base, urljoin(base, address))
    except ValueError:
        return None


def mine_endpoints(*texts: str, base: str | None = None, same_host_only: bool = True,
                   host: str | None = None) -> set[str]:
    """
        Candidate endpoint URLs/paths found in HTML/JS. Resolved against `base`
        when given; restricted to host when same_host_only, the base host
        unless it is given.
    """
    base_host = host or (urlparse(base).netloc.lower() if base else None)
    raw: set[str] = set()
    for text in texts:
        if not text:
            continue
        text = _FORM_ACTION.sub("", text)
        raw.update(m.group(1) for m in _HTML_URL.finditer(text))
        for m in _JS_URL.finditer(text):
            raw.update(g for g in m.groups() if g)

    out = set()
    for address in raw:
        address = address.strip()
        if not address or address.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
            continue
        u = resolve(base or "", address)
        if u is None:
            continue
        if same_host_only and base_host:
            found = urlparse(u).netloc.lower()
            if found and found != base_host:
                continue
        # keep only http(s) or site-relative paths
        if u.startswith(("http://", "https://")) or u.startswith("/"):
            out.add(u)
    return out


def dom_taint_leads(*js_texts: str, window: int = 160) -> list[dict[str, str]]:
    """
        Coarse DOM-XSS leads: a dangerous sink with an untrusted source nearby.
        Returns [{source, sink, snippet}], de-duplicated by (source, sink).
    """
    leads = []
    seen = set()
    for text in js_texts:
        if not text:
            continue
        for sink in _SINKS:
            start = 0
            while True:
                idx = text.find(sink, start)
                if idx == -1:
                    break
                start = idx + len(sink)
                ctx = text[max(0, idx - window): idx + len(sink) + window]
                for src in _SOURCES:
                    if src in ctx:
                        key = (src, sink)
                        if key in seen:
                            break
                        seen.add(key)
                        snippet = " ".join(ctx.split())[:200]
                        leads.append({"source": src, "sink": sink.rstrip("("),
                                      "snippet": snippet})
                        break
    return leads
