import logging
import re
from urllib.parse import urlsplit, urlunsplit

log = logging.getLogger(__name__)

# Excluded by default on every run, so the tool does not log itself out or
# hammer destructive/state-changing endpoints (change-password, delete, ...).
# Matched against the URL and, for forms, the field names. Override a specific
# case with --allow.
DEFAULT_EXCLUDE = re.compile(
    r"(?i)(log[\-_]?out|sign[\-_]?out|logoff|delete|destroy|\bremove\b|\bdrop\b|"
    r"reset|password|passwd|setup|install|deactivate|unsubscribe)"
)


class ScopeError(ValueError):
    """
        A --scope/--exclude/--allow pattern that is not a valid regex. Raised
        so the run refuses to start rather than silently dropping the pattern.
    """


def _remove_dot_segments(path):
    out = []
    for seg in path.split("/"):
        if seg == "..":
            if len(out) > 1:
                out.pop()
        elif seg != ".":
            out.append(seg)
    res = "/".join(out)
    if path.endswith(("/.", "/..")):
        res += "/"
    return res or "/"


def canonical(url):
    """
        The URL as it will actually be requested: requests/urllib3 resolve
        '.' and '..' path segments before sending, so /about/../../etc/passwd
        is really /etc/passwd and must be judged as that.
    """
    try:
        parts = urlsplit(url or "")
        if ".." not in parts.path and "/." not in parts.path:
            return url or ""
        return urlunsplit((parts.scheme, parts.netloc, _remove_dot_segments(parts.path), parts.query, parts.fragment))
    except ValueError:
        return url or ""


def _strip_query(url):
    """
        scheme://host/path only, so an allowlist pattern cannot be satisfied by
        something in the query string (e.g. /go?next=/about for --scope /about).
    """
    try:
        parts = urlsplit(url or "")
        return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    except ValueError:
        return url or ""


class Scope:
    """
        Decides which URLs and forms are in scope to touch.

        - scope:   allowlist; if set, only URLs whose scheme://host/path matches
                   are touched (the query string is not considered).
        - exclude: extra denylist patterns, on top of the built-in defaults.
        - allow:   re-permit patterns that the defaults/denylist would block.
        - safe:    never submit a crawler-found POST form unless --allow-ed.
    """

    def __init__(self, scope=None, exclude=None, allow=None, safe=False, use_default_exclude=True):
        self.scope = self._compile(scope, "--scope")
        self.exclude = self._compile(exclude, "--exclude")
        self.allow = self._compile(allow, "--allow")
        self.safe = bool(safe)
        self.default_exclude = DEFAULT_EXCLUDE if use_default_exclude else None

    @staticmethod
    def _compile(patterns, flag="--scope"):
        out = []
        for p in (patterns or []):
            try:
                out.append(re.compile(p, re.I))
            except re.error as e:
                raise ScopeError(f"invalid {flag} regex {p!r}: {e}") from None
        return out

    def _allowed_override(self, text):
        return any(r.search(text) for r in self.allow)

    def allows_url(self, url):
        """
            Whether this URL may be touched at all (crawl or fuzz).

            --scope is an absolute allowlist and is checked first: a URL outside
            it is never touched. --allow only re-permits what the denylist
            (built-in or --exclude) would otherwise block; it cannot widen
            --scope. So the order is scope, then allow, then the denylists.
        """
        url = canonical(url or "")
        if self.scope and not any(r.search(_strip_query(url)) for r in self.scope):
            return False
        if self._allowed_override(url):
            return True
        if self.default_exclude is not None and self.default_exclude.search(url):
            return False
        if any(r.search(url) for r in self.exclude):
            return False
        return True

    # The crawler shares the URL gate
    crawl_allows = allows_url

    def fuzz_allows_endpoint(self, url, params=None):
        """
            Whether an endpoint may be fuzzed: the URL gate, plus the denylist
            applied to its parameter names (an endpoint taking new_password or
            confirm_password is treated like a password-change form).
        """
        if not self.allows_url(url):
            return False
        text = " ".join(params or [])
        if not text or self._allowed_override(url) or self._allowed_override(text):
            return True
        if self.default_exclude is not None and self.default_exclude.search(text):
            return False
        if any(r.search(text) for r in self.exclude):
            return False
        return True

    def is_logout(self, url):
        return bool(re.search(r"(?i)(log[\-_]?out|sign[\-_]?out|logoff)", url or ""))

    def fuzz_allows_form(self, form):
        """
            Whether a discovered form may be submitted/fuzzed. Honours the URL
            gate, the denylist against field names, and --safe.
        """
        url = form.get("url", "") or ""
        fields_text = " ".join(form.get("form_fields", []) or [])

        # Scope (via the URL gate) first, so --allow cannot re-permit a form
        # whose URL is out of --scope. --allow still re-permits the denylist.
        if not self.allows_url(url):
            return False
        if self._allowed_override(url) or self._allowed_override(fields_text):
            return True
        # Denylist also applies to the field names (catches new_password etc.)
        if self.default_exclude is not None and self.default_exclude.search(fields_text):
            return False
        if any(r.search(fields_text) for r in self.exclude):
            return False
        # --safe: do not submit crawler-found POST forms at all unless allowed
        if self.safe and (form.get("method") or "GET").upper() == "POST":
            return False
        return True
