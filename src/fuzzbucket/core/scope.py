import logging
import re
from urllib.parse import unquote, urlsplit, urlunsplit

log = logging.getLogger(__name__)

# Excluded by default on every run, so the tool does not log itself out or
# hammer destructive/state-changing endpoints (change-password, delete, ...).
# Matched against the URL's path and query (not the host name) and, for forms,
# the field names. Override a specific case with --allow.
DEFAULT_EXCLUDE = re.compile(
    r"(?i:log[\-_]?out|sign[\-_]?out|logoff|delete|destroy|"
    # but not /presets, /color-presets or /installments
    r"(?<!(?<![a-z])p)reset|password|passwd|setup|install(?!ment)|deactivate|unsubscribe)|"
    # whole words, remove_user and removeUser included but not /dropdown
    r"(?<![A-Za-z])(?i:remove|drop)(?![a-z])"
)

# More verbs for the path only: as field names or values ("cancel" buttons,
# ?type=transfer) they are ordinary. Whole words, so /payments, /payload and
# /cancellation-policy stay testable.
_PATH_VERBS = re.compile(
    r"(?<![A-Za-z])(?i:purge|wipe|erase|truncate|cancel|revoke|terminate|shutdown|reboot|transfer|pay)(?![a-z])"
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
        is really /etc/passwd and must be judged as that. %2e is sent as a
        plain dot and a backslash ends the host name, so both are read that way.
    """
    try:
        head = re.match(r"[^?#]*", url or "").group()
        url = head.replace("\\", "/") + (url or "")[len(head):]
        parts = urlsplit(url)
        path = re.sub("%2e", ".", parts.path, flags=re.I)
        if ".." not in path and "/." not in path:
            return urlunsplit(parts._replace(path=path)) if path != parts.path else url
        return urlunsplit((parts.scheme, parts.netloc, _remove_dot_segments(path), parts.query, parts.fragment))
    except ValueError:
        return url or ""


def _without_host(url):
    """
        (path, path?query) of a URL, so reset.example.com or setup.lan as a
        host name does not put a whole target on the denylist.
    """
    try:
        parts = urlsplit(url or "")
        return parts.path, urlunsplit(("", "", parts.path, parts.query, parts.fragment))
    except ValueError:
        return url or "", url or ""


def _decoded(text):
    """
        The text with percent-encoding undone, repeated for double encoding:
        the server reads /%6cogout as /logout, so the denylist must too.
    """
    for _ in range(5):
        plain = unquote(text)
        if plain == text:
            break
        text = plain
    return text


def _matches(pattern, text):
    """Whether a denylist pattern is in the text, as written or decoded."""
    return bool(pattern.search(text) or pattern.search(_decoded(text)))


class Scope:
    """
        Decides which URLs and forms are in scope to touch.

        - scope:   allowlist; if set, only URLs whose scheme://host/path matches
                   are touched (the query string is not considered). A pattern
                   for a host must match all of it, one for a path only counts
                   on the target host.
        - exclude: extra denylist patterns, on top of the built-in defaults.
        - allow:   re-permit patterns that the defaults/denylist would block.
        - safe:    never send a state-changing request (a crawled POST form, or
                   a targeted POST/PUT/PATCH/DELETE) unless --allow-ed.
    """

    def __init__(self, scope=None, exclude=None, allow=None, safe=False, use_default_exclude=True):
        self.scope = self._compile(scope, "--scope")
        self.exclude = self._compile(exclude, "--exclude")
        self.allow = self._compile(allow, "--allow")
        self.safe = bool(safe)
        self.target_host = ""   # set by the controller, the host of the start URL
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

    def _scope_match(self, url, host_only=False):
        """
            Whether a --scope pattern covers this URL. The query string is left
            out, so /go?next=/about does not satisfy --scope /about. On a host
            other than the target, a pattern has to match the whole host name:
            target.example must not let in target.example.evil.test, or
            evil.test/target.example. A pattern that any host satisfies (.*)
            names none, so it stays on the target. host_only asks just that.
        """
        try:
            parts = urlsplit(url)
            host, port = (parts.hostname or "").lower(), parts.port
        except ValueError:
            return False
        shown = f"[{host}]" if ":" in host else host
        start = len(parts.scheme) + 3
        host_end = start + len(shown)
        text = f"{parts.scheme}://{shown}" + (f":{port}" if port else "")
        netloc_end = len(text)
        text += parts.path

        any_host = f"{parts.scheme}://other.invalid{parts.path}"

        on_target = bool(host) and host == self.target_host
        for r in self.scope:
            if on_target and not host_only and r.search(text):
                return True
            names_any = any(m.start() <= start < m.end() for m in r.finditer(any_host))
            for m in r.finditer(text):
                if m.end() <= start or m.start() >= netloc_end or names_any:
                    # Only the scheme or the path: says nothing about the host
                    if not self.target_host and not host_only:
                        return True
                elif m.start() <= start and (m.end() == host_end or m.end() >= netloc_end):
                    return True
        return False

    def names_host(self, url):
        """Whether a --scope pattern names this URL's host, not only a path."""
        return self._scope_match(canonical(url or ""), host_only=True)

    def allows_url(self, url):
        """
            Whether this URL may be touched at all (crawl or fuzz).

            --scope is an absolute allowlist and is checked first: a URL outside
            it is never touched. --allow only re-permits what the denylist
            (built-in or --exclude) would otherwise block; it cannot widen
            --scope. So the order is scope, then allow, then the denylists.
        """
        url = canonical(url or "")
        if self.scope and not self._scope_match(url):
            return False
        if self._allowed_override(url):
            return True
        if self.default_exclude is not None:
            path, rest = _without_host(url)
            if _matches(self.default_exclude, rest) or _matches(_PATH_VERBS, path):
                return False
        if any(_matches(r, url) for r in self.exclude):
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
        return not self.denies_text(text)

    def is_logout(self, url):
        return bool(re.search(r"(?i)(log[\-_]?out|sign[\-_]?out|logoff)", url or ""))

    def denies_text(self, text):
        """Whether the denylist matches a field name or a button's text."""
        return bool((self.default_exclude is not None and _matches(self.default_exclude, text))
                    or any(_matches(r, text) for r in self.exclude))

    @staticmethod
    def _form_text(form):
        # labels: button text and hidden values, for a form the crawler found
        return " ".join([*(form.get("form_fields") or []), *(form.get("labels") or [])])

    def denies_fields(self, form):
        """Whether the denylist matches what the form's fields say it does."""
        text = self._form_text(form)
        return not self._allowed_override(text) and self.denies_text(text)

    def fuzz_allows_form(self, form):
        """
            Whether a discovered form may be submitted/fuzzed. Honours the URL
            gate, the denylist against field names, and --safe.
        """
        url = form.get("url", "") or ""
        fields_text = self._form_text(form)

        # Scope (via the URL gate) first, so --allow cannot re-permit a form
        # whose URL is out of --scope. --allow still re-permits the denylist.
        if not self.allows_url(url):
            return False
        if self._allowed_override(url) or self._allowed_override(fields_text):
            return True
        # Denylist also applies to the field names (catches new_password etc.),
        # to hidden values (action=delete) and to the button ("Delete account")
        if self.denies_fields(form):
            return False
        # --safe: send nothing that can change state (POST, PUT, DELETE...)
        # unless allowed
        if self.safe and (form.get("method") or "GET").upper() not in ("GET", "HEAD", "OPTIONS"):
            return False
        return True
