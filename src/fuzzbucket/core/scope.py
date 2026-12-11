import re
import logging

log = logging.getLogger(__name__)

# Excluded by default on every run, so the tool does not log itself out or
# hammer destructive/state-changing endpoints (change-password, delete, ...).
# Matched against the URL and, for forms, the field names. Override a specific
# case with --allow.
DEFAULT_EXCLUDE = re.compile(
    r"(?i)(log[\-_]?out|sign[\-_]?out|logoff|delete|destroy|\bremove\b|\bdrop\b|"
    r"reset|password|passwd|setup|install|deactivate|unsubscribe)"
)


class Scope:
    """
        Decides which URLs and forms are in scope to touch.

        - scope:   allowlist; if set, only matching URLs are touched.
        - exclude: extra denylist patterns, on top of the built-in defaults.
        - allow:   re-permit patterns that the defaults/denylist would block.
        - safe:    never submit a crawler-found POST form unless --allow-ed.
    """

    def __init__(self, scope=None, exclude=None, allow=None, safe=False, use_default_exclude=True):
        self.scope = self._compile(scope)
        self.exclude = self._compile(exclude)
        self.allow = self._compile(allow)
        self.safe = bool(safe)
        self.default_exclude = DEFAULT_EXCLUDE if use_default_exclude else None

    @staticmethod
    def _compile(patterns):
        out = []
        for p in (patterns or []):
            try:
                out.append(re.compile(p, re.I))
            except re.error as e:
                log.warning("Ignoring bad scope regex %r: %s", p, e)
        return out

    def _allowed_override(self, text):
        return any(r.search(text) for r in self.allow)

    def allows_url(self, url):
        """
            Whether this URL may be touched at all (crawl or fuzz).
        """
        url = url or ""
        if self._allowed_override(url):
            return True
        if self.scope and not any(r.search(url) for r in self.scope):
            return False
        if self.default_exclude is not None and self.default_exclude.search(url):
            return False
        if any(r.search(url) for r in self.exclude):
            return False
        return True

    # The crawler and the endpoint fuzzers share the URL gate
    crawl_allows = allows_url
    fuzz_allows_endpoint = allows_url

    def is_logout(self, url):
        return bool(re.search(r"(?i)(log[\-_]?out|sign[\-_]?out|logoff)", url or ""))

    def fuzz_allows_form(self, form):
        """
            Whether a discovered form may be submitted/fuzzed. Honours the URL
            gate, the denylist against field names, and --safe.
        """
        url = form.get("url", "") or ""
        fieldsText = " ".join(form.get("formFields", []) or [])

        if self._allowed_override(url) or self._allowed_override(fieldsText):
            return True
        if not self.allows_url(url):
            return False
        # Denylist also applies to the field names (catches new_password etc.)
        if self.default_exclude is not None and self.default_exclude.search(fieldsText):
            return False
        if any(r.search(fieldsText) for r in self.exclude):
            return False
        # --safe: do not submit crawler-found POST forms at all unless allowed
        if self.safe and (form.get("method") or "GET").upper() == "POST":
            return False
        return True
