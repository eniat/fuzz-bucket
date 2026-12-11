import re
import logging

log = logging.getLogger(__name__)

# Links/forms that log you out or otherwise destroy the session. Always avoided
# by the crawler so an authenticated run does not log itself out.
LOGOUT_RE = re.compile(r"(?i)(log[\-_]?out|sign[\-_]?out|logoff)")

# State-changing surfaces skipped in --safe mode so the tool does not, for
# example, submit a change-password form hundreds of times on a client app.
STATE_RE = re.compile(
    r"(?i)(log[\-_]?out|sign[\-_]?out|logoff|delete|destroy|remove|drop|purge|"
    r"reset|password|passwd|setup|install|register|deactivate|disable|unsubscribe|"
    r"/update|confirm|approve|revoke|grant)"
)


class Scope:
    """
        Decides which URLs and forms are in scope to touch. Keeps the tool from
        wandering off-target or hitting dangerous, state-changing endpoints.
    """

    def __init__(self, include=None, exclude=None, safe=False):
        self.include = self._compile(include)
        self.exclude = self._compile(exclude)
        self.safe = bool(safe)

    @staticmethod
    def _compile(patterns):
        out = []
        for p in (patterns or []):
            try:
                out.append(re.compile(p, re.I))
            except re.error as e:
                log.warning("Ignoring bad scope regex %r: %s", p, e)
        return out

    def allows_url(self, url):
        """
            True if url passes the include (if any) and exclude filters.
        """
        url = url or ""
        if self.include and not any(r.search(url) for r in self.include):
            return False
        if any(r.search(url) for r in self.exclude):
            return False
        return True

    def is_logout(self, url):
        return bool(LOGOUT_RE.search(url or ""))

    def is_state_changing(self, form):
        """
            A POST form whose action URL or field names look like they change
            state. Used only to decide what --safe skips.
        """
        if (form.get("method") or "GET").upper() != "POST":
            return False
        url = form.get("url", "") or ""
        fields = " ".join(form.get("formFields", []) or [])
        return bool(STATE_RE.search(url) or STATE_RE.search(fields))

    def crawl_allows(self, url):
        """
            Crawler gate: in scope, and never a logout link. In --safe, also
            skip anything that looks state-changing.
        """
        if not self.allows_url(url):
            return False
        if self.is_logout(url):
            return False
        if self.safe and STATE_RE.search(url or ""):
            return False
        return True
