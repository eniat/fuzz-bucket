"""
    Which redirects a run may follow
"""
from collections.abc import Callable
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from . import engine

if TYPE_CHECKING:
    from ..core.scope import Scope

# Called with where a redirect comes from and where it goes
Guard = Callable[[str, str], bool]


def origin(url: str | None) -> tuple[str, str, int | None]:
    """(scheme, host, port) of a URL, default ports filled in."""
    parts = urlparse(url or "")
    scheme = parts.scheme.lower()
    return scheme, (parts.hostname or "").lower(), parts.port or {"http": 80, "https": 443}.get(scheme)


def to_http(source_url: str, target_url: str) -> bool:
    """Whether going from one address to the other leaves https for plain http."""
    return urlparse(source_url).scheme == "https" and urlparse(target_url).scheme == "http"


def keep_https(page_url: str, link: str) -> str:
    """
        A link of an https page to its own host over http, as https: the page
        is the same one, but the session would go out in the clear.
    """
    if to_http(page_url, link) and urlparse(link).netloc.lower() == urlparse(page_url).netloc.lower():
        return "https" + link[len("http"):]
    return link


def scope_redirect_guard(scope: "Scope | None") -> Guard:
    """
        Redirect policy for a run: a hop is followed only if it stays on the
        host that sent it and the destination passes the scope gate (--scope,
        --exclude and the built-in denylist). Each hop is checked against the
        one before it, so a chain can never leave the host it started on.
        Another port is another service, and https to http would send the
        session in clear, so of those only plain http:80 to https:443 is fine.
    """
    def allow(source_url: str, target_url: str) -> bool:
        try:
            src, dst = origin(source_url), origin(target_url)
        except ValueError:
            return False        # not a valid port
        if not dst[1] or dst[1] != src[1]:
            return False
        if dst != src and (src[0], src[2], dst[0], dst[2]) != ("http", 80, "https", 443):
            return False
        return scope.allows_url(target_url) if scope is not None else True
    return allow


def set_redirect_guard(guard: Guard | None) -> None:
    """
        Install (or clear, with None) the run's redirect policy. guard is
        called as guard(source_url, target_url) for every redirect hop that
        any session built here would follow; False stops at that hop and the
        caller gets the 3xx response itself.
    """
    engine.settings()["redirect_guard"] = guard


def redirect_allowed(source_url: str, target_url: str) -> bool:
    """
        Whether the run's redirect policy lets a hop from source_url go to
        target_url. With no policy installed every hop is allowed.
    """
    guard = engine.settings().get("redirect_guard")
    return True if guard is None else bool(guard(source_url, target_url))
