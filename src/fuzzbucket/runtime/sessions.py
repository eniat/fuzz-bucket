"""
    The session every request to the target goes through: throttled, held to the
    redirect rules, with the headers and cookies of the run and a fresh CSRF token
"""
import logging
import re
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import urljoin

import requests

from .engine import settings
from .redirects import redirect_allowed
from .throttle import SEND_ERRORS, ThrottledHTTPAdapter

log = logging.getLogger(__name__)


def set_operation(headers: Mapping[str, str] | None = None, cookies: Mapping[str, str] | None = None) -> None:
    """
        Headers and cookies one --openapi operation declares, sent by every
        session built from now on. The run's own -H/--cookie values win over
        the spec's example values.
    """
    settings()["operation"] = (dict(headers or {}), dict(cookies or {}))


def target_headers() -> dict[str, str]:
    """The headers every request to the target carries: -H and the spec's."""
    conf = settings()
    return {**conf["operation"][0], **conf["headers"]}


def target_cookies() -> dict[str, str]:
    """The cookies the run was given: --cookie, -r and the spec's."""
    conf = settings()
    return {**conf["operation"][1], **conf["cookies"]}


def note_form_page(action_url: str, page_url: str) -> None:
    """
        Remember the page a form was found on. That page holds a fresh CSRF
        token; the form's action often only answers POST.
    """
    settings().setdefault("form_pages", {}).setdefault(action_url.split("#", 1)[0], page_url)


_TOKENISH = re.compile(r"""[\s<>"'`\\]""")


def _looks_like_token(value: Any) -> bool:
    """
        Whether a value is a plausible server-issued CSRF token (a short,
        opaque, URL-safe string) rather than an injected payload. A payload
        carries whitespace, a quote or an angle bracket; a token does not.
    """
    v = str(value or "")
    return len(v) <= 512 and not _TOKENISH.search(v)


class ScopedSession(requests.Session):
    """
        A Session whose automatic redirects obey the run's redirect guard, so
        no request (baseline, probe, revisit, mining, login, active check)
        can be redirected out of scope by the target.
    """

    def get_redirect_target(self, resp: requests.Response) -> str | None:
        target = super().get_redirect_target(resp)
        if target:
            destination = urljoin(resp.url, target)
            if not redirect_allowed(resp.url, destination):
                log.info("Not following out-of-scope redirect %s -> %s", resp.url, destination)
                return None
        return target

    def request(self, method: str, url: str, **kwargs: Any) -> requests.Response:       # type: ignore[override]
        # Before a form POST, swap any captured anti-CSRF token in the body for
        # a fresh one read from the page. A token captured once during the crawl
        # is rejected by apps that mint a new (often single-use) token per view,
        # so every probe and payload after the first would miss the bug. Only a
        # body that actually carries a token field pays for the extra fetch.
        # A fuzzer naming the field it is injecting into (csrf_skip) so the
        # refresh never overwrites that payload, whatever it looks like.
        skip = kwargs.pop("csrf_skip", None)
        if (method or "").upper() == "POST" and isinstance(kwargs.get("data"), dict):
            self._refresh_csrf_tokens(url, kwargs["data"], kwargs.get("headers"), skip=skip)
        return super().request(method, url, **kwargs)

    def _refresh_csrf_tokens(self, url: str, data: dict[str, Any], headers: Mapping[str, str] | None,
                             skip: Iterable[str] | None = None) -> None:
        from ..core.utility import fresh_tokens_from_html, get_cfg, token_fields
        if not get_cfg().get("csrf", {}).get("refresh", True):
            return
        # Never refresh the field being fuzzed (the fuzzer names it in skip).
        # Otherwise only refresh a token field that still carries a token-shaped
        # value, so a payload that landed in a token-named field under
        # --fuzz-all-fields or -p (and was not named in skip) is not overwritten.
        skip = set(skip or ())
        fields = [f for f in token_fields(data.keys())
                  if f not in skip and _looks_like_token(data.get(f))]
        if not fields:
            return
        # The page the form was found on first, else the action itself
        source = (settings().get("form_pages") or {}).get(url.split("#", 1)[0])
        for page_url in dict.fromkeys(u for u in (source, url) if u):
            try:
                timeout = get_cfg()["http"]["timeout_get_seconds"]
                page = super().request("GET", page_url, headers=headers, timeout=timeout, allow_redirects=True)
            except SEND_ERRORS:
                log.debug("CSRF token refresh fetch failed for %s", page_url, exc_info=True)
                continue
            fresh = fresh_tokens_from_html(getattr(page, "text", "") or "", fields)
            if fresh:
                data.update(fresh)
                log.debug("Refreshed CSRF field(s) %s from %s", list(fresh), page_url)
                return


def build_session(pool_size: int | None = None, block: bool = False, for_target: bool = True) -> ScopedSession:
    """
        Create a requests Session with the throttled adapter mounted.

        Replaces the duplicated adapter setup in the fuzzers, crawlers and
        the session pool so every session shares the run wide limiter.

        for_target=False leaves out the run's -H headers and cookies, for hosts
        that are not the target (OOB collaborator, a spec hosted elsewhere) and
        must never see its credentials.
    """
    conf = settings()
    size = max(1, int(pool_size or conf.get("pool_size", 10) or 10))

    session = ScopedSession()
    adapter = ThrottledHTTPAdapter(
        pool_connections=size,
        pool_maxsize=size,
        max_retries=0,
        pool_block=block,
        retries=conf["retries"],
        backoff=conf["backoff"],
        honor_retry_after=conf["honor_retry_after"],
    )
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.trust_env = False

    # Route through a proxy (e.g. Burp) and honour the TLS verify setting
    if conf.get("proxies"):
        session.proxies.update(conf["proxies"])
    session.verify = conf.get("verify", True)

    # Every request identifies the scanner the same way (active checks, OOB,
    # the browser proxy...), unless a fuzzer or -H sets its own
    if conf.get("user_agent"):
        session.headers["User-Agent"] = conf["user_agent"]

    # Run wide extra headers/cookies (e.g. auth tokens, WAF bypass values).
    # Fuzzers only set User-Agent/Referer per request, so these survive the merge.
    if for_target:
        session.headers.update(target_headers())
        session.cookies.update(target_cookies())

    return session
