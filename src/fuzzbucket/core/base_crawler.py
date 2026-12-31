from __future__ import annotations

import logging
import re
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any, NamedTuple
from urllib.parse import parse_qs, urldefrag, urljoin, urlparse

from ..runtime import pacing, runstate
from ..runtime.context import AppContext
from ..runtime.sessions import build_session
from .utility import get_cfg

if TYPE_CHECKING:
    from ..core.scope import Scope

cfg = get_cfg()
log = logging.getLogger(__name__)

# (URL, its parameters) and the parameters seen on it
EndpointsMap = dict[tuple[str, str], set[str]]


def merge_value_set(valuesets: list[dict[str, str]], value_set: dict[str, str], cap: int = 3) -> None:
    """
        Add a query value-set to the list, merging it into a compatible one
        (none of its shared parameters has a different value) so complementary
        partial observations of one endpoint are unioned, while a parameter seen
        with two different values is kept as a separate routing variant.
    """
    if not value_set:
        return
    for existing in valuesets:
        if all(existing.get(k) == v for k, v in value_set.items() if k in existing):
            existing.update(value_set)
            return
    if len(valuesets) < cap:
        valuesets.append(dict(value_set))


def absolute(page_url: str, link: str) -> str | None:
    """
        A link as an absolute URL without its #fragment, or None for one that
        is no URL at all (http://[broken): one bad link must not end the crawl.
    """
    try:
        url = urldefrag(urljoin(page_url, link))[0]
        urlparse(url)
        return url
    except ValueError:
        log.debug("ignoring the broken link %r on %s", link, page_url)
        return None


def store_form_value(values: dict[str, Any], name: str, value: str | list[str]) -> None:
    """Retain repeated successful controls as a multi-value form field."""
    if name not in values:
        values[name] = value
        return
    previous = values[name]
    previous_values = previous if isinstance(previous, list) else [previous]
    new_values = value if isinstance(value, list) else [value]
    values[name] = previous_values + new_values


class Control(NamedTuple):
    """One control of a form: what a browser sends for it, and whether it would."""
    name: str               # what to fuzz it as: its name, else an id or placeholder
    kind: str               # text, password, fixed (hidden, select, box) or button
    value: Any = None       # None when nothing was captured
    label: str = ""         # the text on a button
    sent: bool = True       # not for an unchecked, disabled or nameless one
    target: bool = True     # not for a field named by a UI framework (junk_keywords)


def record_form(forms: dict[tuple[str, str], dict[str, Any]], form: dict[str, Any],
                scope: Scope | None = None) -> None:
    """
        Keep a form to fuzz in forms, by address. Forms with the same address
        are one target, as long as the gate judges them alike: the "Delete" form
        of a page must not take its "Save" form off the list, or be merged into it.
    """
    key = (form["url"], form["method"])
    known = forms.get(key)
    if known is None:
        forms[key] = {**form, "values": dict(form.get("values") or {})}
        return
    if scope is not None and scope.denies_fields(known) != scope.denies_fields(form):
        if scope.denies_fields(known):
            forms[key] = form
        return
    # One button is enough, and a second one would be fuzzed as a field
    extra = set(form.get("submit_fields") or []) - set(known["submit_fields"]) if known["submit_fields"] else set()
    known["submit_fields"] = known["submit_fields"] or form.get("submit_fields") or []
    known["form_fields"] = sorted({*known["form_fields"], *form["form_fields"]} - extra)
    known["labels"] = sorted({*(known.get("labels") or []), *(form.get("labels") or [])})
    for name, value in (form.get("values") or {}).items():
        if name not in extra:
            known["values"].setdefault(name, value)


class BaseCrawler(ABC):

    def __init__(self, *, max_pages: int | None = None, rate_limit: int | None = None, headless: bool | None = None,
                 auth: bool = False, login_username: str | None = None, login_password: str | None = None,
                 login_path: str | None = None, ctx: AppContext | None = None) -> None:
        if ctx is None:
            raise ValueError("Crawler requires an AppContext")
        self.ctx = ctx

        # Crawler settings
        self.max_pages = max_pages if max_pages is not None else cfg["crawler"]["max_pages_default"]
        resolved_rate = rate_limit if rate_limit is not None else cfg["crawler"]["rate_limit_default"]
        # The shared adapter already paces every request when a global rate is
        # set, so drop the crawler's own per-page sleep then to avoid doubling it.
        self.rate_limit = 0.0 if pacing.limiter().min_interval > 0 else resolved_rate
        self.headless = headless if headless is not None else cfg["crawler"]["headless_default"]

        self.auth = auth
        self.login_username = login_username
        self.login_password = login_password
        self.login_path = login_path

        # Storage for results
        self.discovered_endpoints: list = []
        self.discovered_forms: list = []
        self.forms: dict = {}           # (url, method) -> what record_form kept
        self.endpoint_values: dict = {}
        # Distinct query value-sets seen per endpoint, so a routing parameter
        # whose value selects different content (page=a vs page=b) is fuzzed
        # with each value, not only the first one observed.
        self.endpoint_valuesets: dict = {}
        self.valueset_cap = 3

        mw = int(cfg["concurrency"]["max_workers"])
        # Shared throttled adapter: rate limiting, retries and 429 back off
        self.session = build_session(pool_size=mw)


    def note_endpoint(self, endpoints_map: EndpointsMap, path: str, query: str) -> None:
        """
            Record a GET endpoint with its query parameters and the first value
            seen for each, so fuzzing one parameter keeps the others real
            (/item?id=5&lang=en is tested with lang=en, not lang=1).
        """
        found = parse_qs(query or "", keep_blank_values=True)
        endpoints_map.setdefault((path, "GET"), set()).update(found)
        values = self.endpoint_values.setdefault((path, "GET"), {})
        for name, vals in found.items():
            values.setdefault(name, vals[0])
        self._record_valueset((path, "GET"), {name: vals[0] for name, vals in found.items()})

    def _record_valueset(self, key: tuple[str, str], value_set: dict[str, str]) -> None:
        """Keep a bounded set of the distinct query value-sets seen for an endpoint."""
        merge_value_set(self.endpoint_valuesets.setdefault(key, []), value_set, self.valueset_cap)

    def build_endpoint_dicts(self, endpoints_map: EndpointsMap) -> list[dict[str, Any]]:
        """
            One endpoint dict per distinct observed value-set, so a parameter
            whose value routes to different content is tested with each value.
            Endpoints seen with a single value-set yield one dict, as before.
        """
        out = []
        for (path, method), params in endpoints_map.items():
            names = sorted(params)
            base_values = dict(self.endpoint_values.get((path, method), {}))
            sets = self.endpoint_valuesets.get((path, method)) or [base_values]
            seen = set()
            for value_set in sets:
                values = {**base_values, **value_set}
                key = tuple(sorted((p, values.get(p, "")) for p in names))
                if key in seen:
                    continue
                seen.add(key)
                out.append({"url": path, "method": method, "params": names, "values": values})
        return out

    def form_as_sent(self, url: str, method: str, controls: list[Control]) -> tuple[dict[str, Any], dict[str, Any]]:
        """
            The form as one visitor would send it. Only one button goes with a
            form, so pick the first the denylist does not cover: "Save", not
            "Save" and "Delete" together. Its text and the values nobody types
            (hidden fields, chosen options) say what the form does, so the
            scope gate gets them too, as labels.
        """
        scope = getattr(self.ctx, "scope", None)
        buttons = [c for c in controls if c.kind == "button"]
        button = next((b for b in buttons if scope is None or not scope.denies_text(f"{b.name} {b.label}")),
                      buttons[0] if buttons else None)
        controls = [c for c in controls if c.name and (c.kind != "button" or c is button)]

        data: dict = {}         # what a browser sends
        for c in controls:
            if c.sent and c.value is not None:
                store_form_value(data, c.name, c.value)
        values = dict(data)
        for c in controls:
            # The fuzzer sends every field, so an unchecked one needs a value too
            if c.value is not None:
                values.setdefault(c.name, c.value)

        # An address or a token says nothing about what the form does
        fixed = [v for c in controls if c.kind == "fixed" and c.name in values
                 for v in (values[c.name] if isinstance(values[c.name], list) else [values[c.name]])
                 if re.fullmatch(r"[\w\-.: ]{1,40}", str(v))]
        return {
            "url": url, "method": method,
            "form_fields": sorted({c.name for c in controls if c.target}),
            "submit_fields": [button.name] if button and button.name else [],
            "values": values,
            "labels": sorted({*fixed, *([button.label] if button else [])}),
        }, data

    def keep_form(self, url: str, method: str, controls: list[Control]) -> tuple[dict[str, Any], dict[str, Any]]:
        """
            Record a form of a page. Returns (form, data a browser would send).
        """
        form, data = self.form_as_sent(url, method, controls)
        record_form(self.forms, form, getattr(self.ctx, "scope", None))
        return form, data

    def form_address(self, action: str, method: str, page_url: str, domain: str,
                     base: str | None = None) -> str | None:
        """
            The address a form is sent to, or None for another host. A POST
            keeps its action's query (/do?act=save), a GET form replaces it.
            Without an action it goes to the page, whatever its <base> says.
        """
        named = bool(action) and not action.startswith("javascript:")
        target = absolute(base or page_url, action) if named else absolute(page_url, "")
        if target is None or urlparse(target).netloc != domain:
            return None
        parts = urlparse(target)
        if parts.scheme == "http" and urlparse(page_url).scheme == "https":
            # Its fields and the session would go out in the clear
            runstate.problem("a form on an https page is sent over http, so it was not tested")
            return None
        url = f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"
        if method == "POST" and parts.query:
            url += "?" + parts.query
        return url

    def in_scope(self, url: str) -> bool:
        """
            Whether the crawler may follow/submit this URL. Honours scope
            include/exclude and always avoids logout links.
        """
        sc = getattr(self.ctx, "scope", None)
        return sc.crawl_allows(url) if sc is not None else True

    @ abstractmethod
    def run(self, start_url: str, ctx: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """
            Returns the endpoints and forms after crawling
        """
