"""
    What the two XSS form fuzzers share: which fields of a form to fuzz, and
    the request that carries a payload in one of them.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

if TYPE_CHECKING:
    from ..runtime.context import Utility

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class FormTarget:
    url: str
    method: str
    fields: list[str]
    fuzz_fields: list[str]
    values: dict[str, Any]


def form_target(form: dict[str, Any], origin: str, util: Utility) -> FormTarget | None:
    """
        A crawled form as a FormTarget, or None when there is nothing to fuzz
    """
    url = form.get("url")
    fields = form.get("form_fields") or []
    if not url or not fields:
        log.debug("Skipping invalid form object (url/fields missing): %s", form)
        return None
    if not url.startswith("http"):
        url = f"{origin}{url}"

    # -p restricts which fields are fuzzed; others still get sent
    fuzz_only = form.get("fuzz_only")
    fuzz_fields = [f for f in fields if (f in fuzz_only if fuzz_only else util.is_fuzzable_field(f))]
    if not fuzz_fields:
        log.debug("No fuzzable fields for form %s", url)
        return None
    return FormTarget(url, (form.get("method") or "POST").upper(), fields, fuzz_fields, form.get("values") or {})


def plain_values(target: FormTarget, util: Utility, page_html: str) -> dict[str, Any]:
    """
        What the form sends without a payload, the submit button of a POST form
        included
    """
    values = {f: target.values.get(f, "test") for f in target.fields}
    return util.auto_submits(page_html, values) if target.method == "POST" else values


def form_request(target: FormTarget, values: dict[str, Any], field: str, marked: str,
                 encoded: str) -> tuple[str, str, dict[str, Any]]:
    """
        (method, url, request arguments) with the payload in one field only, so
        a hit is attributed to the field that carried it and a payload cannot
        break the validation of the field next to it
    """
    if target.method == "POST":
        return "POST", target.url, {"data": {**values, field: marked}, "csrf_skip": [field]}

    # A captured value can hold & or #, which would cut it short
    params = {k: quote(str(v), safe="") for k, v in values.items()}
    params[field] = encoded
    query = "&".join(f"{quote(str(k), safe='')}={v}" for k, v in params.items())
    return "GET", f"{target.url}{'&' if '?' in target.url else '?'}{query}", {}
