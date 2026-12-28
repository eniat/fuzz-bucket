from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from ..core.base_fuzzer import Found, given
from .sqli_common import ResponseSQLiFuzzer


class ParamSQLFuzzer(ResponseSQLiFuzzer):
    """
        Takes the endpoints retrieved by the crawler and fuzzes them for SQLi vulnerabilities
    """
    name: str = "sqli_param"

    def candidates(self, ctx: Found) -> Iterator[tuple[Any, str, list[str], dict[str, Any]]]:
        """
            The endpoints with parameters
        """
        for ep in given(ctx, "endpoints"):
            if isinstance(ep, dict):
                yield ep.get("url"), "GET", list(ep.get("params") or []), ep

    def explained(self, signal: str, body: str, status_c: int, meta: dict[str, Any]) -> bool:
        """
            A page that hardly changed is the same page
        """
        if signal == "error" or status_c != meta.get("base_status"):
            return False
        base_text = meta.get("base_text") or ""
        delta = abs(len(body) - len(base_text))
        return delta < 40 and delta / max(1, len(base_text)) < 0.02
