from __future__ import annotations

import logging
import threading
from typing import TYPE_CHECKING, Any

from ..core.baseline import baseline_values
from .sqli_common import ResponseSQLiFuzzer

if TYPE_CHECKING:
    from ..core.base_fuzzer import Found

log = logging.getLogger(__name__)


class InjSQLFuzzer(ResponseSQLiFuzzer):
    """
        Takes the forms retrieved by the crawler and fuzzes them for SQLi vulnerabilities
    """
    name: str = "sqli"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # The second baseline is the same for every response of a target, so
        # it is fetched once per target and run, not once per response.
        self._fresh_baselines: dict = {}
        self._fresh_lock = threading.Lock()

    def prepare(self, ctx: Found) -> None:
        with self._fresh_lock:
            self._fresh_baselines.clear()
        super().prepare(ctx)

    def _fresh_baseline(self, meta: dict[str, Any]) -> tuple[str, int]:
        """
            The "second baseline" used to reject false positives, cached per
            (url, method, values sent)
        """
        url, method, target = meta["origin_url"], meta["method"], meta["target"]
        fields, values = meta.get("fields") or [], meta.get("values")
        key = (url, method, repr(sorted(baseline_values(fields, values, target).items())))
        with self._fresh_lock:
            cached = self._fresh_baselines.get(key)
        if cached is not None:
            return cached

        result = self.ctx.base.sqli_baseline(self.session, url, method, list(fields),
                                             headers=self.headers, values=values, target=target)
        with self._fresh_lock:
            # setdefault: if another thread fetched it first, reuse that one.
            return self._fresh_baselines.setdefault(key, result)

    def explained(self, signal: str, body: str, status_c: int, meta: dict[str, Any]) -> bool:
        """
            A second baseline shows the same thing
        """
        base_text, base_status = meta.get("base_text") or "", meta.get("base_status")
        fresh_text, fresh_status = self._fresh_baseline(meta)
        if signal == "error":
            # An error of its own only explains this one when it is the same
            errs, _ = self.ctx.dete.detect_sql_error(fresh_text, base_text)
            is_new, _ = self.ctx.dete.detect_sql_error(body, f"{base_text}\n{fresh_text}")
            same = (errs and not is_new) or (fresh_status >= 500 and fresh_status != base_status)
        else:
            same = fresh_status != base_status or self.ctx.dete.detect_sqli_diff(base_text, fresh_text or "", payload=None)
        if same:
            log.debug("Second baseline matched (%s) false positive", meta.get("origin_url"))
        return bool(same)
