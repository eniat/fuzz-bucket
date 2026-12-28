from concurrent.futures import ThreadPoolExecutor
from typing import Any

from ..core.base_crawler import merge_value_set, record_form
from .dynamic_crawler import DynamicCrawler
from .static_crawler import StaticCrawler


class BothCrawler:
    """
        Wrapper for running both Crawlers
    """
    name = "both"

    def __init__(self, **kwargs: Any) -> None:
        self.ctx = kwargs.get("ctx")
        self.static = StaticCrawler(**kwargs)
        self.dynamic = DynamicCrawler(**kwargs)

    def run(self, start_url: str, ctx: Any = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        # Run both in parallel to speed up
        with ThreadPoolExecutor(max_workers=2) as ex:
            static = ex.submit(self.static.run, start_url, ctx)
            dynamic = ex.submit(self.dynamic.run, start_url, ctx)
            s_end, s_forms = static.result()
            d_end, d_forms = dynamic.result()

        # merge retrieved endpoints, keeping each distinct value-set (bounded)
        cap = 3
        e_map: dict[tuple[str, str], dict] = {}
        for src in (s_end, d_end):
            for end in src:
                key = (end["url"], end["method"])
                slot = e_map.setdefault(key, {"params": set(), "valuesets": []})
                slot["params"].update(end.get("params", []))
                merge_value_set(slot["valuesets"], end.get("values") or {}, cap)

        endpoints = []
        for (url, meth), slot in e_map.items():
            params = sorted(slot["params"])
            seen: set = set()
            for vs in (slot["valuesets"] or [{}]):
                k = tuple(sorted((p, vs.get(p, "")) for p in params))
                if k in seen:
                    continue
                seen.add(k)
                endpoints.append({"url": url, "method": meth, "params": params, "values": dict(vs)})

        # merge retrieved forms. Static values are generally more complete, the
        # dynamic ones fill gaps
        merged: dict = {}
        for form in [*s_forms, *d_forms]:
            record_form(merged, form, getattr(self.ctx, "scope", None))

        return endpoints, list(merged.values())
