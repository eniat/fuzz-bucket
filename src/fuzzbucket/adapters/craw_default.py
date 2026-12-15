from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any, cast

from ..crawler.dynamic_crawler import DynamicCrawler
from ..crawler.static_crawler import StaticCrawler
from ..runtime.ports import Crawler, CrawService


class BothCrawler:
    """
        Wrapper for running both Crawlers
    """
    name = "both"

    def __init__(self, **kwargs: Any) -> None:

        self.static = StaticCrawler(**kwargs)
        self.dynamic = DynamicCrawler(**kwargs)

    def run(self, start_url: str, ctx=None):
        # Run both in parallel to speed up
        with ThreadPoolExecutor(max_workers=2) as ex:
            static = ex.submit(self.static.run, start_url, ctx)
            dynamic = ex.submit(self.dynamic.run, start_url, ctx)
            s_end, s_forms = static.result()
            d_end, d_forms = dynamic.result()

        # merge retreived endpoints
        e_map: dict[tuple[str,str], set[str]] = {}

        for src in (s_end, d_end):
            for end in src:
                key = (end["url"], end["method"])

                e_map.setdefault(key, set()).update(end.get("params", []))

        endpoints = [{"url": url, "method": meth, "params": sorted(list(params))}for (url, meth), params in e_map.items()]

        # merge retrieved forms
        f_map: dict[tuple[str,str], set[str]] = {}

        for src in (s_forms, d_forms):
            for form in src:
                key = (form["url"], form["method"])

                f_map.setdefault(key, set()).update(form.get("form_fields", []))

        forms = [{"url": url, "method": meth, "form_fields": sorted(list(forms))}for (url, meth), forms in f_map.items()]

        return endpoints, forms


class DefaultCraw(CrawService):
    """
        Wrapper for Crawlers
    """
    def __init__(self) -> None:
        self.reg: dict[str, Any] = {
            "static": StaticCrawler,
            "dynamic": DynamicCrawler,
            "both": BothCrawler
        }

    def has(self, kind: str) -> bool:
        return kind in self.reg

    def create(self, kind: str, **kwargs: Any) -> Crawler:  # type: ignore[override]
        factory = cast(Callable[..., Crawler], self.reg[kind])
        return factory(**kwargs)
