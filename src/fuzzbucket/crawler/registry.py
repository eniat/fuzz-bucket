from typing import Any

from .both_crawler import BothCrawler
from .dynamic_crawler import DynamicCrawler
from .static_crawler import StaticCrawler

CRAWLERS: dict[str, Any] = {
    "static": StaticCrawler,
    "dynamic": DynamicCrawler,
    "both": BothCrawler,
}


def create(kind: str, **kwargs: Any) -> Any:
    """
        Build the crawler for a --crawler-mode
    """
    return CRAWLERS[kind](**kwargs)
