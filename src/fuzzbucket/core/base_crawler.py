from abc import ABC, abstractmethod
from urllib.parse import parse_qs

from ..runtime import throttle
from ..runtime.context import AppContext
from ..runtime.throttle import build_session
from .utility import get_cfg

cfg = get_cfg()

class BaseCrawler(ABC):

    def __init__(self, *, max_pages=None, rate_limit=None, headless=None, auth=False, login_username=None, login_password=None, login_path=None, ctx: AppContext | None = None):
        self.ctx = ctx
        if self.ctx is None:
            raise ValueError("Crawler requires an AppContext")

        # Crawler settings
        self.max_pages = max_pages if max_pages is not None else cfg["crawler"]["max_pages_default"]
        resolved_rate = rate_limit if rate_limit is not None else cfg["crawler"]["rate_limit_default"]
        # The shared adapter already paces every request when a global rate is
        # set, so drop the crawler's own per-page sleep then to avoid doubling it.
        self.rate_limit = 0.0 if throttle.limiter().min_interval > 0 else resolved_rate
        self.headless = headless if headless is not None else cfg["crawler"]["headless_default"]

        self.auth = auth
        self.login_username = login_username
        self.login_password = login_password
        self.login_path = login_path

        # Storage for results
        self.discovered_endpoints: list = []
        self.discovered_forms: list = []
        self.endpoint_values: dict = {}

        mw = int(cfg["concurrency"]["max_workers"])
        # Shared throttled adapter: rate limiting, retries and 429 back off
        self.session = build_session(pool_size=mw)


    def note_endpoint(self, endpoints_map, path, query):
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

    def in_scope(self, url):
        """
            Whether the crawler may follow/submit this URL. Honours scope
            include/exclude and always avoids logout links.
        """
        sc = getattr(self.ctx, "scope", None)
        return sc.crawl_allows(url) if sc is not None else True

    @ abstractmethod
    def run(self, start_url, ctx):
        """
            Returns the endpoints and forms after crawling
        """
        return
