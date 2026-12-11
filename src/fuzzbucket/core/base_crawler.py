from abc import ABC, abstractmethod

from .utility import get_cfg
from ..runtime import throttle
from ..runtime.throttle import buildSession
from ..runtime.context import AppContext

cfg = get_cfg()

class BaseCrawler(ABC):

    def __init__(self, *, maxPages=None, rateLimit=None, headless=None, auth=False, loginUsername=None, loginPassword=None, loginPath=None, ctx: AppContext | None = None):
        self.ctx = ctx
        if self.ctx is None:
            raise ValueError("Crawler requires an AppContext")

        # Crawler settings
        self.maxPages = maxPages if maxPages is not None else cfg["crawler"]["max_pages_default"]
        resolvedRate = rateLimit if rateLimit is not None else cfg["crawler"]["rate_limit_default"]
        # The shared adapter already paces every request when a global rate is
        # set, so drop the crawler's own per-page sleep then to avoid doubling it.
        self.rateLimit = 0.0 if throttle.LIMITER.minInterval > 0 else resolvedRate
        self.headless = headless if headless is not None else cfg["crawler"]["headless_default"]

        self.auth = auth
        self.loginUsername = loginUsername
        self.loginPassword = loginPassword
        self.loginPath = loginPath

        # Storage for results
        self.discoveredEndpoints = []
        self.discoveredForms = []

        mw = int(cfg["concurrency"]["max_workers"])
        # Shared throttled adapter: rate limiting, retries and 429 back off
        self.session = buildSession(poolSize=mw)


    def inScope(self, url):
        """
            Whether the crawler may follow/submit this URL. Honours scope
            include/exclude and always avoids logout links.
        """
        sc = getattr(self.ctx, "scope", None)
        return sc.crawl_allows(url) if sc is not None else True

    @ abstractmethod
    def run(self, startUrl, ctx):
        """
            Returns the endpoints and forms after crawling
        """
        return