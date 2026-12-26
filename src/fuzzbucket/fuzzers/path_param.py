import logging
import threading
from urllib.parse import quote, urlparse

from ..core.base_fuzzer import AbstractFuzzer
from ..core.reporting import Finding
from ..runtime.context import AppContext

log = logging.getLogger(__name__)

class ParamPathFuzzer(AbstractFuzzer):
    """
        Fuzz query params
    """
    name: str = "param"

    def __init__(self, base_url, wordlist_path=None, login_username=None, login_password=None,login_path=None, session=None, auth=None, bail_event=None,cfg=None, param=None, ctx: AppContext | None = None):

        super().__init__(base_url=base_url, session=session, wordlist_path=wordlist_path, bail_event=bail_event, cfg=cfg)
        self.ctx = ctx
        self.param = param
        if self.ctx is None:
            raise ValueError("Param Fuzzer requires an AppContext")

        self.payloads = self.ctx.util.load_wordlist(self.wordlist_path) if self.wordlist_path is not None else []

        # results storage
        self.vulnerable_paths: dict = {}
        self.lock = threading.Lock()

        self.headers = {"User-Agent": self.cfg["http"]["user_agent"]}
        if self.cfg["http"]["add_referer"]:
            self.headers["Referer"] = self.base_url

        self.use_login(auth, login_username, login_password, login_path, "ParamPathFuzzer")

        self.baseline = None


    def prepare(self, ctx):
        if self.baseline is None:
            self.baseline = self.ctx.base.get_baseline(self.session, self.base_url, self.headers) or {}
            # The page itself with a harmless value too: whatever it always
            # shows is not something a payload read
            normal = self.send_request("GET", self.base_url.replace("FUZZ", "1"), headers=self.headers)
            if normal is not None:
                self.baseline = {**self.baseline,
                                 "content": (self.baseline.get("content") or "") + "\n" + (normal.text or "")}


    def run(self, ctx=None):
        """
            Fuzz query params
        """
        parsed = urlparse(self.base_url)

        if "FUZZ" not in parsed.query:
            self.ctx.util.status("[-] No 'FUZZ' keyword found")
            return []

        if not self.payloads:
            return []

        if self.baseline is None:
            self.prepare(None)

        base_no_query = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        original_query = parsed.query

        batch = []

        for raw in self.payloads:
            if self.bail_event and self.bail_event.is_set():
                break
            enc = quote(raw, safe="")
            # Replace FUZZ with the payload
            fuzzed_query = original_query.replace("FUZZ", enc)

            full_url = f"{base_no_query}?{fuzzed_query}"

            meta = {"payload": raw, "kind": "params", "template": original_query}
            batch.append(("GET", full_url, {"headers": self.headers}, meta))

        # Execute via base helper
        findings = self.run_batch(batch, concurrency=self.cfg["concurrency"]["max_workers"])

        return findings


    def analyze_response(self, response, meta):
        """
            Analyze the responses and return findings
        """
        result_type, indicator = self.ctx.dete.detect_path_traversal(response, self.baseline)

        if result_type not in ("vulnerable", "suspicious"):
            return None

        meta = meta or {}
        payload = meta.get("payload")

        # If vulnerability hit add to results
        res = Finding(
            type="param",
            url=response.url.split("?", 1)[0],
            method="GET",
            param=self.param,
            payload=payload,
            status_code=response.status_code,
            indicator=indicator
        )
        if result_type == "suspicious":
            res.confidence = "tentative"
        with self.lock:
            key = (response.url.split("?", 1)[0], indicator, "param", self.param)
            self.vulnerable_paths[key] = res
        res.bail = result_type == "vulnerable"
        return res
