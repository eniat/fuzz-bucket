from __future__ import annotations

import logging
import threading
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlparse

import requests

from ..core.base_fuzzer import AbstractFuzzer, Found
from ..core.reporting import Finding
from ..runtime.context import AppContext, Config

log = logging.getLogger(__name__)

class TraversalPathFuzzer(AbstractFuzzer):
    """
        Fuzz the URL path using the payload
    """
    name: str = "path"

    def __init__(self, base_url: str, wordlist_path: str | Path | None = None, login_username: str | None = None,
                 login_password: str | None = None, login_path: str | None = None,
                 session: requests.Session | None = None, auth: bool | None = None,
                 bail_event: threading.Event | None = None, cfg: Config | None = None,
                 ctx: AppContext | None = None) -> None:

        super().__init__(base_url=base_url, session=session, wordlist_path=wordlist_path, bail_event=bail_event, cfg=cfg)
        if ctx is None:
            raise ValueError("Path Fuzzer requires an AppContext")
        self.ctx = ctx

        self.payloads = self.ctx.util.load_wordlist(self.wordlist_path) if self.wordlist_path is not None else []

        # results storage
        self.visited_paths: set = set()
        self.visited_fuzz_paths: set = set()
        self.vulnerable_paths: dict = {}
        self.lock = threading.Lock()
        self.interesting200: list = []
        self.interesting: list = []

        self.headers = {"User-Agent": self.cfg["http"]["user_agent"]}
        if self.cfg["http"]["add_referer"]:
            self.headers["Referer"] = self.base_url

        self.excluded_extensions = self.cfg["fuzz"]["excluded_extensions"]

        self.use_login(auth, login_username, login_password, login_path, "TraversalPathFuzzer")

        self.baseline: dict | None = None

    def prepare(self, ctx: Found) -> None:
        if self.baseline is None:
            self.baseline = self.ctx.base.get_baseline(self.session, self.base_url, self.headers)

    def _directory(self, path: str) -> str:
        """
            The path, cut where a file with an excluded extension starts
        """
        segments = path.strip("/").split("/")
        for i, segment in enumerate(segments):
            if any(segment.endswith(ext) for ext in self.excluded_extensions):
                return "/" if i == 0 else "/" + "/".join(segments[:i])
        return path

    def _bases(self, origin: str, path: str) -> list[str]:
        """
            Where to graft the payload. Appending to the whole path finds a
            "/download/" directory sink; but a traversal parameter usually sits
            in the *last* segment (/files/report.pdf), so also fuzz with that
            final filename segment replaced. Without this, .../files/report.pdf
            keeps report.pdf in the path and an encoded ../ climb lands one
            level too deep and misses.

            Scope/denylist gate the DIRECTORY being fuzzed, not each payload
            URL. A traversal payload legitimately contains ../ and targets like
            etc/passwd; judging the payload URL made canonicalisation collapse
            it to /etc/passwd and the generic "passwd" denylist drop every real
            payload, so nothing was ever sent. --scope, --exclude and "don't
            walk to the site root when scoped to a sub-path" still apply, via
            the directory: run() is called per parent, so an out-of-scope
            parent is skipped here.
        """
        bases = [path if path.endswith("/") else path + "/"]
        segs = [s for s in path.split("/") if s]
        if segs and "." in segs[-1]:
            bases.append("/".join(["", *segs[:-1], ""]))
        return [b for b in dict.fromkeys(bases) if self.ctx.scope.allows_url(f"{origin}{b}")]

    def _is_new(self, target_url: str) -> bool:
        """
            Whether this request was not sent yet. Compared as it goes out:
            requests resolves a plain ../ before sending, so many entries end
            up as the very same request.
        """
        try:
            sent_url = requests.Request("GET", target_url).prepare().url
        except (requests.RequestException, ValueError):
            sent_url = target_url

        with self.lock:
            if sent_url in self.visited_paths:
                return False
            self.visited_paths.add(sent_url)
            return True

    def run(self, ctx: Found = None, path: str | None = None) -> list[Finding]:
        """
            Fuzz the URL path using the payload
        """
        parsed = urlparse(self.base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        path = self._directory(parsed.path or "/" if path is None else path)

        if self.baseline is None:
            self.prepare(None)

        normalized_path = str(PurePosixPath(path))
        with self.lock:
            if normalized_path in self.visited_fuzz_paths:
                return []
            self.visited_fuzz_paths.add(normalized_path)

        bases = self._bases(origin, path)
        batch = []
        same = 0        # entries that would only repeat a request

        for payload in self.payloads if bases else ():
            # If bail on first then bail
            if self.bailed():
                break
            # Append to the directory and, for a file-like tail, in its place too
            for base_path in bases:
                target_url = f"{origin}/{(base_path + payload).lstrip('/')}"
                if not self._is_new(target_url):
                    same += 1
                    continue
                meta = {"payload": payload, "kind": "path", "fuzzed_path": base_path}
                batch.append(("GET", target_url, {"headers": self.headers, "page": f"{origin}{base_path}"}, meta))

        if same:
            self.ctx.util.status(f"[*] Path fuzzing {path}: {same} wordlist entries become a request that is already "
                                 f"sent (a plain ../ is resolved first), so {len(batch)} were tested")

        # Execute via base helper
        return self.run_batch(batch, concurrency=self.cfg["concurrency"]["max_workers"])


    def analyze_response(self, response: requests.Response, meta: dict[str, Any]) -> Finding | None:
        """
            Analyze the responses and return findings
        """
        result_type, indicator = self.ctx.dete.detect_path_traversal(response, self.baseline)
        status_c = response.status_code
        meta = meta or {}
        payload = meta.get("payload")

        # Skip if too similar
        if result_type == "skip_similar":
            return None

        # If an interesting_200 then add to results
        if result_type == "interesting_200":
            result = Finding(
                type="interesting_200",
                url=response.url,
                method="GET",
                payload=payload,
                status_code=status_c,
                response_snippet=(response.text or "")[:200]
            )
            result.bail = False
            with self.lock:
                self.interesting200.append(result)

            return result

        # If an interesting then add to results
        if result_type == "interesting":
            res = Finding(
                type="interesting",
                url=response.url,
                method="GET",
                payload=payload,
                status_code=status_c,
                indicator=indicator
            )
            res.bail = False
            with self.lock:
                self.interesting.append(res)
            return res

        # If vulnerability hit add to results
        if result_type in ("vulnerable", "suspicious"):
            # First timer
            res_type = "path"
            res = Finding(
                type=res_type,
                url=response.url,
                method="GET",
                payload=payload,
                status_code=status_c,
                indicator=indicator
            )
            res.bail = result_type == "vulnerable"
            res.fuzzed_path = meta.get("fuzzed_path")
            if result_type == "suspicious":
                res.confidence = "tentative"
            with self.lock:
                key = (response.url.split("?", 1)[0], indicator, res_type)
                self.vulnerable_paths[key] = res
            return res

        return None
