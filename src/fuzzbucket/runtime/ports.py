from collections.abc import Sequence
from pathlib import Path
from typing import Any, Optional, Protocol

import requests
from requests import Response

from ..core.reporting import Finding


class AuthService(Protocol):
    """
        Port for Auth.py
    """
    def http_login(self, session: requests.Session, start_url: str, username: str,
                   password: str, login_path: str | None = None,
                   selectors: dict[str, str] | None = None,
                   headers: dict[str, str] | None = None) -> bool: ...

    def selenium_login(self, driver: Any, base_url: str, username: str,
                       password: str, login_path: str | None = None,
                       selectors: dict[str, str] | None = None) -> bool: ...

    def build_sessions(self, auth: bool, username: str | None, password: str | None,
                       start_url: str, login_path: str | None,
                       desired_tasks: int | None = None,
                       threads_per_sess: int | None = None,
                       max_sess: int | None = None,
                       pool_headroom: float = 0.25) -> Sequence[requests.Session]: ...

class UtilService(Protocol):
    """
        Port for Utility.py
    """
    def status(self, msg: str, *args: Any) -> None: ...

    def extract_identifier(self, element: Any) -> str | None: ...
    def is_fuzzable_field(self, field: str | None) -> bool: ...

    def load_wordlist(self, path_or_list: Any) -> list[str]: ...
    def sort_wordlist(self, name_or_path: Any) -> Path: ...

    def collapse_duplicates(self, items: list[Finding]) -> list[Finding]: ...

    def auto_submits(self, html: str, params: dict[str, str]) -> dict[str, str]: ...
    def get_directories(self, path: str) -> str: ...
    def get_parents(self, path: str) -> list[str]: ...

    def is_blind_payload(self, payload: str | None) -> bool: ...
    def build_boolean_payloads(self) -> list[tuple[str, str]]: ...
    def expand_time_token(self, payload: str | None, seconds: int | float = ...) -> str: ...

    def canary(self, payload: str | None, token: str) -> str: ...

class DeteService(Protocol):
    """
        Port for Detection.py
    """
    def detect_xss(self, body: str, token: str) -> tuple[bool, str | None]: ...

    def detect_sql_error(self, body: str) -> tuple[bool, str | None]: ...

    def detect_sqli_blind(self, base_ms: float, test_ms: float,
                          threshold_ms: int | None = None,
                          factor: float | None = None) -> bool: ...

    def detect_sqli_diff(self, base_html: str, html: str,
                         is_not_sqli_blind: bool = True,
                         true: str | None = None,
                         false: str | None = None,
                         payload: str | None = None) -> bool: ...

    def detect_path_traversal(self, response: "Response",
                              baseline: dict | None = None,
                              similarity_skip_threshold: float | None = None
                              ) -> tuple[str, Any | None]: ...

class BaseService(Protocol):
    """
        Port for Baseline.py
    """
    def baseline_form(self,session: requests.Session, url: str, headers: dict[str, str] | None = None) -> dict[str, str] : ...

    def get_baseline(self,session: requests.Session, url: str, headers: dict[str, str] | None = None) -> dict[str, str] : ...

    def sqli_baseline(self,session: requests.Session, endpoint : str, method: str , field: list[str],
                      util: "UtilService", headers: dict[str, str] | None = None,
                      values: dict[str, str] | None = None, target: str | None = None) -> tuple[str, int] :...

    def get_blind_baseline(self,session: requests.Session, endpoint : str, method: str , field: list[str],
                           util: "UtilService", probes: int | None, headers: dict[str, str] | None = None,
                           values: dict[str, str] | None = None, target: str | None = None) -> float :...

class ProbService(Protocol):
    """
        Port for Probes.py
    """
    def probe_reactivity(self, session: requests.Session, url: str, method: str, fields: list[str],
                         fuzz_field: list[str], dete: Optional["DeteService"] = None, headers: dict[str, str] | None = None,
                         values: dict[str, str] | None = None) -> bool:...

    def probe_reactivity_verdict(self, session: requests.Session, url: str, method: str, fields: list[str],
                                 fuzz_field: list[str], dete: Optional["DeteService"] = None, headers: dict[str, str] | None = None,
                                 values: dict[str, str] | None = None) -> dict:...

    def probe_dom(self, driver: Any, token_low: str) -> dict[str, bool]:...

    def probe_reflexivity(self, session: requests.Session, url: str, method: str, fields: list[str], fuzz_field: str,
                          token: str, headers: dict[str, str] | None = None,
                          values: dict[str, str] | None = None) -> bool: ...

class RepoService(Protocol):
    """
        Port for Reporting.py
    """
    def crawler_print(self, endpoints: list[dict] | None, forms: list[dict] | None, output_to_file: bool = False,
                      file_name: str = "crawler-output.txt") -> None: ...

class Fuzzer(Protocol):
    """
        Port for the fuzzers
    """
    name: str

    def prepare(self, ctx : Any) -> None: ...

    def run(self, ctx: Any | None = None, **kwargs: Any) -> list[Finding]: ...

class FuzzService(Protocol):
    """
        Factory for the fuzzers
    """
    def create(self, kind: str, **kwargs: Any) -> Fuzzer: ...

    def has(self, kind: str) -> bool: ...

class Crawler(Protocol):
    """
        Port for the Crawlers
    """
    name: str

    def run(self, start_url: str, ctx: Any | None = None, **kwargs: Any) -> tuple[list[dict], list[dict]]: ...

class CrawService(Protocol):
    """
        Factory for the Crawlers
    """
    def create(self, kind: str, **kwargs: Any) -> Crawler: ...

    def has(self, kind: str) -> bool: ...
