import requests

from requests import Response
from pathlib import Path
from typing import Protocol, Optional, Any, Sequence, Tuple

from ..core.reporting import Finding

class AuthService(Protocol):
    """
        Port for Auth.py
    """
    def http_login(self, session: requests.Session, start_url: str, username: str,
                   password: str, login_path: Optional[str] = None,
                   selectors: Optional[dict[str,str]] = None,
                   headers: Optional[dict[str,str]] = None) -> bool: ...

    def selenium_login(self, driver: Any, base_url: str, username: str,
                       password: str, login_path: Optional[str] = None,
                       selectors: Optional[dict[str,str]] = None) -> bool: ...

    def build_sessions(self, auth: bool, username: Optional[str], password: Optional[str],
                       start_url: str, login_path: Optional[str],
                       desired_tasks: Optional[int] = None,
                       threads_per_sess: Optional[int] = None,
                       max_sess: Optional[int] = None,
                       pool_headroom: float = 0.25) -> Sequence[requests.Session]: ...

class UtilService(Protocol):
    """
        Port for Utility.py
    """
    def status(self, msg: str, *args: Any) -> None: ...

    def extract_identifier(self, element: Any) -> Optional[str]: ...
    def is_fuzzable_field(self, field: Optional[str]) -> bool: ...

    def load_wordlist(self, path_or_list: Any) -> list[str]: ...
    def sort_wordlist(self, name_or_path: Any) -> Path: ...

    def collapse_duplicates(self, items: list[Finding]) -> list[Finding]: ...

    def auto_submits(self, html: str, params: dict[str, str]) -> dict[str, str]: ...
    def get_directories(self, path: str) -> str: ...
    def get_parents(self, path: str) -> list[str]: ...

    def is_blind_payload(self, payload: Optional[str]) -> bool: ...
    def build_boolean_payloads(self) -> list[tuple[str, str]]: ...
    def expand_time_token(self, payload: Optional[str], seconds: int | float = ...) -> str: ...

    def canary(self, payload: Optional[str], token: str) -> str: ...

class DeteService(Protocol):
    """
        Port for Detection.py
    """
    def detect_xss(self, body: str, token: str) -> Tuple[bool, Optional[str]]: ...

    def detect_sql_error(self, body: str) -> Tuple[bool, Optional[str]]: ...

    def detect_sqli_blind(self, base_ms: float, test_ms: float,
                          threshold_ms: Optional[int] = None,
                          factor: Optional[float] = None) -> bool: ...

    def detect_sqli_diff(self, base_html: str, html: str,
                         is_not_sqli_blind: bool = True,
                         true: Optional[str] = None,
                         false: Optional[str] = None,
                         payload: Optional[str] = None) -> bool: ...

    def detect_path_traversal(self, response: "Response",
                              baseline: Optional[dict] = None,
                              similarity_skip_threshold: Optional[float] = None
                              ) -> Tuple[str, Optional[Any]]: ...

class BaseService(Protocol):
    """
        Port for Baseline.py
    """
    def baseline_form(self,session: requests.Session, url: str, headers: Optional[dict[str,str]] = None) -> dict[str] : ...

    def get_baseline(self,session: requests.Session, url: str, headers: Optional[dict[str,str]] = None) -> dict[str, str] : ...

    def sqli_baseline(self,session: requests.Session, endpoint : str, method: str , field: list[str],
                      util: "UtilService", headers: Optional[dict[str,str]] = None) -> Tuple[str, int] :...

    def get_blind_baseline(self,session: requests.Session, endpoint : str, method: str , field: list[str],
                           util: "UtilService", probes: Optional[int], headers: Optional[dict[str,str]] = None) -> float :...

class ProbService(Protocol):
    """
        Port for Probes.py
    """
    def probe_reactivity(self, session: requests.Session, url: str, method: str, fields: list[str],
                         fuzz_field: list[str], dete: Optional["DeteService"] = None, headers: Optional[dict[str,str]] = None,
                         values: Optional[dict[str, str]] = None) -> bool:...

    def probe_reactivity_verdict(self, session: requests.Session, url: str, method: str, fields: list[str],
                                 fuzz_field: list[str], dete: Optional["DeteService"] = None, headers: Optional[dict[str,str]] = None,
                                 values: Optional[dict[str, str]] = None) -> dict:...

    def probe_dom(self, driver: Any, token_low: str) -> dict[str, bool]:...

    def probe_reflexivity(self, session: requests.Session, url: str, method: str, fields: list[str], fuzz_field: str,
                          token: str, headers: Optional[dict[str,str]] = None,
                          values: Optional[dict[str, str]] = None) -> bool: ...

class RepoService(Protocol):
    """
        Port for Reporting.py
    """
    def crawler_print(self, endpoints: Optional[list[dict]], forms: Optional[list[dict]], output_to_file: bool = False,
                      file_name: str = "crawler-output.txt") -> None: ...

    def fuzzer_print(self, vulnerabilities: Optional[list[Finding]], output_to_file: bool = False,
                     file_name: str = "fuzzer-output.txt") -> None: ...

    def crawler_json(self, endpoints: Optional[list[dict]], forms: Optional[list[dict]], output_to_json: bool = False,
                     file_name: str ="crawler-output.json") -> None: ...

    def fuzzer_json(self, vulnerabilities: Optional[list[Finding]], output_to_json: bool = False,
                    file_name: str ="fuzzer-output.json" ) -> None: ...

class Fuzzer(Protocol):
    """
        Port for the fuzzers
    """
    name: str

    def prepare(self, ctx : Any) -> None: ...

    def run(self, ctx: Optional[Any] = None, **kwargs: Any) -> list[Finding]: ...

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

    def run(self, start_url: str, ctx: Optional[Any] = None, **kwargs: Any) -> tuple[list[dict], list[dict]]: ...

class CrawService(Protocol):
    """
        Factory for the Crawlers
    """
    def create(self, kind: str, **kwargs: Any) -> Crawler: ...

    def has(self, kind: str) -> bool: ...