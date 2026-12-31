"""
    What a run hands to its crawlers and fuzzers. Most of it are plain modules,
    so a call goes straight to the function and a test can swap one for a
    stand-in. The protocols name what is called through the context: mypy holds
    both the modules and the callers to them.
"""
from __future__ import annotations

from collections.abc import Collection, MutableMapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

import requests

from ..core.reporting import Finding
from ..core.run_options import Options
from ..core.scope import Scope

if TYPE_CHECKING:
    from ..auth.service import AuthService

Config = MutableMapping[str, Any]
Fields = Sequence[str]
Values = dict[str, Any]

# The wordlists of a run: traversal, XSS and SQLi
Wordlists = tuple[Path | None, Path | None, Path | None]


class Utility(Protocol):
    """core/utility.py"""

    def status(self, msg: str, *args: Any) -> None: ...
    def auto_submits(self, html: str | None, params: Values) -> Values: ...
    def build_boolean_payloads(self) -> list[tuple[str, str]]: ...
    def canary(self, payload: str, token: str) -> str: ...
    def collapse_duplicates(self, items: list[Finding]) -> list[Finding]: ...
    def expand_time_token(self, payload: str, seconds: int | None = None) -> str: ...
    def extract_identifier(self, el: Any) -> str | None: ...
    def get_directories(self, path: str) -> str: ...
    def get_parents(self, path: str) -> list[str]: ...
    def is_blind_payload(self, payload: str) -> bool: ...
    def is_fuzzable_field(self, field: str | None) -> bool: ...
    def load_wordlist(self, path: str | Path | list[str]) -> list[str]: ...
    def scale_delay(self, payload: str, factor: int) -> str | None: ...
    def sort_wordlist(self, name: str) -> Path: ...


class Detection(Protocol):
    """fuzzers/detection.py"""

    def detect_xss(self, body: str | None, token: str | None) -> tuple[bool, str | None]: ...
    def detect_sql_error(self, body: str | None, baseline: str | None = None) -> tuple[bool, str | None]: ...
    def detect_sqli_blind(self, base_ms: float, test_ms: float, threshold_ms: float | None = None) -> bool: ...
    def detect_sqli_diff(self, base_html: str | None, html: str | None, payload: str | None = None) -> bool: ...
    def detect_path_traversal(self, response: requests.Response, baseline: Values | None = None,
                              similarity_skip_threshold: float | None = None) -> tuple[str, Any]: ...


class Baseline(Protocol):
    """core/baseline.py"""

    def baseline_form(self, session: requests.Session, url: str, headers: dict | None) -> Values: ...
    def get_baseline(self, session: requests.Session, base_url: str, headers: dict | None) -> Values: ...
    def sqli_baseline(self, session: requests.Session, endpoint: str, method: str, fields: Fields,
                      headers: dict | None = None, values: Values | None = None,
                      target: str | None = None) -> tuple[str, int]: ...
    def get_blind_baseline(self, session: requests.Session, endpoint: str, method: str, fields: Fields,
                           probes: int, headers: dict | None = None, values: Values | None = None,
                           target: str | None = None, page: str = "") -> float: ...


class Probes(Protocol):
    """core/probes.py"""

    def probe_dom(self, driver: Any, token_low: str) -> Values: ...
    def probe_reflexivity(self, session: requests.Session, url: str, method: str, fields: Fields, field: str,
                          token: str, headers: dict | None, values: Values | None = None) -> str: ...
    def reactivity_verdict(self, session: requests.Session, url: str, method: str, fields: Fields,
                           fuzz_field: Collection[str], dete: Detection, headers: dict | None,
                           values: Values | None = None) -> Values: ...


class Registry(Protocol):
    """fuzzers/registry.py and crawler/registry.py"""

    def create(self, kind: str, **kwargs: Any) -> Any: ...


@dataclass
class AppContext:
    auth: AuthService
    util: Utility
    dete: Detection
    base: Baseline
    prob: Probes
    fuzz: Registry
    craw: Registry
    cfg: Config
    args: Options
    scope: Scope = field(default_factory=Scope)
