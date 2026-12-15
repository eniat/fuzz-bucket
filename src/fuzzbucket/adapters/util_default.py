from pathlib import Path
from typing import Any

from ..core.reporting import Finding
from ..core.utility import (
    auto_submits,
    build_boolean_payloads,
    canary,
    collapse_duplicates,
    expand_time_token,
    extract_identifier,
    get_directories,
    get_parents,
    is_blind_payload,
    is_fuzzable_field,
    load_wordlist,
    sort_wordlist,
    status,
)
from ..runtime.ports import UtilService


class DefaultUtil(UtilService):
    """
        Wrapper for utility functions
    """
    def status(self, msg: str, *args: Any) -> None:
        status(msg, *args)

    def extract_identifier(self, element: Any) -> str | None:
        return extract_identifier(element)
    def is_fuzzable_field(self, field: str | None) -> bool:
        return is_fuzzable_field(field)

    def load_wordlist(self, path_or_list: Any) -> list[str]:
        return load_wordlist(path_or_list)
    def sort_wordlist(self, name_or_path: str) -> Path:
        return sort_wordlist(name_or_path)

    def collapse_duplicates(self, items: list[Finding]) -> list[Finding]:
        return collapse_duplicates(items)

    def auto_submits(self, html: str, params: dict[str, str]) -> dict[str, str]:
        return auto_submits(html, params)
    def get_directories(self, path: str) -> str:
        return get_directories(path)
    def get_parents(self, path: str) -> list[str]:
        return get_parents(path)

    def is_blind_payload(self, payload: str | None) -> bool:
        return is_blind_payload(payload)
    def build_boolean_payloads(self) -> list[tuple[str, str]]:
        return build_boolean_payloads()
    def expand_time_token(self, payload: str | None, seconds: float | int | None = None) -> str:
        # seconds=None lets utility resolve the live configured value at call time.
        return expand_time_token(payload, seconds=seconds)

    def canary(self, payload: str | None, token: str) -> str:
        return canary(payload, token)
