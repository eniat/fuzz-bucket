from typing import Any, Optional

import requests

from ..core.probes import (
    probe_dom,
    probe_reactivity,
    probe_reflexivity,
    reactivity_verdict,
)
from ..runtime.ports import DeteService, ProbService


class DefaultProb(ProbService):
    """
        Wrapper for Probes functions
    """
    def probe_reactivity(self, session: requests.Session, url: str, method: str, fields: list[str],
                         fuzz_field: list[str], dete: Optional["DeteService"] = None, headers: dict[str, str] | None = None,
                         values: dict[str, str] | None = None) -> bool:
        return probe_reactivity(session, url, method, fields, fuzz_field, dete, headers, values=values)

    def probe_reactivity_verdict(self, session: requests.Session, url: str, method: str, fields: list[str],
                                 fuzz_field: list[str], dete: Optional["DeteService"] = None, headers: dict[str, str] | None = None,
                                 values: dict[str, str] | None = None) -> dict:
        return reactivity_verdict(session, url, method, fields, fuzz_field, dete, headers, values=values)

    def probe_dom(self, driver: Any, token_low: str) -> dict[str, bool]:
        return probe_dom(driver, token_low)

    def probe_reflexivity(self, session: requests.Session, url: str, method: str, fields: list[str],
                          fuzz_field: str, token: str, headers: dict[str, str] | None = None,
                          values: dict[str, str] | None = None) -> bool:
        return probe_reflexivity(session, url, method, fields, fuzz_field, token, headers, values=values)
