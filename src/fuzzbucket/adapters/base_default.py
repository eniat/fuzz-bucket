
import requests

from ..core.baseline import (
    baseline_form,
    get_baseline,
    get_blind_baseline,
    sqli_baseline,
)
from ..runtime.ports import BaseService, UtilService


class DefaultBase(BaseService):
    """
        Wrapper for Baseline functions
    """
    def baseline_form(self,session: requests.Session, url: str, headers: dict[str, str] | None = None) -> dict[str, str]:
        return baseline_form(session, url, headers)

    def get_baseline(self,session: requests.Session, url: str, headers: dict[str, str] | None = None) -> dict[str, str]:
        return get_baseline(session, url, headers)

    def sqli_baseline(self,session: requests.Session, endpoint : str, method: str , field: list[str],
                      util: "UtilService", headers: dict[str, str] | None = None,
                      values: dict[str, str] | None = None, target: str | None = None) -> tuple[str, int]:
        return sqli_baseline(session,headers, endpoint, method, field, util, values, target)

    def get_blind_baseline(self,session: requests.Session, endpoint : str, method: str , field: list[str],
                           util: "UtilService", probes: int | None, headers: dict[str, str] | None = None,
                           values: dict[str, str] | None = None, target: str | None = None) -> float:
        return get_blind_baseline(session, headers, endpoint, method, field, util, probes, values, target)
