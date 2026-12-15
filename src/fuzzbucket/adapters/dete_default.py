
from requests import Response

from ..core.utility import get_cfg
from ..fuzzers import detection
from ..runtime.ports import DeteService

cfg = get_cfg()

class DefaultDete(DeteService):
    """
        Detection port adapter: a thin pass-through to fuzzers.detection
    """

    def detect_xss(self, body: str, token: str) -> tuple[bool, str | None]:
        return detection.detect_xss(body, token)

    def detect_sql_error(self, body: str) -> tuple[bool, str | None]:
        return detection.detect_sql_error(body)

    def detect_sqli_blind(self, base_ms: float, test_ms: float,
                          threshold_ms: int | None = None,
                          factor: float | None = None) -> bool:
        if threshold_ms is None:
            threshold_ms = cfg["sqli"]["timing_threshold_ms"]
        if factor is None:
            factor = cfg["sqli"]["blind_timing_factor"]
        return detection.detect_sqli_blind(base_ms, test_ms, threshold_ms, factor)

    def detect_sqli_diff(self, base_html: str, html: str,
                         is_not_sqli_blind: bool = True,
                         true: str | None = None,
                         false: str | None = None,
                         payload: str | None = None) -> bool:
        return detection.detect_sqli_diff(base_html, html, is_not_sqli_blind,
                                          true, false, payload)

    def detect_path_traversal(self, response: Response,
                              baseline: dict | None = None,
                              similarity_skip_threshold: float | None = None):
        return detection.detect_path_traversal(response, baseline, similarity_skip_threshold)
