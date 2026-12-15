from collections.abc import Callable
from typing import Any, cast

from ..fuzzers.hc_inject import HeaderCookieInjectFuzzer
from ..fuzzers.json_inject import JsonInjectFuzzer
from ..fuzzers.path_param import ParamPathFuzzer
from ..fuzzers.path_traversal import TraversalPathFuzzer
from ..fuzzers.sql_iblind import BlindSQLiFuzzer
from ..fuzzers.sql_inj import InjSQLFuzzer
from ..fuzzers.sql_iparam import ParamSQLFuzzer
from ..fuzzers.xss_dom import DomXSSFuzzer
from ..fuzzers.xss_form import FormXSSFuzzer
from ..fuzzers.xss_param import ParamXSSFuzzer
from ..fuzzers.xss_stored import StoredXSSFuzzer
from ..runtime.ports import Fuzzer, FuzzService


class DefaultFuzz(FuzzService):
    """
        Wrapper for Fuzzers
    """
    def __init__(self) -> None:
        self.reg: dict[str, Any] = {
            "xss_form": FormXSSFuzzer,
            "xss_stored": StoredXSSFuzzer,
            "xss_param": ParamXSSFuzzer,
            "xss_dom": DomXSSFuzzer,
            "sqli": InjSQLFuzzer,
            "sqli_param": ParamSQLFuzzer,
            "sqli_blind": BlindSQLiFuzzer,
            "json_inject": JsonInjectFuzzer,
            "hc_inject": HeaderCookieInjectFuzzer,
            "path": TraversalPathFuzzer,
            "param": ParamPathFuzzer
        }

    def has(self, kind: str) -> bool:
        return kind in self.reg

    def create(self, kind: str, **kwargs: Any) -> Fuzzer:  # type: ignore[override]
        factory = cast(Callable[..., Fuzzer], self.reg[kind])
        return factory(**kwargs)
