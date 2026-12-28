from typing import Any

from .hc_inject import HeaderCookieInjectFuzzer
from .json_inject import JsonInjectFuzzer
from .path_param import ParamPathFuzzer
from .path_traversal import TraversalPathFuzzer
from .sql_iblind import BlindSQLiFuzzer
from .sql_inj import InjSQLFuzzer
from .sql_iparam import ParamSQLFuzzer
from .xss_dom import DomXSSFuzzer
from .xss_form import FormXSSFuzzer
from .xss_param import ParamXSSFuzzer
from .xss_stored import StoredXSSFuzzer

FUZZERS: dict[str, Any] = {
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
    "param": ParamPathFuzzer,
}


def create(kind: str, **kwargs: Any) -> Any:
    """
        Build a fuzzer by its short name
    """
    return FUZZERS[kind](**kwargs)
