from dataclasses import dataclass
from typing import Any


@dataclass
class AppContext:
    """
        What a run hands to its crawlers and fuzzers. Apart from auth (an
        AuthService) these are the plain modules, so a call goes straight to
        the function and a test can swap one for a stand-in.
    """
    auth: Any       # auth/service.py
    util: Any       # core/utility.py
    dete: Any       # fuzzers/detection.py
    base: Any       # core/baseline.py
    prob: Any       # core/probes.py
    fuzz: Any       # fuzzers/registry.py
    craw: Any       # crawler/registry.py
    cfg: Any
    args: Any
    scope: Any = None
