from dataclasses import dataclass
from typing import Any

from .ports import (
    AuthService,
    BaseService,
    CrawService,
    DeteService,
    FuzzService,
    ProbService,
    RepoService,
    UtilService,
)


@dataclass
class AppContext:
    auth: AuthService
    util: UtilService
    dete: DeteService
    base: BaseService
    prob: ProbService
    repo: RepoService
    fuzz: FuzzService
    craw: CrawService
    cfg: dict[str, Any]
    args: Any
    scope: Any = None
