from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from ..core.run_options import Options
from ..runtime.context import AppContext, Config

if TYPE_CHECKING:
    from ..core.reporting import Finding


@dataclass
class PhaseContext:
    args: Options
    cfg: Config
    endpoints: list[dict]
    forms: list[dict]
    base_url: str
    shared: dict[str, Any]
    log: logging.Logger
    runtime: AppContext

class FuzzerPhase(ABC):
    """
        Minimal Interface to keep the controller light
    """

    @property
    @abstractmethod
    def name(self) -> str:
        ...

    def prepare(self, ctx: PhaseContext) -> None:
        return None

    @abstractmethod
    def run(self, ctx: PhaseContext) -> list[Finding]:
        ...

    def teardown(self, ctx: PhaseContext) -> None:
        return None
