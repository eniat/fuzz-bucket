"""
    --config: a YAML file with the settings that have no flag of their own.
    It has the layout of config/defaults.yaml and only needs what it changes.
"""
from __future__ import annotations

import math
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

if TYPE_CHECKING:
    from ..runtime.context import Config

# Settings that exist without a default
_NO_DEFAULT = {"http.proxy": ""}

# A 0 here makes every request fail, or tests nothing
_ABOVE_ZERO = {
    "http.timeout_get_seconds", "http.timeout_post_seconds", "http.timeout_page_seconds", "http.crawl_get",
    "http.crawl_post", "concurrency.max_workers", "concurrency.batch_workers", "concurrency.threads_per_session",
    "concurrency.max_sessions_cap", "crawler.max_pages_default", "sqli.blind_time", "sqli.timeout_blind",
    "sqli.timing_threshold_ms", "sqli.timing_baseline_probes", "sqli.timing_payload_trials",
    "sqli.timing_confirm_probes", "active.cmdi_timing_delay",
}

# Counts, and delays that go into a payload: a fraction would be cut off
_WHOLE = {
    "rate.retries", "crawler.max_pages_default", "sqli.blind_time", "sqli.timing_baseline_probes",
    "sqli.timing_payload_trials", "sqli.timing_confirm_probes", "active.cmdi_timing_delay",
    "path_traversal.max_samples_per_group", "xss.max_samples_per_group", "sqli.max_samples_per_group",
}


def _expected(default: Any) -> str:
    if isinstance(default, bool):
        return "true or false"
    if isinstance(default, (int, float)):
        return "a number"
    if isinstance(default, list):
        return "a list of texts"
    return "a text"


def _fits(value: Any, default: Any) -> bool:
    if isinstance(default, bool) or isinstance(value, bool):
        return isinstance(value, bool) and isinstance(default, bool)
    if isinstance(default, (int, float)):
        return isinstance(value, (int, float)) and math.isfinite(value) and value >= 0
    if isinstance(default, list):
        return isinstance(value, list) and all(isinstance(item, str) for item in value)
    return isinstance(value, str)


def _merge(cfg: Config, given: dict[str, Any], where: str = "") -> None:
    for key, value in given.items():
        name = f"{where}{key}"
        default = cfg.get(key, _NO_DEFAULT.get(name))
        # Skipping it would run the scan without the setting that was asked for
        if default is None:
            raise ValueError(f"unknown setting {name}")
        if isinstance(default, dict):
            if not isinstance(value, dict):
                raise ValueError(f"{name} is a group of settings, not a value")
            _merge(default, value, f"{name}.")
            continue
        if not _fits(value, default):
            raise ValueError(f"{name}: expected {_expected(default)}, got {value!r}")
        if name in _ABOVE_ZERO and value <= 0:
            raise ValueError(f"{name}: give more than 0")
        if (where == "concurrency." or name in _WHOLE) and value != int(value):
            raise ValueError(f"{name}: give a whole number")
        # 2.0 is one too, but not where it ends up in a payload
        cfg[key] = int(value) if name in _WHOLE else value


def load_config(cfg: Config, path: str | Path) -> None:
    """
        Fold the file into the run's config, in place. Raises ValueError when
        it cannot be read or holds a setting that does not exist.
    """
    try:
        with open(path, encoding="utf-8-sig") as f:
            given = yaml.safe_load(f)
        if not isinstance(given, dict):
            raise ValueError("expected settings such as 'http:' with 'timeout_get_seconds: 10' under it")
        _merge(cfg, given)
    except (OSError, yaml.YAMLError, ValueError) as e:
        raise ValueError(f"Cannot use the --config file {path}: {' '.join(str(e).split())}") from e
