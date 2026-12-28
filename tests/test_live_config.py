"""
    The detectors read the config of the run, not a copy taken at import.
"""
from pathlib import Path

from fuzzbucket.core import utility
from fuzzbucket.core.utility import get_cfg, reset_cfg
from fuzzbucket.fuzzers import detection


def test_detect_sql_error_reads_signatures_live():
    reset_cfg()
    try:
        get_cfg()["sqli"]["error_signatures"] = ["totally-unique-marker"]
        hit, indicator = detection.detect_sql_error("boom: totally-unique-marker here")
        assert hit and indicator == "totally-unique-marker"
        # A former default signature no longer matches.
        assert not detection.detect_sql_error("you have an error in your sql syntax")[0]
    finally:
        reset_cfg()


def test_detect_sqli_blind_reads_threshold_live():
    reset_cfg()
    try:
        get_cfg()["sqli"]["timing_threshold_ms"] = 10_000
        # A 1s delay is under a 10s threshold, so not blind.
        assert not detection.detect_sqli_blind(200.0, 1200.0)
    finally:
        reset_cfg()


def test_every_setting_in_the_defaults_is_used():
    def leaves(group):
        for key, value in group.items():
            yield from leaves(value) if isinstance(value, dict) else [key]

    package = Path(utility.__file__).parent.parent
    code = "\n".join(p.read_text(encoding="utf-8") for p in package.rglob("*.py") if p.name != "config_file.py")
    assert [key for key in leaves(utility._load_defaults()) if f'"{key}"' not in code] == []
