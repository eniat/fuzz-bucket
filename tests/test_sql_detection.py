"""
    Tests for SQL error-signature and blind-timing detection
"""
import pytest

from fuzzbucket.fuzzers import detection


def test_sql_error_matches_known_signature():
    found, sig = detection.detect_sql_error(
        "Warning: you have an error in your SQL syntax near line 1"
    )
    assert found
    assert sig


def test_sql_error_is_case_insensitive():
    found, _ = detection.detect_sql_error("YOU HAVE AN ERROR IN YOUR SQL SYNTAX")
    assert found


def test_sql_error_ignores_clean_response():
    found, sig = detection.detect_sql_error("<html>everything is fine</html>")
    assert not found
    assert sig is None


def test_sql_error_handles_empty_body():
    found, _ = detection.detect_sql_error("")
    assert not found


def test_blind_timing_flags_slow_response():
    assert detection.detect_sqli_blind(base_ms=100, test_ms=1200)
    # A slow page is delayed by as much, not twice as long
    assert detection.detect_sqli_blind(base_ms=1200, test_ms=2200)


def test_blind_timing_ignores_fast_response():
    assert not detection.detect_sqli_blind(base_ms=100, test_ms=150)


def test_blind_timing_needs_the_threshold():
    # 2x the baseline, but the delay is far below 700ms.
    assert not detection.detect_sqli_blind(base_ms=50, test_ms=110)


def test_blind_timing_respects_custom_arguments():
    assert detection.detect_sqli_blind(base_ms=100, test_ms=250, threshold_ms=100)
    assert not detection.detect_sqli_blind(base_ms=100, test_ms=250, threshold_ms=200)


@pytest.mark.parametrize("text,is_error", [
    ("Incorrect syntax near 'x'.", True),
    ("SQLSTATE[42000]: Syntax error or access violation", True),
    ("SQLITE_ERROR: near \"x\": syntax error", True),
    ("ORA-01756: quoted string not properly terminated", True),
    ("org.postgresql.util.PSQLException: ERROR", True),
    ("Incorrect syntax in the date field, use dd/mm/yyyy", False),
])
def test_sql_error_texts(text, is_error):
    assert detection.detect_sql_error(text)[0] is is_error
