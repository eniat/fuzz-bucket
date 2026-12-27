"""
    SARIF 2.1.0 output: rule generation, result levels from confidence, CWE
    tags and the URL location a web scanner can give.
"""
from fuzzbucket.core.report import classify_confidence
from fuzzbucket.core.reporting import Finding
from fuzzbucket.core.sarif import build_sarif


def _sarif(findings, stats=None):
    return build_sarif("http://t/", findings, classify_confidence, stats)


def test_one_rule_per_type_with_cwe_and_severity():
    fs = [Finding(type="sqli_inj", url="http://t/i", method="GET", param="id", payload="1'",
                  indicator="x", status_code=200, count=1),
          Finding(type="xss_param", url="http://t/s", method="GET", param="q", payload="<svg>",
                  indicator="attr", status_code=200, count=1)]
    run = _sarif(fs)["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert set(rules) == {"sqli_inj", "xss_param"}
    assert "external/cwe/cwe-89" in rules["sqli_inj"]["properties"]["tags"]
    assert rules["sqli_inj"]["properties"]["security-severity"] == "9.8"


def test_levels_follow_confidence():
    fs = [Finding(type="sqli_inj", url="http://t/a", method="GET", count=1),       # confirmed
          Finding(type="sqli_potential", url="http://t/b", method="GET", count=1),  # firm
          Finding(type="dom_taint", url="http://t/c", method="GET", count=1)]       # tentative
    levels = [r["level"] for r in _sarif(fs)["runs"][0]["results"]]
    assert levels == ["error", "warning", "note"]


def test_result_location_is_the_url_and_curl_is_kept():
    f = Finding(type="cmdi", url="http://t/run", method="GET", param="cmd", payload=";id", count=1)
    f.evidence = {"curl": "curl 'http://t/run?cmd=1'"}
    res = _sarif([f])["runs"][0]["results"][0]
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "http://t/run"
    assert res["properties"]["curl"].startswith("curl ")
    assert res["partialFingerprints"]["fuzzbucket/v1"]


def test_incomplete_run_marks_execution_unsuccessful():
    run = _sarif([], {"incomplete": ["dynamic crawl stopped early"]})["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is False
    assert run["invocations"][0]["toolExecutionNotifications"]


def test_clean_run_is_successful_with_no_results():
    run = _sarif([])["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is True
    assert run["results"] == []


def test_unknown_type_still_produces_a_rule():
    run = _sarif([Finding(type="weird_new_type", url="http://t/x", method="GET", count=1)])["runs"][0]
    assert run["tool"]["driver"]["rules"][0]["id"] == "weird_new_type/lead"
    assert run["results"][0]["level"] == "note"
