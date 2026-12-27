"""
    Tests for finding de-duplication and report serialisation.
"""
from fuzzbucket.core import utility
from fuzzbucket.core.reporting import Finding


def _finding(**overrides):
    base = dict(
        type="xss",
        url="http://target/search",
        method="GET",
        param="q",
        indicator="reflected",
        payload="<script>1</script>"
    )
    base.update(overrides)
    return Finding(**base)


def test_collapse_merges_findings_on_same_page():
    findings = [_finding(payload="p1"), _finding(payload="p2")]
    collapsed = utility.collapse_duplicates(findings)
    assert len(collapsed) == 1
    assert collapsed[0].count == 2


def test_collapse_keeps_distinct_findings_separate():
    findings = [
        _finding(type="xss", indicator="reflected"),
        _finding(type="sqli", indicator="error-based"),
    ]
    collapsed = utility.collapse_duplicates(findings)
    assert len(collapsed) == 2


def test_collapse_handles_empty_input():
    assert utility.collapse_duplicates([]) == []


def test_finding_to_dict_truncates_snippet():
    finding = _finding(response_snippet="A" * 500)
    assert len(finding.to_dict()["response_snippet"]) == 200


def test_finding_to_dict_preserves_core_fields():
    data = _finding().to_dict()
    assert data["type"] == "xss"
    assert data["url"] == "http://target/search"
    assert data["param"] == "q"


def test_path_findings_of_two_directories_survive_a_second_collapse():
    items = []
    for folder in ("/a/", "/b/"):
        item = Finding(type="path", url=f"http://t.test{folder}..%2f..%2fetc/passwd", method="GET")
        item.fuzzed_path = folder
        items.append(item)
    once = utility.collapse_duplicates(items)
    assert len(once) == 2 and len(utility.collapse_duplicates(once)) == 2
