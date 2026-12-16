"""
    Tests for the URL and path helpers in core.utility.
"""
from fuzzbucket.core import utility


def test_get_directories_strips_trailing_filename():
    result = utility.get_directories("/uploads/images/logo.php")
    assert result.endswith("/uploads/images")
    assert "logo.php" not in result


def test_get_directories_keeps_directory_only_path():
    result = utility.get_directories("/uploads/images/")
    assert result.endswith("/uploads/images")


def test_get_parents_includes_full_path_and_ancestors():
    parents = utility.get_parents("http://target/app/admin/panel")
    assert "/app/admin/panel" in parents
    assert "/app/admin" in parents
    assert "/app" in parents
    assert "/" in parents


def test_get_parents_deduplicates():
    parents = utility.get_parents("http://target/a/b")
    assert len(parents) == len(set(parents))


def test_fuzzable_field_allows_normal_inputs():
    assert utility.is_fuzzable_field("username")
    assert utility.is_fuzzable_field("comment")


def test_fuzzable_field_skips_only_generic_noise():
    # Anti-CSRF tokens and captchas break requests, so they stay skipped
    assert not utility.is_fuzzable_field("user_token")
    assert not utility.is_fuzzable_field("csrf_token")
    assert not utility.is_fuzzable_field("captcha")


def test_fuzzable_field_allows_formerly_lab_specific_fields():
    # These were skipped only because they were tuned to DVWA/bWAPP. On a real
    # target they are genuine inputs ('login' is bWAPP's username field).
    assert utility.is_fuzzable_field("login")
    assert utility.is_fuzzable_field("security")
    assert utility.is_fuzzable_field("change")


def test_fuzz_all_fields_override_skips_nothing():
    cfg = utility.get_cfg()
    cfg["fuzz"]["fuzz_all_fields"] = True
    try:
        assert utility.is_fuzzable_field("user_token")
        assert utility.is_fuzzable_field("captcha")
    finally:
        cfg["fuzz"]["fuzz_all_fields"] = False


def test_fuzzable_field_rejects_empty():
    assert not utility.is_fuzzable_field("")
    assert not utility.is_fuzzable_field(None)


def test_query_string_expands_multi_value_fields():
    from fuzzbucket.core.utility import query_string

    # A multi-select or repeated checkbox is sent as repeated keys, never as
    # the str() of a Python list
    assert query_string({"tags": ["a", "b"], "q": "x' y"}) == "tags=a&tags=b&q=x%27%20y"
    assert query_string({"id": 1}) == "id=1"
    assert query_string({"a b": "FUZZ"}, quote_keys=True) == "a%20b=FUZZ"


def test_reactivity_get_probe_sends_multi_value_fields_as_repeated_keys():
    from fuzzbucket.core.probes import _send_get

    class Session:
        def __init__(self):
            self.urls = []

        def get(self, url, **kwargs):
            self.urls.append(url)
            return type("R", (), {"text": "", "status_code": 200})()

    s = Session()
    _send_get(s, "http://t/multi", ["tags", "q"], {"q"}, "2", {}, {"tags": ["a", "b"]})
    assert s.urls == ["http://t/multi?tags=a&tags=b&q=2"]
