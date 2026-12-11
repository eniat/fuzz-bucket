"""
    Tests for scope control and the default safety denylist.
"""
from fuzzbucket.core.scope import Scope


def test_default_denylist_blocks_dangerous_urls_without_safe():
    s = Scope()  # no flags at all
    assert s.allows_url("http://t/search?q=1")
    assert not s.allows_url("http://t/logout")
    assert not s.allows_url("http://t/account/change-password")
    assert not s.allows_url("http://t/users/delete?id=3")
    assert not s.allows_url("http://t/password/reset")


def test_default_denylist_blocks_state_changing_form_by_fields():
    s = Scope()
    change = {"url": "http://t/account", "method": "POST", "formFields": ["old_password", "new_password"]}
    search = {"url": "http://t/search", "method": "POST", "formFields": ["q"]}
    assert not s.fuzz_allows_form(change)   # caught on field names
    assert s.fuzz_allows_form(search)


def test_allow_overrides_denylist():
    s = Scope(allow=[r"/account/change-password"])
    assert s.allows_url("http://t/account/change-password")
    change = {"url": "http://t/account/change-password", "method": "POST", "formFields": ["new_password"]}
    assert s.fuzz_allows_form(change)


def test_scope_allowlist_restricts():
    s = Scope(scope=[r"/api/"])
    assert s.allows_url("http://t/api/v1/users")
    assert not s.allows_url("http://t/home")


def test_extra_exclude_adds_to_defaults():
    s = Scope(exclude=[r"\.pdf$"])
    assert not s.allows_url("http://t/report.pdf")
    assert not s.allows_url("http://t/logout")   # defaults still apply


def test_safe_skips_all_post_forms_unless_allowed():
    s = Scope(safe=True)
    post = {"url": "http://t/search", "method": "POST", "formFields": ["q"]}
    get = {"url": "http://t/search", "method": "GET", "formFields": ["q"]}
    assert not s.fuzz_allows_form(post)   # safe: no crawler POST forms
    assert s.fuzz_allows_form(get)
    allowed = Scope(safe=True, allow=[r"/search"])
    assert allowed.fuzz_allows_form(post)


def test_bad_regex_is_ignored_not_fatal():
    s = Scope(exclude=["(unclosed"])
    assert s.allows_url("http://t/(unclosed")
