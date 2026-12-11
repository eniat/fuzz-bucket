"""
    Tests for scope control and --safe state-change avoidance.
"""
from fuzzbucket.core.scope import Scope


def test_default_scope_allows_everything_but_logout_for_crawl():
    s = Scope()
    assert s.allows_url("http://t/anything")
    assert s.crawl_allows("http://t/page")
    # logout is always avoided by the crawler, even without --safe
    assert not s.crawl_allows("http://t/logout.php")
    assert not s.crawl_allows("http://t/account/sign-out")
    # ...but allows_url itself does not block it (only the crawl gate does)
    assert s.allows_url("http://t/logout.php")


def test_exclude_regex_blocks():
    s = Scope(exclude=[r"/admin", r"\.pdf$"])
    assert not s.allows_url("http://t/admin/users")
    assert not s.allows_url("http://t/report.pdf")
    assert s.allows_url("http://t/search?q=1")


def test_include_regex_restricts():
    s = Scope(include=[r"/api/"])
    assert s.allows_url("http://t/api/v1/users")
    assert not s.allows_url("http://t/home")


def test_bad_regex_is_ignored_not_fatal():
    s = Scope(exclude=["(unclosed"])
    # the broken pattern is dropped, so nothing is excluded
    assert s.allows_url("http://t/(unclosed")


def test_safe_flags_state_changing_post_forms():
    s = Scope(safe=True)
    logout = {"url": "http://t/logout", "method": "POST", "formFields": ["x"]}
    change = {"url": "http://t/account", "method": "POST", "formFields": ["old_password", "new_password"]}
    search = {"url": "http://t/search", "method": "POST", "formFields": ["q"]}
    getform = {"url": "http://t/delete", "method": "GET", "formFields": ["id"]}
    assert s.is_state_changing(logout)
    assert s.is_state_changing(change)       # matched on field names
    assert not s.is_state_changing(search)   # benign POST
    assert not s.is_state_changing(getform)  # GET is treated as safe


def test_crawl_allows_blocks_state_in_safe_mode():
    s = Scope(safe=True)
    assert not s.crawl_allows("http://t/user/delete?id=3")
    assert s.crawl_allows("http://t/products")
