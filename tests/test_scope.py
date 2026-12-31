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
    change = {"url": "http://t/account", "method": "POST", "form_fields": ["old_password", "new_password"]}
    search = {"url": "http://t/search", "method": "POST", "form_fields": ["q"]}
    assert not s.fuzz_allows_form(change)   # caught on field names
    assert s.fuzz_allows_form(search)


def test_allow_overrides_denylist():
    s = Scope(allow=[r"/account/change-password"])
    assert s.allows_url("http://t/account/change-password")
    change = {"url": "http://t/account/change-password", "method": "POST", "form_fields": ["new_password"]}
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
    post = {"url": "http://t/search", "method": "POST", "form_fields": ["q"]}
    get = {"url": "http://t/search", "method": "GET", "form_fields": ["q"]}
    assert not s.fuzz_allows_form(post)   # safe: no crawler POST forms
    assert s.fuzz_allows_form(get)
    allowed = Scope(safe=True, allow=[r"/search"])
    assert allowed.fuzz_allows_form(post)


def test_bad_regex_is_fatal_not_ignored():
    # Dropping a bad pattern would silently widen (--scope) or loosen
    # (--exclude) what gets touched, so every flag refuses it
    import pytest

    from fuzzbucket.core.scope import ScopeError
    for kw in ("scope", "exclude", "allow"):
        with pytest.raises(ScopeError):
            Scope(**{kw: ["(unclosed"]})


def test_scope_ignores_the_query_string():
    s = Scope(scope=[r"/about"])
    assert s.allows_url("http://t/about/team")
    assert not s.allows_url("http://t/go?next=/about")


# --scope is absolute: --allow re-permits the denylist, not out-of-scope URLs.
# (Regression: allows_url() used to check --allow before --scope, so an --allow
# pattern could pull in a URL outside the --scope allowlist.)

def test_allow_cannot_widen_scope():
    s = Scope(scope=[r"/api/"], allow=[r"/admin/secrets"])
    # /admin/secrets matches --allow but is outside --scope, so it stays blocked
    assert not s.allows_url("http://t/admin/secrets")
    # the --scope allowlist still works as before
    assert s.allows_url("http://t/api/v1/users")


def test_allow_still_repermits_denylist_inside_scope():
    # --allow does its real job: re-permit a denylisted URL that is in scope
    s = Scope(scope=[r"/api/"], allow=[r"/api/account/delete"])
    assert s.allows_url("http://t/api/account/delete")   # denylisted but in scope and allowed
    assert not s.allows_url("http://t/api/account/reset")  # still denylisted, not allowed


def test_allow_cannot_widen_scope_for_forms():
    s = Scope(scope=[r"/api/"], allow=[r"/admin/"])
    out_of_scope = {"url": "http://t/admin/panel", "method": "POST", "form_fields": ["q"]}
    in_scope = {"url": "http://t/api/search", "method": "POST", "form_fields": ["q"]}
    assert not s.fuzz_allows_form(out_of_scope)   # --allow must not pull it into scope
    assert s.fuzz_allows_form(in_scope)


def test_allow_cannot_widen_scope_for_endpoints():
    s = Scope(scope=[r"/api/"], allow=[r"/admin/"])
    assert not s.fuzz_allows_endpoint("http://t/admin/users", ["id"])
    assert s.fuzz_allows_endpoint("http://t/api/users", ["id"])


def test_allow_repermits_denylisted_field_only_inside_scope():
    # A denylisted field name is re-permitted by --allow, but only in scope
    s = Scope(scope=[r"/api/"], allow=[r"new_password"])
    in_scope = {"url": "http://t/api/account", "method": "POST", "form_fields": ["new_password"]}
    out_of_scope = {"url": "http://t/admin/account", "method": "POST", "form_fields": ["new_password"]}
    assert s.fuzz_allows_form(in_scope)
    assert not s.fuzz_allows_form(out_of_scope)


def test_denylist_judges_the_path_not_the_host():
    s = Scope()
    assert s.allows_url("http://reset.example.test/search?q=1")
    assert s.allows_url("http://setup.lan/")
    assert not s.allows_url("http://reset.example.test/reset")


def test_denylist_covers_more_state_changing_verbs():
    s = Scope()
    for path in ("/transfer", "/orders/3/cancel", "/cache/purge", "/disk/wipe", "/pay", "/db/drop_table",
                 "/remove_user?id=2", "/removeUser", "/admin/shutdown.php"):
        assert not s.allows_url("http://t" + path), path
    for path in ("/payments", "/payload", "/cancellation-policy", "/dropdown", "/transferred", "/search?type=transfer"):
        assert s.allows_url("http://t" + path), path


def test_ordinary_button_names_do_not_block_a_form():
    form = {"url": "http://t/search", "method": "POST", "form_fields": ["q", "cancel"]}
    assert Scope().fuzz_allows_form(form)


def test_denylist_words_inside_ordinary_words_are_testable():
    s = Scope()
    for ok in ("/presets", "/color-presets?id=1", "/installments/3"):
        assert s.allows_url(f"http://t.test{ok}"), ok
    for blocked in ("/reset", "/reset_password", "/resetPassword", "/account/passwordreset", "/user-reset",
                    "/install", "/installer", "/install.php", "/uninstall", "/setup", "/api/v1/hardreset"):
        assert not s.allows_url(f"http://t.test{blocked}"), blocked


# --allow is judged like the denylist: by the path, or by the query when it is
# the query the denylist objects to. The host name is not permission.

def test_allow_does_not_match_the_host_name():
    form = {"url": "http://shop.example.test/profile", "method": "POST", "form_fields": ["bio"]}
    for pattern in ("shop", "/shop", r"shop\.example\.test", "http", "http://shop"):
        s = Scope(safe=True, allow=[pattern])
        assert not s.allows_url("http://shop.example.test/logout"), pattern
        assert not s.fuzz_allows_form(form), pattern
        assert not s.fuzz_allows_endpoint("http://shop.example.test/profile", ["new_password"]), pattern
    # the same word in the path still counts
    assert Scope(allow=["/shop"]).allows_url("http://shop.example.test/shop/delete")


def test_allow_in_the_query_does_not_permit_a_denied_path():
    s = Scope(safe=True, allow=["/reset-demo"])
    assert s.allows_url("http://t/reset-demo")
    assert not s.allows_url("http://t/account/delete?next=/reset-demo")
    assert not s.fuzz_allows_form({"url": "http://t/save?next=/reset-demo", "method": "POST", "form_fields": ["q"]})


def test_allow_permits_a_denied_query():
    assert not Scope().allows_url("http://t/index.php?action=delete")
    for pattern in ("action=delete", r"index\.php\?action=delete", r"/index\.php"):
        assert Scope(allow=[pattern]).allows_url("http://t/index.php?action=delete"), pattern


def test_allow_takes_a_whole_address():
    url = "http://shop.example.test:8080/account/delete?id=3"
    for pattern in (r"http://shop\.example\.test:8080/account/delete", r"^http://.*/account/delete", r"example\.test:8080/account",
                    r"^/account/delete", r"/account/delete\?id=3$", ".*"):
        assert Scope(allow=[pattern]).allows_url(url), pattern


def test_an_allow_that_only_looks_ahead_still_counts():
    s = Scope(allow=[r"^(?=/account/)"])
    assert s.allows_url("http://t/account/delete") and not s.allows_url("http://t/delete")


def test_an_empty_allow_permits_nothing():
    assert not Scope(allow=[""]).allows_url("http://t/logout")
    # a start page without a path is the page /
    assert Scope(safe=True, allow=[".*"]).fuzz_allows_form({"url": "http://t", "method": "POST", "form_fields": ["q"]})


def test_allow_overrides_exclude_by_the_same_rule():
    s = Scope(exclude=[r"/reports"], allow=[r"/reports/public"])
    assert s.allows_url("http://t/reports/public")
    assert not s.allows_url("http://t/reports/private?from=/reports/public")
    # an --exclude that is about the query is lifted by an --allow of the query
    assert Scope(exclude=["debug=1"], allow=["debug=1"]).allows_url("http://t/page?debug=1")
