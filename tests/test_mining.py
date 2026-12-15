"""
    Tests for discovery: param/endpoint mining and DOM-XSS source->sink leads.
"""
from fuzzbucket.core import mining

# --- param mining ----------------------------------------------------------

def test_mine_params_from_html_inputs():
    html = '<form><input name="user"><input id="csrf_token"><textarea name="bio"></textarea></form>'
    params = mining.mine_params(html)
    assert {"user", "csrf_token", "bio"} <= params


def test_mine_params_from_query_strings():
    html = '<a href="/item?id=1&ref=home">x</a>'
    params = mining.mine_params(html)
    assert {"id", "ref"} <= params


def test_mine_params_from_js():
    js = """
        const a = new URLSearchParams(location.search).get('page');
        params.append("sort", v);
        const b = getParameter('lang');
    """
    params = mining.mine_params(js)
    assert {"page", "sort", "lang"} <= params


def test_mine_params_drops_numeric_and_junk():
    assert not any(p.isdigit() for p in mining.mine_params("?123=x&=y"))


# --- endpoint mining -------------------------------------------------------

def test_mine_endpoints_from_js_fetch_and_resolves():
    js = "fetch('/api/v1/users'); axios.get('/api/items'); const u='/admin/panel';"
    eps = mining.mine_endpoints(js, base="https://t.example/app/")
    assert "https://t.example/api/v1/users" in eps
    assert "https://t.example/api/items" in eps
    assert "https://t.example/admin/panel" in eps


def test_mine_endpoints_same_host_only():
    html = '<a href="https://evil.example/x">e</a><a href="/local">l</a>'
    eps = mining.mine_endpoints(html, base="https://t.example/")
    assert "https://t.example/local" in eps
    assert not any("evil.example" in e for e in eps)


def test_mine_endpoints_skips_non_http_schemes():
    html = '<a href="javascript:void(0)">x</a><a href="mailto:a@b.c">m</a>'
    assert mining.mine_endpoints(html, base="https://t.example/") == set()


# --- DOM-XSS taint ---------------------------------------------------------

def test_dom_taint_lead_found():
    js = "document.getElementById('x').innerHTML = location.hash.slice(1);"
    leads = mining.dom_taint_leads(js)
    assert leads
    assert leads[0]["source"] == "location.hash"
    assert leads[0]["sink"] == "innerHTML"


def test_dom_taint_eval_from_search():
    js = "var data = location.search; eval(data);"
    leads = mining.dom_taint_leads(js)
    assert any(lead["sink"] == "eval" and lead["source"] == "location.search" for lead in leads)


def test_dom_taint_no_source_no_lead():
    js = "el.innerHTML = '<b>static</b>';"
    assert mining.dom_taint_leads(js) == []


def test_dom_taint_dedupes_pairs():
    js = "a.innerHTML=location.hash; b.innerHTML=location.hash; c.innerHTML=location.hash;"
    leads = mining.dom_taint_leads(js)
    assert len([lead for lead in leads if lead["sink"] == "innerHTML"]) == 1


# --- controller discovery helpers (asset filtering) ------------------------

def test_asset_helpers_skip_binary_and_scripts():
    from fuzzbucket.core.controller.discovery import (
        _is_binary_asset,
        _is_fuzz_skippable_asset,
    )
    assert _is_binary_asset("https://t.example/app.css")
    assert _is_binary_asset("https://t.example/logo.png?v=2")
    assert not _is_binary_asset("https://t.example/app.js")   # JS is still mined
    assert not _is_binary_asset("https://t.example/search")
    # scripts and styles are valid to read but pointless to fuzz
    assert _is_fuzz_skippable_asset("https://t.example/bundle.js")
    assert _is_fuzz_skippable_asset("https://t.example/app.css")
    assert not _is_fuzz_skippable_asset("https://t.example/api/users")
    assert not _is_fuzz_skippable_asset("https://t.example/report")
