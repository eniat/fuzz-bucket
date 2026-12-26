"""
    Tests for no-crawl targeting: raw request parsing and target synthesis.
"""
from argparse import Namespace

from fuzzbucket.core import targeting


def test_parse_get_request_with_query_and_cookies():
    raw = (
        "GET /item?id=1&q=x HTTP/1.1\r\n"
        "Host: target.tld\r\n"
        "Cookie: PHPSESSID=abc; theme=dark\r\n"
        "User-Agent: burp\r\n"
        "\r\n"
    )
    spec = targeting.parse_raw_request(raw)
    assert spec.method == "GET"
    assert spec.url == "http://target.tld/item?id=1&q=x"
    assert set(spec.query_params) == {"id", "q"}
    assert spec.body_params == []
    assert spec.cookies == {"PHPSESSID": "abc", "theme": "dark"}
    assert spec.headers.get("User-Agent") == "burp"
    # Host/Cookie are not forwarded as generic headers
    assert "Host" not in spec.headers and "Cookie" not in spec.headers


def test_parse_post_form_body():
    raw = (
        "POST /login HTTP/1.1\n"
        "Host: t\n"
        "Content-Type: application/x-www-form-urlencoded\n"
        "\n"
        "username=admin&password=secret"
    )
    spec = targeting.parse_raw_request(raw)
    assert spec.method == "POST"
    assert spec.url == "http://t/login"
    assert set(spec.body_params) == {"username", "password"}


def test_parse_https_via_default_scheme_and_absolute_uri():
    raw = "GET https://x.tld/a?b=1 HTTP/1.1\nHost: x.tld\n\n"
    assert targeting.parse_raw_request(raw).url == "https://x.tld/a?b=1"
    raw2 = "GET /a HTTP/1.1\nHost: x.tld\n\n"
    assert targeting.parse_raw_request(raw2, default_scheme="https").url == "https://x.tld/a"


def test_parse_missing_host_relative_path_errors():
    try:
        targeting.parse_raw_request("GET /a HTTP/1.1\n\n")
        raise AssertionError("expected ValueError")
    except ValueError:
        pass


def test_spec_from_args_get_and_post():
    get = targeting.spec_from_args(Namespace(start_url="http://t/s?x=1&y=2", data=None, method=None))
    assert get.method == "GET"
    assert set(get.query_params) == {"x", "y"}

    post = targeting.spec_from_args(Namespace(start_url="http://t/login", data="u=a&p=b", method=None))
    assert post.method == "POST"
    assert set(post.body_params) == {"u", "p"}


def test_build_targets_get_reuses_query_for_form():
    spec = targeting.RequestSpec(method="GET", url="http://t/s?x=1&y=2",
                                 query_params=["x", "y"])
    endpoints, forms, base = targeting.build_targets(spec)
    assert base == "http://t"
    assert endpoints[0]["params"] == ["x", "y"]
    assert endpoints[0]["url"] == "http://t/s"
    # GET target still gets a form so SQLi/XSS-form can run on the query params
    assert forms[0]["method"] == "GET"
    assert forms[0]["form_fields"] == ["x", "y"]


def test_build_targets_post_uses_body_for_form():
    spec = targeting.RequestSpec(method="POST", url="http://t/login",
                                 body_params=["username", "password"])
    endpoints, forms, base = targeting.build_targets(spec)
    assert endpoints == []  # no query params
    assert forms[0]["method"] == "POST"
    assert forms[0]["form_fields"] == ["password", "username"]


def test_build_targets_param_filter_keeps_fields_but_restricts_fuzzing():
    # -p restricts which params are fuzzed, but every field is still sent
    spec = targeting.RequestSpec(method="POST", url="http://t/login",
                                 query_params=["ref"], body_params=["username", "password"],
                                 body_values={"username": "admin", "password": "p@ss"})
    endpoints, forms, base = targeting.build_targets(spec, only_params=["username"])
    assert forms[0]["form_fields"] == ["password", "username"]   # all kept
    assert forms[0]["fuzz_only"] == {"username"}
    assert forms[0]["values"] == {"username": "admin", "password": "p@ss"}


def test_build_targets_carries_values():
    spec = targeting.RequestSpec(method="GET", url="http://t/s?x=1&y=2",
                                 query_params=["x", "y"], query_values={"x": "1", "y": "2"})
    endpoints, forms, base = targeting.build_targets(spec)
    assert endpoints[0]["values"] == {"x": "1", "y": "2"}
    assert forms[0]["values"] == {"x": "1", "y": "2"}


def test_json_leaf_paths_and_set():
    obj = {"id": 1, "user": {"name": "a", "roles": ["x", "y"]}}
    paths = targeting.json_leaf_paths(obj)
    dotted = {targeting.json_path_str(p) for p in paths}
    assert dotted == {"id", "user.name", "user.roles.0", "user.roles.1"}
    targeting.json_set(obj, ("user", "roles", 1), "ZZ")
    assert obj["user"]["roles"][1] == "ZZ"


def test_parse_raw_request_json_body():
    raw = ("POST /api/login HTTP/1.1\nHost: t\nContent-Type: application/json\n\n"
           '{"user": "admin", "nested": {"id": 5}}')
    spec = targeting.parse_raw_request(raw)
    assert spec.json_body == {"user": "admin", "nested": {"id": 5}}
    assert set(spec.body_params) == {"user", "nested.id"}


def test_spec_from_args_json_data():
    from argparse import Namespace
    spec = targeting.spec_from_args(Namespace(start_url="http://t/api", data='{"q":"x"}', method=None))
    assert spec.json_body == {"q": "x"}
    assert spec.method == "POST"


def test_parse_raw_request_captures_values():
    raw = ("POST /login HTTP/1.1\nHost: t\n"
           "Content-Type: application/x-www-form-urlencoded\n\n"
           "username=admin&password=secret&csrf=abc123")
    spec = targeting.parse_raw_request(raw)
    assert spec.body_values == {"username": "admin", "password": "secret", "csrf": "abc123"}


def test_blank_values_are_still_parameters():
    from types import SimpleNamespace
    spec = targeting.spec_from_args(SimpleNamespace(start_url="http://t/s?q=&page=2", data="name=&x=1", method=None))
    assert spec.query_values == {"q": "", "page": "2"}
    assert spec.body_values == {"name": "", "x": "1"}


def test_body_request_keeps_its_query_string():
    spec = targeting.parse_raw_request("POST /save?tenant=3 HTTP/1.1\nHost: t\n"
                                       "Content-Type: application/x-www-form-urlencoded\n\nname=a")
    _endpoints, forms, _base = targeting.build_targets(spec)
    assert forms[0]["url"] == "http://t/save?tenant=3"
