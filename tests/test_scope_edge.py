from vantage.core.scope import Scope, extract_host


def test_extract_host_strips_userinfo_and_port():
    assert extract_host("https://user:pass@api.example.com:8443/x") == "api.example.com"


def test_extract_host_bare_host_with_path():
    assert extract_host("example.com/admin") == "example.com"


def test_extract_host_ipv4():
    assert extract_host("http://203.0.113.9:80/") == "203.0.113.9"


def test_middle_wildcard_glob():
    scope = Scope(in_scope=["api.*.example.com"])
    assert scope.is_in_scope("api.eu.example.com")
    assert scope.is_in_scope("api.us.example.com")
    assert not scope.is_in_scope("web.eu.example.com")


def test_denylist_wildcard():
    scope = Scope(in_scope=["*.example.com"], out_of_scope=["*.internal.example.com"])
    assert scope.is_in_scope("app.example.com")
    assert not scope.is_in_scope("db.internal.example.com")


def test_case_insensitive_entries():
    scope = Scope(in_scope=["*.Example.COM"])
    assert scope.is_in_scope("APP.example.com")


def test_cidr_does_not_match_hostname():
    scope = Scope(in_scope=["10.0.0.0/8"])
    assert not scope.is_in_scope("example.com")


def test_blank_and_none_targets():
    scope = Scope(in_scope=["*.example.com"])
    assert not scope.is_in_scope("")
    assert not scope.is_in_scope("   ")


def test_empty_entries_ignored():
    scope = Scope(in_scope=["", "  ", "*.example.com"])
    assert scope.is_in_scope("a.example.com")
    assert not scope.is_in_scope("a.other.com")


def test_filter_all_out():
    scope = Scope(in_scope=["*.example.com"])
    assert scope.filter(["evil.com", "x.test"]) == []
