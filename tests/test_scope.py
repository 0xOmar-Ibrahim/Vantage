import pytest

from vantage.core.scope import OutOfScopeError, Scope, extract_host


def test_extract_host_variants():
    assert extract_host("https://api.example.com/path?x=1") == "api.example.com"
    assert extract_host("api.example.com:8443") == "api.example.com"
    assert extract_host("API.Example.COM") == "api.example.com"
    assert extract_host("") == ""
    assert extract_host("   ") == ""


def test_wildcard_matches_subdomains_only():
    scope = Scope(in_scope=["*.example.com"])
    assert scope.is_in_scope("sub.example.com")
    assert scope.is_in_scope("a.b.example.com")
    # apex is NOT covered by the wildcard
    assert not scope.is_in_scope("example.com")


def test_apex_added_explicitly():
    scope = Scope(in_scope=["*.example.com", "example.com"])
    assert scope.is_in_scope("example.com")
    assert scope.is_in_scope("sub.example.com")


def test_denylist_wins():
    scope = Scope(in_scope=["*.example.com"], out_of_scope=["blog.example.com"])
    assert scope.is_in_scope("app.example.com")
    assert not scope.is_in_scope("blog.example.com")


def test_empty_allowlist_denies_all():
    scope = Scope(in_scope=[])
    assert not scope.is_in_scope("example.com")


def test_out_of_scope_domain():
    scope = Scope(in_scope=["*.example.com"])
    assert not scope.is_in_scope("evil.com")
    assert not scope.is_in_scope("notexample.com")


def test_cidr_matching():
    scope = Scope(in_scope=["203.0.113.0/24"])
    assert scope.is_in_scope("203.0.113.10")
    assert scope.is_in_scope("http://203.0.113.254:8080/")
    assert not scope.is_in_scope("203.0.114.1")


def test_exact_ip():
    scope = Scope(in_scope=["198.51.100.5"])
    assert scope.is_in_scope("198.51.100.5")
    assert not scope.is_in_scope("198.51.100.6")


def test_assert_in_scope_raises():
    scope = Scope(in_scope=["*.example.com"])
    scope.assert_in_scope("ok.example.com")  # no raise
    with pytest.raises(OutOfScopeError):
        scope.assert_in_scope("evil.com")


def test_filter_preserves_order():
    scope = Scope(in_scope=["*.example.com"])
    targets = ["a.example.com", "evil.com", "b.example.com"]
    assert scope.filter(targets) == ["a.example.com", "b.example.com"]
