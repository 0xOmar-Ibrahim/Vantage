import pytest

from vantage.core.config import ConfigError, ProgramProfile


def test_defaults_applied():
    p = ProgramProfile.from_dict(
        {"name": "x", "authorization": "a", "scope": {"in_scope": ["a.com"]}}
    )
    assert p.rate_limit_rps == 5.0
    assert p.accepted_impacts == []
    assert p.platform == ""
    assert p.scope.out_of_scope == []


def test_non_numeric_rate_rejected():
    with pytest.raises(ConfigError, match="number"):
        ProgramProfile.from_dict(
            {"name": "x", "authorization": "a",
             "scope": {"in_scope": ["a.com"]}, "rate_limit_rps": "fast"}
        )


def test_negative_rate_rejected():
    with pytest.raises(ConfigError, match="positive"):
        ProgramProfile.from_dict(
            {"name": "x", "authorization": "a",
             "scope": {"in_scope": ["a.com"]}, "rate_limit_rps": -2}
        )


def test_non_mapping_rejected():
    with pytest.raises(ConfigError, match="mapping"):
        ProgramProfile.from_dict(["not", "a", "dict"])  # type: ignore[arg-type]


def test_whitespace_name_rejected():
    with pytest.raises(ConfigError, match="name"):
        ProgramProfile.from_dict(
            {"name": "   ", "authorization": "a", "scope": {"in_scope": ["a.com"]}}
        )


def test_load_invalid_yaml(tmp_path):
    p = tmp_path / "bad.yml"
    p.write_text("name: [unclosed\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="Invalid YAML"):
        ProgramProfile.load(p)


def test_load_empty_file(tmp_path):
    p = tmp_path / "empty.yml"
    p.write_text("", encoding="utf-8")
    with pytest.raises(ConfigError):
        ProgramProfile.load(p)


def test_shipped_example_profile_loads():
    # the repo's example profile must always be valid
    profile = ProgramProfile.load("programs/example.yml")
    assert profile.name == "example-program"
    assert profile.scope.is_in_scope("api.example.com")
    assert not profile.scope.is_in_scope("blog.example.com")
