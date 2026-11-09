import pytest

from vantage.core.config import ConfigError, ProgramProfile


def test_valid_profile():
    profile = ProgramProfile.from_dict(
        {
            "name": "acme",
            "authorization": "https://hackerone.com/acme",
            "scope": {"in_scope": ["*.acme.com"], "out_of_scope": ["blog.acme.com"]},
            "accepted_impacts": ["sql injection"],
            "rate_limit_rps": 3,
        }
    )
    assert profile.name == "acme"
    assert profile.scope.is_in_scope("api.acme.com")
    assert not profile.scope.is_in_scope("blog.acme.com")
    assert profile.rate_limit_rps == 3.0


def test_missing_authorization_rejected():
    with pytest.raises(ConfigError, match="authorization"):
        ProgramProfile.from_dict({"name": "acme", "scope": {"in_scope": ["*.acme.com"]}})


def test_empty_in_scope_rejected():
    with pytest.raises(ConfigError, match="in-scope"):
        ProgramProfile.from_dict(
            {"name": "acme", "authorization": "x", "scope": {"in_scope": []}}
        )


def test_missing_name_rejected():
    with pytest.raises(ConfigError, match="name"):
        ProgramProfile.from_dict({"authorization": "x", "scope": {"in_scope": ["a.com"]}})


def test_non_positive_rate_rejected():
    with pytest.raises(ConfigError, match="positive"):
        ProgramProfile.from_dict(
            {
                "name": "acme",
                "authorization": "x",
                "scope": {"in_scope": ["a.com"]},
                "rate_limit_rps": 0,
            }
        )


def test_load_example_profile(tmp_path):
    p = tmp_path / "prog.yml"
    p.write_text(
        "name: t\nauthorization: auth\nscope:\n  in_scope:\n    - '*.t.com'\n",
        encoding="utf-8",
    )
    profile = ProgramProfile.load(p)
    assert profile.name == "t"
