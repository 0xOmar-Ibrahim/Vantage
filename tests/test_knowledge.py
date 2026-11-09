import pytest

from vantage.core.models import Severity
from vantage.knowledge import KnowledgeError, default_techniques, load_techniques


def test_default_techniques_load():
    techs = default_techniques()
    ids = {t.id for t in techs}
    # core classes must be present
    assert {"idor", "ssrf", "sqli", "ssti", "xxe", "lfi", "xss-reflected"} <= ids
    assert len(techs) >= 10


def test_techniques_have_valid_fields():
    for t in default_techniques():
        assert t.id
        assert isinstance(t.severity_hint, Severity)
        assert t.weight > 0


def test_signals_lowercased():
    ssrf = next(t for t in default_techniques() if t.id == "ssrf")
    assert all(s == s.lower() for s in ssrf.signals.tech_any)
    assert all(s == s.lower() for s in ssrf.signals.path_any)


def test_always_consider_flags():
    by_id = {t.id: t for t in default_techniques()}
    assert by_id["idor"].always_consider is True
    assert by_id["xxe"].always_consider is False


def test_missing_file():
    with pytest.raises(KnowledgeError, match="not found"):
        load_techniques("does-not-exist.yml")


def test_bad_top_level(tmp_path):
    p = tmp_path / "k.yml"
    p.write_text("not_techniques: []\n", encoding="utf-8")
    with pytest.raises(KnowledgeError, match="top-level"):
        load_techniques(p)


def test_empty_list(tmp_path):
    p = tmp_path / "k.yml"
    p.write_text("techniques: []\n", encoding="utf-8")
    with pytest.raises(KnowledgeError, match="non-empty"):
        load_techniques(p)


def test_missing_id(tmp_path):
    p = tmp_path / "k.yml"
    p.write_text("techniques:\n  - name: no id here\n", encoding="utf-8")
    with pytest.raises(KnowledgeError, match="id"):
        load_techniques(p)


def test_bad_severity(tmp_path):
    p = tmp_path / "k.yml"
    p.write_text("techniques:\n  - id: x\n    severity_hint: spicy\n", encoding="utf-8")
    with pytest.raises(KnowledgeError, match="severity"):
        load_techniques(p)


def test_duplicate_ids(tmp_path):
    p = tmp_path / "k.yml"
    p.write_text(
        "techniques:\n  - id: dup\n    severity_hint: low\n"
        "  - id: dup\n    severity_hint: low\n",
        encoding="utf-8",
    )
    with pytest.raises(KnowledgeError, match="Duplicate"):
        load_techniques(p)


def test_non_positive_weight(tmp_path):
    p = tmp_path / "k.yml"
    p.write_text(
        "techniques:\n  - id: x\n    severity_hint: low\n    weight: 0\n",
        encoding="utf-8",
    )
    with pytest.raises(KnowledgeError, match="positive"):
        load_techniques(p)


def test_bad_port_type(tmp_path):
    p = tmp_path / "k.yml"
    p.write_text(
        "techniques:\n  - id: x\n    severity_hint: low\n"
        "    signals:\n      port_any: [notaport]\n",
        encoding="utf-8",
    )
    with pytest.raises(KnowledgeError, match="integers"):
        load_techniques(p)
