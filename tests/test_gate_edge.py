from vantage.core.gate import Gate
from vantage.core.models import Finding, Severity
from vantage.core.scope import Scope


def _scope():
    return Scope(in_scope=["*.example.com"])


def _finding(**over):
    base = dict(
        program="p", title="SSRF", vuln_class="ssrf", host="api.example.com",
        severity=Severity.HIGH, impact="ssrf",
        evidence="returned 169.254.169.254 metadata", repro_steps=["do x"],
    )
    base.update(over)
    return Finding(**base)


def test_pass_summary_text():
    gate = Gate(_scope(), accepted_impacts=["ssrf"])
    res = gate.evaluate(_finding())
    assert res.passed
    assert "PASS" in res.summary()
    assert res.failures == []


def test_fail_summary_lists_ids():
    gate = Gate(_scope(), accepted_impacts=["sql injection"])  # impact mismatch -> Q2
    res = gate.evaluate(_finding(severity=Severity.INFO))      # also Q6
    assert not res.passed
    s = res.summary()
    assert "FAIL" in s
    assert "Q2" in s and "Q6" in s


def test_impact_case_insensitive():
    gate = Gate(_scope(), accepted_impacts=["Server-Side Request Forgery"])
    res = gate.evaluate(_finding(impact="server-side request forgery"))
    q2 = next(r for r in res.results if r.id == "Q2")
    assert q2.passed


def test_whitespace_only_repro_fails_q3():
    gate = Gate(_scope(), accepted_impacts=["ssrf"])
    res = gate.evaluate(_finding(repro_steps=["   ", ""]))
    assert "Q3" in {r.id for r in res.failures}


def test_each_result_has_question_text():
    gate = Gate(_scope(), accepted_impacts=["ssrf"])
    res = gate.evaluate(_finding())
    assert all(r.question for r in res.results)
    assert {r.id for r in res.results} == {"Q1", "Q2", "Q3", "Q4", "Q5", "Q6", "Q7"}


def test_failure_detail_present():
    gate = Gate(_scope(), accepted_impacts=["ssrf"])
    res = gate.evaluate(_finding(host="evil.com"))
    q1 = next(r for r in res.results if r.id == "Q1")
    assert not q1.passed
    assert "evil.com" in q1.detail
