from vantage.core.gate import Gate
from vantage.core.models import Finding, Severity
from vantage.core.scope import Scope


def _scope():
    return Scope(in_scope=["*.example.com", "example.com"])


def _good_finding():
    return Finding(
        program="p",
        title="SSRF in webhook",
        vuln_class="ssrf",
        host="api.example.com",
        severity=Severity.HIGH,
        impact="server-side request forgery",
        evidence="GET /webhook?url=http://169.254.169.254/ returned metadata body",
        repro_steps=["Send the webhook request", "Observe metadata in response"],
    )


def test_clean_finding_passes():
    gate = Gate(_scope(), accepted_impacts=["server-side request forgery"])
    result = gate.evaluate(_good_finding())
    assert result.passed, result.summary()
    assert len(result.results) == 7


def test_out_of_scope_fails_q1():
    gate = Gate(_scope(), accepted_impacts=["server-side request forgery"])
    f = _good_finding()
    f.host = "evil.com"
    result = gate.evaluate(f)
    assert not result.passed
    assert "Q1" in {r.id for r in result.failures}


def test_impact_not_accepted_fails_q2():
    gate = Gate(_scope(), accepted_impacts=["sql injection"])
    result = gate.evaluate(_good_finding())
    assert "Q2" in {r.id for r in result.failures}


def test_no_repro_fails_q3():
    gate = Gate(_scope(), accepted_impacts=["server-side request forgery"])
    f = _good_finding()
    f.repro_steps = []
    assert "Q3" in {r.id for r in gate.evaluate(f).failures}


def test_unredacted_evidence_fails_q4():
    gate = Gate(_scope(), accepted_impacts=["server-side request forgery"])
    f = _good_finding()
    f.evidence = "Authorization: Bearer supersecrettokenvalue123"
    assert "Q4" in {r.id for r in gate.evaluate(f).failures}


def test_empty_evidence_fails_q5():
    gate = Gate(_scope(), accepted_impacts=["server-side request forgery"])
    f = _good_finding()
    f.evidence = ""
    failures = {r.id for r in gate.evaluate(f).failures}
    assert "Q5" in failures


def test_info_severity_fails_q6():
    gate = Gate(_scope(), accepted_impacts=["server-side request forgery"])
    f = _good_finding()
    f.severity = Severity.INFO
    assert "Q6" in {r.id for r in gate.evaluate(f).failures}


def test_duplicate_fails_q7():
    f = _good_finding()
    gate = Gate(
        _scope(),
        accepted_impacts=["server-side request forgery"],
        already_accepted={f.key},
    )
    assert "Q7" in {r.id for r in gate.evaluate(f).failures}
