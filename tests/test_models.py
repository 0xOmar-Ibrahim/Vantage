from vantage.core.models import Asset, Finding, Phase, Run, Severity


def test_asset_key_stable_and_distinguishes():
    a = Asset(program="p", host="api.example.com", port=443, path="/v1")
    b = Asset(program="p", host="api.example.com", port=443, path="/v1")
    c = Asset(program="p", host="api.example.com", port=8443, path="/v1")
    assert a.key == b.key          # same (host,port,path) -> same key
    assert a.key != c.key          # different port -> different key
    assert len(a.key) == 16


def test_asset_key_ignores_program_and_source():
    a = Asset(program="p1", host="h", port=80, source="httpx")
    b = Asset(program="p2", host="h", port=80, source="dnsx")
    assert a.key == b.key          # key is surface identity, not provenance


def test_finding_key_normalizes_title_case_and_space():
    f1 = Finding(program="p", title="SSRF in Webhook", vuln_class="ssrf", host="h")
    f2 = Finding(program="p", title="  ssrf in webhook  ", vuln_class="ssrf", host="h")
    assert f1.key == f2.key


def test_finding_key_differs_by_class():
    f1 = Finding(program="p", title="t", vuln_class="ssrf", host="h")
    f2 = Finding(program="p", title="t", vuln_class="idor", host="h")
    assert f1.key != f2.key


def test_severity_and_phase_values():
    assert Severity.CRITICAL.value == "critical"
    assert Phase.RECON.value == "recon"
    assert {s.value for s in Severity} == {"info", "low", "medium", "high", "critical"}


def test_run_defaults():
    run = Run(program="p", phase=Phase.HUNT, authorization="auth")
    assert run.finished_at is None
    assert run.started_at > 0
