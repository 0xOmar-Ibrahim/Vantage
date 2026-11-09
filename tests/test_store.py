from vantage.core.models import Asset, Finding, Phase, Run, Severity
from vantage.core.store import Store


def _store():
    return Store(":memory:")


def test_asset_dedup():
    with _store() as store:
        a = Asset(program="p", host="api.example.com", port=443, path="/v1")
        assert store.upsert_asset(a) is True
        # same (host, port, path) -> dedup
        again = Asset(program="p", host="api.example.com", port=443, path="/v1")
        assert store.upsert_asset(again) is False
        assert len(store.assets("p")) == 1


def test_finding_dedup_and_keys():
    with _store() as store:
        f = Finding(
            program="p", title="IDOR on /users", vuln_class="idor",
            host="api.example.com", severity=Severity.HIGH,
        )
        assert store.upsert_finding(f) is True
        assert store.upsert_finding(f) is False
        assert store.accepted_finding_keys("p") == {f.key}


def test_run_lifecycle():
    with _store() as store:
        run = Run(program="p", phase=Phase.RECON, authorization="auth")
        run_id = store.start_run(run)
        assert run_id > 0
        store.finish_run(run_id, finished_at=123.0)


def test_findings_roundtrip():
    with _store() as store:
        f = Finding(
            program="p", title="SSRF", vuln_class="ssrf", host="x.example.com",
            severity=Severity.CRITICAL, impact="ssrf",
            evidence="body", repro_steps=["step1", "step2"],
        )
        store.upsert_finding(f)
        got = store.findings("p")
        assert len(got) == 1
        assert got[0].severity == Severity.CRITICAL
        assert got[0].repro_steps == ["step1", "step2"]
