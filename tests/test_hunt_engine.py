from vantage.adapters.http import Response
from vantage.core.engine import RateLimiter
from vantage.core.models import Asset
from vantage.core.scope import Scope
from vantage.core.store import Store
from vantage.modules.hunt import HuntEngine
from vantage.modules.hunt.engine import build_base_url


class FakeClient:
    def __init__(self, handler):
        self.handler = handler

    def get(self, url, headers=None, allow_redirects=True, timeout=10):
        return self.handler(url, headers or {}, allow_redirects)


def _rl():
    return RateLimiter(1000, clock=lambda: 0.0, sleep=lambda _: None)


def test_build_base_url_variants():
    assert build_base_url(Asset(program="p", host="h", port=443)) == "https://h"
    assert build_base_url(Asset(program="p", host="h", port=80)) == "http://h"
    assert build_base_url(Asset(program="p", host="h", port=8080, scheme="http")) == "http://h:8080"
    assert build_base_url(Asset(program="p", host="h")) == "http://h"


def test_engine_stores_candidates():
    # asset on :8080 routes the exposed-admin technique; /admin returns 200.
    def handler(url, headers, allow_redirects):
        if url.endswith("/admin"):
            return Response(status=200, text="<html>admin panel</html>")
        return Response(status=404, text="")

    scope = Scope(in_scope=["*.acme.com"])
    with Store(":memory:") as store:
        store.upsert_asset(Asset(program="acme", host="app.acme.com", port=8080, scheme="http"))
        summary = HuntEngine().run(
            store=store, program="acme", scope=scope, client=FakeClient(handler),
            authorization="auth", rate_limiter=_rl(),
        )
        findings = store.findings("acme")

    assert summary.assets_hunted == 1
    assert summary.new_findings >= 1
    admin = [f for f in findings if f.vuln_class == "exposed-admin"]
    assert admin  # exposed-admin routed via rank (port signal) and detected
    assert all(f.validated is False for f in findings)  # candidates, not validated


def test_engine_redacts_evidence():
    # a detector that emits a secret in evidence; the engine must redact it.
    from vantage.core.models import Finding, Severity
    from vantage.modules.hunt.detectors import Detector

    class LeakyDetector(Detector):
        technique_id = "cors"  # always-considered, so it is routed to any asset

        def run(self, asset, base_url, ctx):
            return [
                Finding(
                    program=asset.program, title="leak", vuln_class="cors",
                    host=asset.host, severity=Severity.MEDIUM, impact="cors misconfiguration",
                    evidence="Authorization: Bearer supersecrettoken1234567",
                    repro_steps=["x"],
                )
            ]

    scope = Scope(in_scope=["*.acme.com"])
    with Store(":memory:") as store:
        store.upsert_asset(Asset(program="acme", host="app.acme.com", port=443, scheme="https"))
        HuntEngine(detectors=[LeakyDetector()]).run(
            store=store, program="acme", scope=scope,
            client=FakeClient(lambda *a: Response(status=200)),
            authorization="auth", rate_limiter=_rl(),
        )
        f = store.findings("acme")[0]
    assert "supersecrettoken" not in f.evidence
    assert "REDACTED" in f.evidence


def test_engine_never_probes_out_of_scope_host():
    probed = []

    def handler(url, headers, allow_redirects):
        probed.append(url)
        return Response(status=404)

    scope = Scope(in_scope=["*.acme.com"])
    with Store(":memory:") as store:
        # asset whose host is NOT in scope must never be probed
        store.upsert_asset(Asset(program="acme", host="evil.com", port=443, scheme="https"))
        summary = HuntEngine().run(
            store=store, program="acme", scope=scope, client=FakeClient(handler),
            authorization="auth", rate_limiter=_rl(),
        )

    assert summary.assets_hunted == 0
    assert probed == []  # nothing out of scope was ever requested


def test_engine_dedups_findings_across_runs():
    def handler(url, headers, allow_redirects):
        if url.endswith("/admin"):
            return Response(status=200, text="admin")
        return Response(status=404, text="")

    scope = Scope(in_scope=["*.acme.com"])
    with Store(":memory:") as store:
        store.upsert_asset(Asset(program="acme", host="app.acme.com", port=8080, scheme="http"))
        kw = dict(
            store=store, program="acme", scope=scope, client=FakeClient(handler),
            authorization="auth", rate_limiter=_rl(),
        )
        first = HuntEngine().run(**kw)
        second = HuntEngine().run(**kw)
    assert first.new_findings >= 1
    assert second.new_findings == 0  # same candidates deduped


def test_engine_records_hunt_run():
    scope = Scope(in_scope=["*.acme.com"])
    with Store(":memory:") as store:
        store.upsert_asset(Asset(program="acme", host="app.acme.com", port=443, scheme="https"))
        HuntEngine().run(
            store=store, program="acme", scope=scope,
            client=FakeClient(lambda *a: Response(status=404, text="")),
            authorization="auth", rate_limiter=_rl(),
        )
        row = store.conn.execute(
            "SELECT phase, finished_at FROM runs WHERE phase='hunt'"
        ).fetchone()
    assert row is not None
    assert row["finished_at"] is not None
