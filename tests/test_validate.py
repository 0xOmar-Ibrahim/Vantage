from vantage.core.config import ProgramProfile
from vantage.core.models import Finding, Severity
from vantage.core.store import Store
from vantage.modules.validate import ValidateEngine


def _profile(accepted=None, in_scope=("*.acme.com",)):
    return ProgramProfile.from_dict(
        {
            "name": "acme",
            "authorization": "https://h1/acme",
            "scope": {"in_scope": list(in_scope)},
            "accepted_impacts": list(accepted if accepted is not None else ["open redirect"]),
        }
    )


def _candidate(**over):
    base = dict(
        program="acme", title="Open redirect via 'next'", vuln_class="open-redirect",
        host="app.acme.com", severity=Severity.LOW, impact="open redirect",
        evidence="GET https://app.acme.com/?next=... -> 302 Location: ...",
        repro_steps=["request", "observe redirect"], validated=False,
    )
    base.update(over)
    return Finding(**base)


def test_passing_candidate_is_validated():
    with Store(":memory:") as store:
        store.upsert_finding(_candidate())
        summary = ValidateEngine(_profile()).run(store)
        assert summary.total_candidates == 1
        assert summary.validated == 1
        assert summary.blocked == 0
        assert store.findings("acme")[0].validated is True


def test_impact_not_accepted_is_blocked_on_q2():
    with Store(":memory:") as store:
        store.upsert_finding(_candidate())
        summary = ValidateEngine(_profile(accepted=["sql injection"])).run(store)
        assert summary.validated == 0
        assert summary.blocked == 1
        failed = {q.id for q in summary.verdicts[0].failed}
        assert "Q2" in failed
        assert store.findings("acme")[0].validated is False


def test_out_of_scope_blocked_on_q1():
    with Store(":memory:") as store:
        store.upsert_finding(_candidate(host="evil.com"))
        summary = ValidateEngine(_profile()).run(store)
        assert summary.blocked == 1
        assert "Q1" in {q.id for q in summary.verdicts[0].failed}


def test_missing_repro_blocked_on_q3():
    with Store(":memory:") as store:
        store.upsert_finding(_candidate(repro_steps=[]))
        summary = ValidateEngine(_profile()).run(store)
        assert "Q3" in {q.id for q in summary.verdicts[0].failed}


def test_unredacted_evidence_blocked_on_q4():
    with Store(":memory:") as store:
        store.upsert_finding(
            _candidate(evidence="Authorization: Bearer supersecrettoken1234567")
        )
        summary = ValidateEngine(_profile()).run(store)
        assert "Q4" in {q.id for q in summary.verdicts[0].failed}


def test_info_severity_blocked_on_q6():
    with Store(":memory:") as store:
        store.upsert_finding(_candidate(severity=Severity.INFO))
        summary = ValidateEngine(_profile()).run(store)
        assert "Q6" in {q.id for q in summary.verdicts[0].failed}


def test_already_validated_not_recounted():
    with Store(":memory:") as store:
        store.upsert_finding(_candidate())
        ValidateEngine(_profile()).run(store)       # validates it
        second = ValidateEngine(_profile()).run(store)  # nothing left to validate
        assert second.total_candidates == 0
        assert second.validated == 0


def test_mixed_batch_counts():
    with Store(":memory:") as store:
        store.upsert_finding(_candidate())  # passes
        store.upsert_finding(
            _candidate(title="CORS reflects origin", vuln_class="cors",
                       impact="cors misconfiguration", severity=Severity.MEDIUM)
        )  # impact not in accepted (only "open redirect") -> blocked
        summary = ValidateEngine(_profile(accepted=["open redirect"])).run(store)
        assert summary.total_candidates == 2
        assert summary.validated == 1
        assert summary.blocked == 1


def test_validate_records_run():
    with Store(":memory:") as store:
        store.upsert_finding(_candidate())
        ValidateEngine(_profile()).run(store)
        row = store.conn.execute(
            "SELECT phase, finished_at FROM runs WHERE phase='validate'"
        ).fetchone()
        assert row is not None and row["finished_at"] is not None


def test_render_lists_blocked_reasons():
    with Store(":memory:") as store:
        store.upsert_finding(_candidate(host="evil.com"))
        summary = ValidateEngine(_profile()).run(store)
        text = summary.render()
        assert "blocked" in text.lower()
        assert "Q1" in text
