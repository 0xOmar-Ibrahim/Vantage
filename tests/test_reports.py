import json

from vantage.core.config import ProgramProfile
from vantage.core.models import Finding, Severity
from vantage.core.store import Store
from vantage.reports import ReportEngine, cvss_label, cvss_score
from vantage.reports.cvss import severity_rank


def _profile():
    return ProgramProfile.from_dict(
        {"name": "acme", "authorization": "a", "scope": {"in_scope": ["*.acme.com"]}}
    )


def _validated(store, **over):
    base = dict(
        program="acme", title="SSRF in webhook", vuln_class="ssrf", host="api.acme.com",
        severity=Severity.HIGH, impact="ssrf", evidence="GET /x -> metadata",
        repro_steps=["step 1", "step 2"], validated=True,
    )
    base.update(over)
    store.upsert_finding(Finding(**base))


# --- cvss ---------------------------------------------------------------------

def test_cvss_mapping_bands():
    assert cvss_score(Severity.CRITICAL) >= 9.0
    assert 7.0 <= cvss_score(Severity.HIGH) < 9.0
    assert 4.0 <= cvss_score(Severity.MEDIUM) < 7.0
    assert cvss_score(Severity.INFO) == 0.0
    assert cvss_label(Severity.HIGH) == "High"


def test_severity_rank_orders_critical_first():
    assert severity_rank(Severity.CRITICAL) > severity_rank(Severity.HIGH)
    assert severity_rank(Severity.HIGH) > severity_rank(Severity.LOW)


# --- engine: only validated findings are reported -----------------------------

def test_only_validated_findings_included():
    with Store(":memory:") as store:
        _validated(store)  # validated
        store.upsert_finding(
            Finding(program="acme", title="candidate", vuln_class="xss",
                    host="api.acme.com", severity=Severity.LOW, validated=False)
        )
        result = ReportEngine(_profile()).generate(store, fmt="json")
        doc = json.loads(result.content)
    assert doc["total"] == 1
    assert doc["findings"][0]["title"] == "SSRF in webhook"


def test_markdown_contains_core_fields():
    with Store(":memory:") as store:
        _validated(store)
        result = ReportEngine(_profile()).generate(store, fmt="md")
    md = result.content
    assert "# Vantage Report — acme" in md
    assert "SSRF in webhook" in md
    assert "CVSS 8.1" in md
    assert "step 1" in md
    assert "```" in md  # evidence block


def test_markdown_redacts_evidence():
    with Store(":memory:") as store:
        _validated(store, evidence="token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.abcdefdummy")
        result = ReportEngine(_profile()).generate(store, fmt="md")
    assert "REDACTED" in result.content
    assert "eyJhbGciOiJIUzI1NiJ9" not in result.content


def test_sorted_critical_first():
    with Store(":memory:") as store:
        _validated(store, title="low one", vuln_class="a", severity=Severity.LOW)
        _validated(store, title="crit one", vuln_class="b", severity=Severity.CRITICAL)
        result = ReportEngine(_profile()).generate(store, fmt="md")
    assert result.content.index("crit one") < result.content.index("low one")


def test_empty_report():
    with Store(":memory:") as store:
        result = ReportEngine(_profile()).generate(store, fmt="md")
    assert result.total == 0
    assert "No validated findings" in result.content


# --- cross-run diff -----------------------------------------------------------

def test_new_then_recorded_then_not_new():
    with Store(":memory:") as store:
        _validated(store)
        first = ReportEngine(_profile()).generate(store, fmt="json", record=True)
        assert first.new == 1
        second = ReportEngine(_profile()).generate(store, fmt="json")
        assert second.new == 0  # already recorded as reported
        assert second.total == 1  # still present, just not new


def test_new_flag_in_json():
    with Store(":memory:") as store:
        _validated(store)
        ReportEngine(_profile()).generate(store, fmt="json", record=True)
        _validated(store, title="fresh one", vuln_class="idor", severity=Severity.MEDIUM)
        result = ReportEngine(_profile()).generate(store, fmt="json")
        doc = json.loads(result.content)
    by_title = {f["title"]: f["is_new"] for f in doc["findings"]}
    assert by_title["fresh one"] is True
    assert by_title["SSRF in webhook"] is False


def test_record_without_record_flag_does_not_persist():
    with Store(":memory:") as store:
        _validated(store)
        ReportEngine(_profile()).generate(store, fmt="json", record=False)
        assert store.reported_keys("acme") == set()


def test_invalid_format_raises():
    with Store(":memory:") as store:
        try:
            ReportEngine(_profile()).generate(store, fmt="pdf")
        except ValueError as e:
            assert "format" in str(e)
        else:
            raise AssertionError("expected ValueError")


def test_report_records_run():
    with Store(":memory:") as store:
        _validated(store)
        ReportEngine(_profile()).generate(store, fmt="md")
        row = store.conn.execute(
            "SELECT phase, finished_at FROM runs WHERE phase='report'"
        ).fetchone()
    assert row is not None and row["finished_at"] is not None
