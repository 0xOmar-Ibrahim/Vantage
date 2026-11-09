from pathlib import Path

from vantage.core.models import Asset, Finding, Phase, Run, Severity
from vantage.core.store import Store


def test_program_isolation():
    with Store(":memory:") as store:
        store.upsert_asset(Asset(program="p1", host="a.com"))
        store.upsert_asset(Asset(program="p2", host="b.com"))
        assert {a.host for a in store.assets("p1")} == {"a.com"}
        assert {a.host for a in store.assets("p2")} == {"b.com"}


def test_accepted_keys_scoped_per_program():
    with Store(":memory:") as store:
        f1 = Finding(program="p1", title="t", vuln_class="ssrf", host="a.com")
        f2 = Finding(program="p2", title="t", vuln_class="ssrf", host="a.com")
        store.upsert_finding(f1)
        store.upsert_finding(f2)
        assert store.accepted_finding_keys("p1") == {f1.key}
        assert store.accepted_finding_keys("p2") == {f2.key}


def test_same_identity_stored_in_two_programs():
    # regression: Asset/Finding keys exclude program, so dedup must be per-program.
    with Store(":memory:") as store:
        a1 = Asset(program="p1", host="shared.com", port=443)
        a2 = Asset(program="p2", host="shared.com", port=443)
        assert a1.key == a2.key                 # identical surface identity
        assert store.upsert_asset(a1) is True
        assert store.upsert_asset(a2) is True    # must NOT be treated as a dup
        assert len(store.assets("p1")) == 1
        assert len(store.assets("p2")) == 1


def test_asset_tags_roundtrip():
    with Store(":memory:") as store:
        store.upsert_asset(
            Asset(program="p", host="h", port=443, tags=["nginx", "php"])
        )
        got = store.assets("p")[0]
        assert got.tags == ["nginx", "php"]
        assert got.port == 443


def test_finding_validated_flag_persists():
    with Store(":memory:") as store:
        store.upsert_finding(
            Finding(program="p", title="t", vuln_class="idor", host="h",
                    severity=Severity.MEDIUM, validated=True)
        )
        assert store.findings("p")[0].validated is True


def test_mark_finding_validated():
    with Store(":memory:") as store:
        f = Finding(program="p", title="t", vuln_class="ssrf", host="h",
                    severity=Severity.HIGH)
        store.upsert_finding(f)
        assert store.findings("p")[0].validated is False
        store.mark_finding_validated("p", f.key, True)
        assert store.findings("p")[0].validated is True
        store.mark_finding_validated("p", f.key, False)
        assert store.findings("p")[0].validated is False


def test_run_finish_updates_row():
    with Store(":memory:") as store:
        rid = store.start_run(Run(program="p", phase=Phase.RECON, authorization="a"))
        store.finish_run(rid, finished_at=999.0)
        row = store.conn.execute(
            "SELECT finished_at FROM runs WHERE id=?", (rid,)
        ).fetchone()
        assert row["finished_at"] == 999.0


def test_file_backed_store_persists(tmp_path):
    db = tmp_path / "v.sqlite"
    with Store(db) as store:
        store.upsert_asset(Asset(program="p", host="h"))
    assert Path(db).exists()
    with Store(db) as store2:  # reopen
        assert {a.host for a in store2.assets("p")} == {"h"}


def test_empty_program_queries():
    with Store(":memory:") as store:
        assert store.assets("none") == []
        assert store.findings("none") == []
        assert store.accepted_finding_keys("none") == set()
