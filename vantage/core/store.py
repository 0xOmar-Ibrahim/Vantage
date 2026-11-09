"""Persistent state — SQLite store for assets, findings, and runs.

The store is the backbone of the non-linear workflow: it deduplicates assets and
findings by their stable keys, records per-phase runs, and makes cross-run diffs
possible. It uses only the stdlib `sqlite3`.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Self

from .models import Asset, Finding, Run, Severity

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    program       TEXT NOT NULL,
    phase         TEXT NOT NULL,
    authorization TEXT NOT NULL,
    started_at    REAL NOT NULL,
    finished_at   REAL,
    notes         TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS assets (
    program    TEXT NOT NULL,
    key        TEXT NOT NULL,
    host       TEXT NOT NULL,
    port       INTEGER,
    scheme     TEXT,
    path       TEXT DEFAULT '',
    source     TEXT DEFAULT '',
    tags       TEXT DEFAULT '[]',
    first_seen REAL NOT NULL,
    PRIMARY KEY (program, key)
);

CREATE TABLE IF NOT EXISTS findings (
    program    TEXT NOT NULL,
    key        TEXT NOT NULL,
    title      TEXT NOT NULL,
    vuln_class TEXT NOT NULL,
    host       TEXT NOT NULL,
    severity   TEXT NOT NULL,
    impact     TEXT DEFAULT '',
    evidence   TEXT DEFAULT '',
    repro_steps TEXT DEFAULT '[]',
    validated  INTEGER DEFAULT 0,
    first_seen REAL NOT NULL,
    PRIMARY KEY (program, key)
);

CREATE TABLE IF NOT EXISTS rankings (
    program       TEXT NOT NULL,
    asset_key     TEXT NOT NULL,
    host          TEXT NOT NULL,
    surface_score REAL NOT NULL,
    techniques    TEXT DEFAULT '[]',
    created_at    REAL NOT NULL,
    PRIMARY KEY (program, asset_key)
);

CREATE TABLE IF NOT EXISTS reported (
    program           TEXT NOT NULL,
    finding_key       TEXT NOT NULL,
    first_reported_at REAL NOT NULL,
    PRIMARY KEY (program, finding_key)
);
"""


class Store:
    """A SQLite-backed store. Use as a context manager or call close()."""

    def __init__(self, path: str | Path = "vantage.sqlite") -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.executescript(_SCHEMA)
        self.conn.commit()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        self.conn.close()

    # --- runs -----------------------------------------------------------------
    def start_run(self, run: Run) -> int:
        cur = self.conn.execute(
            "INSERT INTO runs(program, phase, authorization, started_at, notes) "
            "VALUES (?,?,?,?,?)",
            (run.program, run.phase.value, run.authorization, run.started_at, run.notes),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def finish_run(self, run_id: int, finished_at: float) -> None:
        self.conn.execute(
            "UPDATE runs SET finished_at=? WHERE id=?", (finished_at, run_id)
        )
        self.conn.commit()

    # --- assets ---------------------------------------------------------------
    def upsert_asset(self, asset: Asset) -> bool:
        """Insert an asset if new. Returns True if newly inserted, False if seen."""
        existing = self.conn.execute(
            "SELECT 1 FROM assets WHERE program=? AND key=?", (asset.program, asset.key)
        ).fetchone()
        if existing:
            return False
        self.conn.execute(
            "INSERT INTO assets(key, program, host, port, scheme, path, source, tags, first_seen) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (
                asset.key, asset.program, asset.host, asset.port, asset.scheme,
                asset.path, asset.source, json.dumps(asset.tags), asset.first_seen,
            ),
        )
        self.conn.commit()
        return True

    def assets(self, program: str) -> list[Asset]:
        rows = self.conn.execute(
            "SELECT * FROM assets WHERE program=? ORDER BY first_seen", (program,)
        ).fetchall()
        return [
            Asset(
                program=r["program"], host=r["host"], port=r["port"], scheme=r["scheme"],
                path=r["path"], source=r["source"], tags=json.loads(r["tags"]),
                first_seen=r["first_seen"],
            )
            for r in rows
        ]

    # --- findings -------------------------------------------------------------
    def upsert_finding(self, finding: Finding) -> bool:
        """Insert a finding if new. Returns True if newly inserted, False if dup."""
        existing = self.conn.execute(
            "SELECT 1 FROM findings WHERE program=? AND key=?", (finding.program, finding.key)
        ).fetchone()
        if existing:
            return False
        self.conn.execute(
            "INSERT INTO findings(key, program, title, vuln_class, host, severity, impact, "
            "evidence, repro_steps, validated, first_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                finding.key, finding.program, finding.title, finding.vuln_class, finding.host,
                finding.severity.value, finding.impact, finding.evidence,
                json.dumps(finding.repro_steps), int(finding.validated), finding.first_seen,
            ),
        )
        self.conn.commit()
        return True

    def mark_finding_validated(self, program: str, key: str, validated: bool = True) -> None:
        """Set the validated flag on a stored finding."""
        self.conn.execute(
            "UPDATE findings SET validated=? WHERE program=? AND key=?",
            (int(validated), program, key),
        )
        self.conn.commit()

    def accepted_finding_keys(self, program: str) -> set[str]:
        """Keys of findings already recorded for a program (for Gate Q7 dedup)."""
        rows = self.conn.execute(
            "SELECT key FROM findings WHERE program=?", (program,)
        ).fetchall()
        return {r["key"] for r in rows}

    # --- rankings -------------------------------------------------------------
    def save_ranking(
        self,
        program: str,
        asset_key: str,
        host: str,
        surface_score: float,
        techniques: list[dict],
        created_at: float,
    ) -> None:
        """Insert or replace the ranking for an asset (rankings are recomputed)."""
        self.conn.execute(
            "INSERT OR REPLACE INTO rankings"
            "(program, asset_key, host, surface_score, techniques, created_at) "
            "VALUES (?,?,?,?,?,?)",
            (program, asset_key, host, surface_score, json.dumps(techniques), created_at),
        )
        self.conn.commit()

    def rankings(self, program: str) -> list[dict]:
        """Return stored rankings for a program, highest surface score first."""
        rows = self.conn.execute(
            "SELECT * FROM rankings WHERE program=? ORDER BY surface_score DESC, host",
            (program,),
        ).fetchall()
        return [
            {
                "asset_key": r["asset_key"],
                "host": r["host"],
                "surface_score": r["surface_score"],
                "techniques": json.loads(r["techniques"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    # --- reported (cross-run diff bookkeeping) --------------------------------
    def reported_keys(self, program: str) -> set[str]:
        """Finding keys that have already been included in a recorded report."""
        rows = self.conn.execute(
            "SELECT finding_key FROM reported WHERE program=?", (program,)
        ).fetchall()
        return {r["finding_key"] for r in rows}

    def record_reported(self, program: str, keys: set[str], at: float) -> None:
        """Mark finding keys as reported (idempotent; keeps the first timestamp)."""
        self.conn.executemany(
            "INSERT OR IGNORE INTO reported(program, finding_key, first_reported_at) "
            "VALUES (?,?,?)",
            [(program, k, at) for k in keys],
        )
        self.conn.commit()

    def findings(self, program: str) -> list[Finding]:
        rows = self.conn.execute(
            "SELECT * FROM findings WHERE program=? ORDER BY first_seen", (program,)
        ).fetchall()
        return [
            Finding(
                program=r["program"], title=r["title"], vuln_class=r["vuln_class"],
                host=r["host"], severity=Severity(r["severity"]), impact=r["impact"],
                evidence=r["evidence"], repro_steps=json.loads(r["repro_steps"]),
                validated=bool(r["validated"]), first_seen=r["first_seen"],
            )
            for r in rows
        ]
