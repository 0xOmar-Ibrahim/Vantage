"""Shared data models for Vantage.

These dataclasses are the common vocabulary between phases. They are
intentionally storage-agnostic; persistence lives in `store.py`.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from enum import Enum


class Phase(str, Enum):
    """The five non-linear workflow phases."""

    RECON = "recon"
    RANK = "rank"
    HUNT = "hunt"
    VALIDATE = "validate"
    REPORT = "report"


class Severity(str, Enum):
    """CVSS-aligned severity buckets."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Asset:
    """A discovered, in-scope asset (host, service, or endpoint)."""

    program: str
    host: str
    port: int | None = None
    scheme: str | None = None
    path: str = ""
    source: str = ""  # which recon adapter found it
    tags: list[str] = field(default_factory=list)
    first_seen: float = field(default_factory=time.time)

    @property
    def key(self) -> str:
        """Stable dedup key for (host, port, path)."""
        raw = f"{self.host}|{self.port or ''}|{self.path}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]


@dataclass
class Finding:
    """A candidate vulnerability, before or after validation."""

    program: str
    title: str
    vuln_class: str  # e.g. "ssrf", "idor", "sqli"
    host: str
    severity: Severity = Severity.INFO
    impact: str = ""  # must match an accepted-impact for the program
    evidence: str = ""  # captured request/response or output
    repro_steps: list[str] = field(default_factory=list)
    validated: bool = False
    first_seen: float = field(default_factory=time.time)

    @property
    def key(self) -> str:
        """Stable dedup key: same class on same host with same title is one bug."""
        raw = f"{self.vuln_class}|{self.host}|{self.title.strip().lower()}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]


@dataclass
class Run:
    """One execution of a phase against a program."""

    program: str
    phase: Phase
    authorization: str  # the recorded authorization handle for this run
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    notes: str = ""
