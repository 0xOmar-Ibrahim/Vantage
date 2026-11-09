"""Phase 5 — Report: shareable output of validated findings.

Only findings that passed the 7-Question Gate (validated=True) are reportable;
the gate is the hard boundary between a candidate and a reportable finding.
Reports come in Markdown or JSON, carry CVSS-aligned scores and redacted
evidence, and support cross-run diffing ("what's new since last report").
"""

from .cvss import cvss_label, cvss_score
from .engine import ReportEngine, ReportResult

__all__ = ["ReportEngine", "ReportResult", "cvss_label", "cvss_score"]
