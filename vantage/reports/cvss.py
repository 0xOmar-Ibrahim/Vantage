"""Severity → CVSS-aligned score mapping.

Vantage does not collect full CVSS vectors during automated hunting, so it maps
each severity bucket to a representative CVSS v3.1 base score within that
severity's band. The number is indicative, not a substitute for manual scoring.
"""

from __future__ import annotations

from ..core.models import Severity

# Representative CVSS v3.1 base scores, each inside its severity band.
_SCORES: dict[Severity, float] = {
    Severity.CRITICAL: 9.5,
    Severity.HIGH: 8.1,
    Severity.MEDIUM: 5.4,
    Severity.LOW: 3.1,
    Severity.INFO: 0.0,
}

_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


def cvss_score(severity: Severity) -> float:
    return _SCORES.get(severity, 0.0)


def cvss_label(severity: Severity) -> str:
    return severity.value.capitalize()


def severity_rank(severity: Severity) -> int:
    """Higher means more severe; used to sort findings critical-first."""
    return _ORDER.get(severity, 0)
