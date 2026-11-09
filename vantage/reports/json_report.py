"""JSON report renderer."""

from __future__ import annotations

import json

from ..core.models import Finding
from ..core.redaction import redact
from .cvss import cvss_label, cvss_score


def build_items(findings: list[Finding], new_keys: set[str]) -> list[dict]:
    items: list[dict] = []
    for f in findings:
        items.append(
            {
                "key": f.key,
                "title": f.title,
                "vuln_class": f.vuln_class,
                "host": f.host,
                "severity": f.severity.value,
                "severity_label": cvss_label(f.severity),
                "cvss": cvss_score(f.severity),
                "impact": f.impact,
                "evidence": redact(f.evidence),
                "repro_steps": list(f.repro_steps),
                "is_new": f.key in new_keys,
            }
        )
    return items


def render_json(
    program: str,
    findings: list[Finding],
    new_keys: set[str],
    generated_at: float,
) -> str:
    doc = {
        "program": program,
        "generated_at": generated_at,
        "total": len(findings),
        "new": len(new_keys),
        "findings": build_items(findings, new_keys),
    }
    return json.dumps(doc, indent=2, sort_keys=False)
