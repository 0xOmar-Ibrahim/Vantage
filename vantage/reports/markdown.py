"""Markdown report renderer."""

from __future__ import annotations

import datetime

from ..core.models import Finding
from ..core.redaction import redact
from .cvss import cvss_label, cvss_score


def _fmt_time(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts, tz=datetime.UTC).strftime(
        "%Y-%m-%d %H:%M UTC"
    )


def render_markdown(
    program: str,
    findings: list[Finding],
    new_keys: set[str],
    generated_at: float,
) -> str:
    lines: list[str] = [
        f"# Vantage Report — {program}",
        "",
        (
            f"_Generated {_fmt_time(generated_at)} · {len(findings)} validated finding(s), "
            f"{len(new_keys)} new since last report._"
        ),
        "",
        (
            "> Authorized testing only. Evidence below is auto-redacted; verify each "
            "finding manually before submission."
        ),
        "",
    ]

    if not findings:
        lines += ["## Summary", "", "No validated findings to report.", ""]
        return "\n".join(lines)

    # Severity breakdown.
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
    lines += ["## Summary", ""]
    for sev in ("critical", "high", "medium", "low", "info"):
        if counts.get(sev):
            lines.append(f"- **{sev.capitalize()}**: {counts[sev]}")
    lines.append("")

    lines += ["## Findings", ""]
    for i, f in enumerate(findings, 1):
        tag = " 🆕" if f.key in new_keys else ""
        lines.append(f"### {i}. {f.title}{tag}")
        lines.append("")
        lines.append(
            f"- **Severity**: {cvss_label(f.severity)} (CVSS {cvss_score(f.severity):.1f})"
        )
        lines.append(f"- **Class**: `{f.vuln_class}`")
        lines.append(f"- **Host**: {f.host}")
        if f.impact:
            lines.append(f"- **Impact**: {f.impact}")
        lines.append("")
        if f.evidence:
            lines += ["**Evidence**", "", "```", redact(f.evidence), "```", ""]
        if f.repro_steps:
            lines.append("**Reproduction**")
            lines.append("")
            for n, step in enumerate(f.repro_steps, 1):
                lines.append(f"{n}. {step}")
            lines.append("")
    return "\n".join(lines)
