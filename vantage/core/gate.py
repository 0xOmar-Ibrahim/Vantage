"""The 7-Question Gate — the pre-submission checklist.

No finding may be exported to a report until it passes every applicable
question. The gate is deterministic and data-driven so results are auditable.

The seven questions:
  Q1  In scope        — the finding's host clears the program Scope.
  Q2  Accepted impact — the impact matches the program's accepted-impact list.
  Q3  Reproducible    — at least one reproduction step is recorded.
  Q4  Evidence clean  — evidence contains no un-redacted secrets/PII.
  Q5  Has evidence     — some evidence was captured.
  Q6  Severity set    — severity is above INFO.
  Q7  Not duplicate   — the finding key has not already been accepted.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .models import Finding, Severity
from .redaction import find_sensitive
from .scope import Scope


@dataclass
class QuestionResult:
    id: str
    question: str
    passed: bool
    detail: str = ""


@dataclass
class GateResult:
    finding_key: str
    results: list[QuestionResult] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return all(r.passed for r in self.results)

    @property
    def failures(self) -> list[QuestionResult]:
        return [r for r in self.results if not r.passed]

    def summary(self) -> str:
        if self.passed:
            return f"PASS ({len(self.results)}/{len(self.results)} questions)"
        failed = ", ".join(r.id for r in self.failures)
        return f"FAIL — blocked on: {failed}"


class Gate:
    """Runs the 7-Question Gate against a finding for a given program.

    `accepted_impacts` and `already_accepted` (dedup set of finding keys) come
    from the program profile and the store, respectively.
    """

    def __init__(
        self,
        scope: Scope,
        accepted_impacts: list[str],
        already_accepted: set[str] | None = None,
    ) -> None:
        self.scope = scope
        self.accepted_impacts = [i.strip().lower() for i in accepted_impacts]
        self.already_accepted = already_accepted or set()

    def evaluate(self, finding: Finding) -> GateResult:
        results: list[QuestionResult] = []

        # Q1 — in scope
        in_scope = self.scope.is_in_scope(finding.host)
        results.append(
            QuestionResult(
                "Q1", "Is the asset in scope?", in_scope,
                "" if in_scope else f"host {finding.host!r} not in program scope",
            )
        )

        # Q2 — accepted impact
        impact_ok = finding.impact.strip().lower() in self.accepted_impacts
        results.append(
            QuestionResult(
                "Q2", "Is the impact on the program's accepted-impact list?", impact_ok,
                "" if impact_ok else f"impact {finding.impact!r} not in accepted list",
            )
        )

        # Q3 — reproducible
        has_repro = any(s.strip() for s in finding.repro_steps)
        results.append(
            QuestionResult(
                "Q3", "Are reproduction steps recorded?", has_repro,
                "" if has_repro else "no reproduction steps",
            )
        )

        # Q4 — evidence clean (redacted)
        hits = find_sensitive(finding.evidence)
        clean = not hits
        results.append(
            QuestionResult(
                "Q4", "Is the evidence free of un-redacted secrets/PII?", clean,
                "" if clean else "unredacted: " + ", ".join(sorted({h.kind for h in hits})),
            )
        )

        # Q5 — has evidence
        has_evidence = bool(finding.evidence.strip())
        results.append(
            QuestionResult(
                "Q5", "Is there captured evidence?", has_evidence,
                "" if has_evidence else "evidence is empty",
            )
        )

        # Q6 — severity assigned
        sev_ok = finding.severity != Severity.INFO
        results.append(
            QuestionResult(
                "Q6", "Is a severity above INFO assigned?", sev_ok,
                "" if sev_ok else "severity is INFO/unset",
            )
        )

        # Q7 — not a duplicate
        not_dup = finding.key not in self.already_accepted
        results.append(
            QuestionResult(
                "Q7", "Is this finding not a duplicate?", not_dup,
                "" if not_dup else "a finding with this key was already accepted",
            )
        )

        return GateResult(finding_key=finding.key, results=results)
