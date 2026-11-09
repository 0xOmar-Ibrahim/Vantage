"""The validate engine: gate every candidate finding, promote the passers.

This is where hunt output meets the safety gate built in Phase 0. Each
`validated=False` candidate is evaluated against the 7-Question Gate using the
program's scope and accepted-impact list. Passers are marked `validated=True`
(eligible for reporting); the rest are reported back with the exact questions
they failed, so the gap is actionable rather than a silent drop.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from ...core.config import ProgramProfile
from ...core.gate import Gate
from ...core.models import Phase, Run
from ...core.store import Store


@dataclass
class FailedQuestion:
    id: str
    question: str
    detail: str


@dataclass
class FindingVerdict:
    finding_key: str
    host: str
    title: str
    vuln_class: str
    passed: bool
    failed: list[FailedQuestion] = field(default_factory=list)


@dataclass
class ValidateSummary:
    program: str
    total_candidates: int = 0
    validated: int = 0
    blocked: int = 0
    verdicts: list[FindingVerdict] = field(default_factory=list)

    def render(self) -> str:
        lines = [
            f"Validation summary for {self.program!r}:",
            f"  candidates:  {self.total_candidates}",
            f"  validated:   {self.validated}",
            f"  blocked:     {self.blocked}",
        ]
        blocked = [v for v in self.verdicts if not v.passed]
        if blocked:
            lines.append("  blocked findings:")
            for v in blocked:
                reasons = ", ".join(f"{q.id}" for q in v.failed)
                lines.append(f"    - [{v.vuln_class}] {v.title} @ {v.host}  (failed {reasons})")
                for q in v.failed:
                    detail = f": {q.detail}" if q.detail else ""
                    lines.append(f"        {q.id} {q.question}{detail}")
        return "\n".join(lines)


class ValidateEngine:
    """Validates candidate findings for one program via the 7-Question Gate."""

    def __init__(self, profile: ProgramProfile) -> None:
        self.profile = profile

    def run(self, store: Store) -> ValidateSummary:
        program = self.profile.name
        summary = ValidateSummary(program=program)

        run_id = store.start_run(
            Run(program=program, phase=Phase.VALIDATE, authorization=self.profile.authorization)
        )

        findings = store.findings(program)
        validated_keys = {f.key for f in findings if f.validated}
        candidates = [f for f in findings if not f.validated]
        summary.total_candidates = len(candidates)

        gate = Gate(
            scope=self.profile.scope,
            accepted_impacts=self.profile.accepted_impacts,
            already_accepted=set(validated_keys),
        )

        for finding in candidates:
            result = gate.evaluate(finding)
            verdict = FindingVerdict(
                finding_key=finding.key,
                host=finding.host,
                title=finding.title,
                vuln_class=finding.vuln_class,
                passed=result.passed,
                failed=[
                    FailedQuestion(id=q.id, question=q.question, detail=q.detail)
                    for q in result.failures
                ],
            )
            summary.verdicts.append(verdict)
            if result.passed:
                store.mark_finding_validated(program, finding.key, True)
                gate.already_accepted.add(finding.key)
                summary.validated += 1
            else:
                summary.blocked += 1

        store.finish_run(run_id, finished_at=time.time())
        return summary
