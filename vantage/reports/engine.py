"""The report engine: render validated findings, track what's new."""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from ..core.config import ProgramProfile
from ..core.models import Phase, Run
from ..core.store import Store
from .cvss import severity_rank
from .json_report import render_json
from .markdown import render_markdown


@dataclass
class ReportResult:
    program: str
    fmt: str
    content: str
    total: int = 0
    new: int = 0
    by_severity: dict[str, int] = field(default_factory=dict)


class ReportEngine:
    """Builds a report of the validated findings for one program."""

    def __init__(self, profile: ProgramProfile) -> None:
        self.profile = profile

    def generate(
        self,
        store: Store,
        fmt: str = "md",
        record: bool = False,
        now: float | None = None,
    ) -> ReportResult:
        if fmt not in ("md", "json"):
            raise ValueError(f"unknown report format {fmt!r} (expected 'md' or 'json')")
        program = self.profile.name
        generated_at = now if now is not None else time.time()

        run_id = store.start_run(
            Run(program=program, phase=Phase.REPORT, authorization=self.profile.authorization)
        )

        findings = [f for f in store.findings(program) if f.validated]
        findings.sort(key=lambda f: (-severity_rank(f.severity), f.host, f.title))

        reported = store.reported_keys(program)
        new_keys = {f.key for f in findings if f.key not in reported}

        if fmt == "md":
            content = render_markdown(program, findings, new_keys, generated_at)
        else:
            content = render_json(program, findings, new_keys, generated_at)

        by_severity: dict[str, int] = {}
        for f in findings:
            by_severity[f.severity.value] = by_severity.get(f.severity.value, 0) + 1

        if record and new_keys:
            store.record_reported(program, new_keys, generated_at)

        store.finish_run(run_id, finished_at=time.time())
        return ReportResult(
            program=program,
            fmt=fmt,
            content=content,
            total=len(findings),
            new=len(new_keys),
            by_severity=by_severity,
        )
