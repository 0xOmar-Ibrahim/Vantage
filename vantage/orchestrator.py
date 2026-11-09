"""The full-pipeline orchestrator: recon -> rank -> hunt -> validate -> report.

`vantage run <profile>` drives every phase in order against one store, so a whole
engagement is a single command. Each phase is the same engine used by its own
subcommand; the orchestrator just sequences them and reports progress.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from .adapters.http import HttpClient, UrllibClient
from .core.config import ProgramProfile
from .core.engine import RateLimiter
from .core.store import Store
from .modules.hunt import HuntEngine, HuntSummary
from .modules.rank import RankEngine
from .modules.recon import ReconPipeline, ReconSummary
from .modules.validate import ValidateEngine, ValidateSummary
from .reports import ReportEngine, ReportResult


@dataclass
class RunResult:
    recon: ReconSummary
    ranked_assets: int
    hunt: HuntSummary
    validate: ValidateSummary
    report: ReportResult | None = None


def run_pipeline(
    profile: ProgramProfile,
    store: Store,
    *,
    client: HttpClient | None = None,
    rate_limiter: RateLimiter | None = None,
    recon: ReconPipeline | None = None,
    max_assets: int = 25,
    timeout: int = 10,
    report_fmt: str = "md",
    record: bool = True,
    do_report: bool = True,
    echo: Callable[[str], None] = lambda _s: None,
) -> RunResult:
    """Run all phases in order against `store`, returning each phase's result."""
    client = client or UrllibClient()
    rate_limiter = rate_limiter or RateLimiter(profile.rate_limit_rps)
    recon = recon or ReconPipeline(profile, store)

    echo(f"[1/5] Recon — {profile.name} (scope-gated)")
    recon_result = recon.run()
    echo(recon_result.render())

    echo("\n[2/5] Map & Rank")
    rankings = RankEngine().rank_program(store, profile.name)
    echo(f"Ranked {len(rankings)} asset(s).")

    echo("\n[3/5] Hunt — detection-only, rate-limited")
    hunt = HuntEngine().run(
        store=store,
        program=profile.name,
        scope=profile.scope,
        client=client,
        authorization=profile.authorization,
        rate_limiter=rate_limiter,
        max_assets=max_assets,
        timeout=timeout,
    )
    echo(hunt.render())

    echo("\n[4/5] Validate — 7-Question Gate")
    validation = ValidateEngine(profile).run(store)
    echo(validation.render())

    report: ReportResult | None = None
    if do_report:
        echo("\n[5/5] Report")
        report = ReportEngine(profile).generate(store, fmt=report_fmt, record=record)
        echo(f"{report.total} validated finding(s), {report.new} new.")
    else:
        echo("\n[5/5] Report — skipped")

    return RunResult(
        recon=recon_result,
        ranked_assets=len(rankings),
        hunt=hunt,
        validate=validation,
        report=report,
    )
