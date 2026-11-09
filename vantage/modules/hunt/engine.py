"""The hunt engine: run routed detectors against top-ranked assets, safely."""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field

from ...adapters.http import HttpClient
from ...core.engine import RateLimiter
from ...core.models import Asset, Phase, Run
from ...core.redaction import redact
from ...core.scope import Scope
from ...core.store import Store
from ..rank import RankEngine
from .context import HuntContext
from .detectors import Detector, default_detectors


@dataclass
class HuntSummary:
    program: str
    assets_hunted: int = 0
    requests_made: int = 0
    new_findings: int = 0
    by_technique: dict[str, int] = field(default_factory=dict)

    def render(self) -> str:
        lines = [
            f"Hunt summary for {self.program!r}:",
            f"  assets hunted:   {self.assets_hunted}",
            f"  requests made:   {self.requests_made}",
            f"  new candidates:  {self.new_findings}",
        ]
        for tid, n in sorted(self.by_technique.items(), key=lambda kv: (-kv[1], kv[0])):
            lines.append(f"    - {tid}: {n}")
        return "\n".join(lines)


def build_base_url(asset: Asset) -> str:
    scheme = (asset.scheme or ("https" if asset.port == 443 else "http")).lower()
    if asset.port and asset.port not in (80, 443):
        netloc = f"{asset.host}:{asset.port}"
    else:
        netloc = asset.host
    return f"{scheme}://{netloc}"


class HuntEngine:
    def __init__(self, detectors: list[Detector] | None = None) -> None:
        self.detectors: dict[str, list[Detector]] = {}
        for d in detectors or default_detectors():
            self.detectors.setdefault(d.technique_id, []).append(d)

    def run(
        self,
        store: Store,
        program: str,
        scope: Scope,
        client: HttpClient,
        authorization: str,
        rate_limiter: RateLimiter | None = None,
        max_assets: int = 25,
        canary: str | None = None,
        timeout: int = 10,
    ) -> HuntSummary:
        rate_limiter = rate_limiter or RateLimiter(5)
        canary = canary or secrets.token_hex(6)
        ctx = HuntContext(client, scope, rate_limiter, canary, timeout=timeout)
        summary = HuntSummary(program=program)

        # Ensure we have rankings to drive prioritization.
        rankings = store.rankings(program)
        if not rankings:
            RankEngine().rank_program(store, program)
            rankings = store.rankings(program)

        assets_by_key = {a.key: a for a in store.assets(program)}
        run_id = store.start_run(
            Run(program=program, phase=Phase.HUNT, authorization=authorization)
        )

        for ranking in rankings[:max_assets]:
            asset = assets_by_key.get(ranking["asset_key"])
            if asset is None:
                continue
            base_url = build_base_url(asset)
            if not scope.is_in_scope(base_url):  # defense in depth
                continue
            summary.assets_hunted += 1

            for match in ranking["techniques"]:
                tid = match["technique_id"]
                for detector in self.detectors.get(tid, []):
                    for finding in detector.run(asset, base_url, ctx):
                        finding.evidence = redact(finding.evidence)  # evidence hygiene
                        finding.validated = False  # candidate; must pass the gate later
                        if store.upsert_finding(finding):
                            summary.new_findings += 1
                            summary.by_technique[tid] = summary.by_technique.get(tid, 0) + 1

        summary.requests_made = ctx.requests_made
        store.finish_run(run_id, finished_at=time.time())
        return summary
