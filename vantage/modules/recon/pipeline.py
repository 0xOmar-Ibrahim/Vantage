"""The recon pipeline: subfinder -> dnsx -> httpx, scope-gated throughout.

Every host is checked against the program Scope before it is resolved or probed,
and again before an Asset is persisted (defense in depth). Each stage degrades
gracefully when its tool is missing, and the summary records what was skipped.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network

from ...adapters import DnsxAdapter, HttpxAdapter, SubfinderAdapter
from ...core.config import ProgramProfile
from ...core.models import Asset, Phase, Run
from ...core.scope import Scope, extract_host
from ...core.store import Store


@dataclass
class ReconSummary:
    program: str
    seeds: list[str] = field(default_factory=list)
    enumerated: int = 0
    in_scope_candidates: int = 0
    resolved: int = 0
    live: int = 0
    new_assets: int = 0
    skipped_tools: list[str] = field(default_factory=list)

    def render(self) -> str:
        lines = [
            f"Recon summary for {self.program!r}:",
            f"  seeds:             {len(self.seeds)}",
            f"  enumerated hosts:  {self.enumerated}",
            f"  in-scope candidates: {self.in_scope_candidates}",
            f"  resolved:          {self.resolved}",
            f"  live (HTTP):       {self.live}",
            f"  new assets stored: {self.new_assets}",
        ]
        if self.skipped_tools:
            lines.append(f"  skipped (not installed): {', '.join(self.skipped_tools)}")
        return "\n".join(lines)


def _is_ip_or_cidr(entry: str) -> bool:
    try:
        ip_network(entry, strict=False)
        return True
    except ValueError:
        try:
            ip_address(entry)
            return True
        except ValueError:
            return False


def seeds_from_scope(scope: Scope) -> list[str]:
    """Derive enumeration/probe seeds from in-scope entries.

    - `*.example.com` -> `example.com` (enumerate the base)
    - `api.example.com` -> `api.example.com` (seed directly)
    - IPs / CIDRs are skipped for enumeration (cannot subdomain-enum an IP) but
      exact IPs are returned as direct probe seeds.
    """
    seeds: list[str] = []
    for entry in scope.in_scope:
        e = entry.strip().lower()
        if not e:
            continue
        if "/" in e:  # CIDR — skip as a seed (too broad to enumerate blindly)
            continue
        if _is_ip_or_cidr(e):
            seeds.append(e)
            continue
        if e.startswith("*."):
            base = e[2:]
            if base:
                seeds.append(base)
        else:
            seeds.append(e)
    # de-dup, preserve order
    out: list[str] = []
    seen: set[str] = set()
    for s in seeds:
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


class ReconPipeline:
    """Orchestrates recon for one program. Adapters are injectable for testing."""

    def __init__(
        self,
        profile: ProgramProfile,
        store: Store,
        subfinder: SubfinderAdapter | None = None,
        dnsx: DnsxAdapter | None = None,
        httpx: HttpxAdapter | None = None,
    ) -> None:
        self.profile = profile
        self.store = store
        self.subfinder = subfinder or SubfinderAdapter()
        self.dnsx = dnsx or DnsxAdapter()
        self.httpx = httpx or HttpxAdapter()

    def run(self) -> ReconSummary:
        scope = self.profile.scope
        summary = ReconSummary(program=self.profile.name)

        run_id = self.store.start_run(
            Run(
                program=self.profile.name,
                phase=Phase.RECON,
                authorization=self.profile.authorization,
            )
        )

        seeds = seeds_from_scope(scope)
        summary.seeds = seeds

        # 1) Enumerate. Always include the seeds themselves as candidates.
        candidates: set[str] = set(seeds)
        if self.subfinder.available:
            for seed in seeds:
                if _is_ip_or_cidr(seed):
                    continue
                candidates.update(self.subfinder.enumerate(seed))
        else:
            summary.skipped_tools.append("subfinder")
        summary.enumerated = len(candidates)

        # 2) Scope gate — the hard filter. Nothing past here is out of scope.
        in_scope = sorted(h for h in candidates if scope.is_in_scope(h))
        summary.in_scope_candidates = len(in_scope)

        # 3) Resolve (dnsx). Unavailable -> pass through (resolution skipped).
        if self.dnsx.available:
            resolved = self.dnsx.resolve(in_scope)
        else:
            summary.skipped_tools.append("dnsx")
            resolved = in_scope
        resolved = [h for h in resolved if scope.is_in_scope(h)]  # re-gate
        summary.resolved = len(resolved)

        # 4) Probe (httpx) and persist live endpoints as assets.
        if self.httpx.available:
            results = self.httpx.probe(resolved, rate_limit_rps=self.profile.rate_limit_rps)
            summary.live = len(results)
            for r in results:
                host = extract_host(r.host) or r.host
                if not scope.is_in_scope(host):  # final defense-in-depth gate
                    continue
                asset = Asset(
                    program=self.profile.name,
                    host=host,
                    port=r.port,
                    scheme=r.scheme or None,
                    path="",
                    source="httpx",
                    tags=r.tech,
                )
                if self.store.upsert_asset(asset):
                    summary.new_assets += 1
        else:
            summary.skipped_tools.append("httpx")
            # No prober: persist resolved hosts as unprobed assets so the surface
            # is still recorded for later phases.
            for host in resolved:
                asset = Asset(program=self.profile.name, host=host, source="dnsx")
                if self.store.upsert_asset(asset):
                    summary.new_assets += 1

        self.store.finish_run(run_id, finished_at=time.time())
        return summary
