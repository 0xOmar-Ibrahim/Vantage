"""The recon pipeline: enumerate -> resolve -> probe, scope-gated throughout.

Each stage prefers its external ProjectDiscovery tool (subfinder / dnsx / httpx)
when installed, and otherwise falls back to a native, dependency-free source:

  enumerate : subfinder   -> crt.sh (certificate transparency)
  resolve   : dnsx        -> socket.getaddrinfo
  probe     : httpx       -> UrllibClient-based prober

So recon produces real, live assets even with no external tools installed. Every
host is scope-checked before it is resolved or probed, and again before an Asset
is persisted (defense in depth). Candidates are capped to keep a run bounded.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network

from ...adapters import DnsxAdapter, HttpxAdapter, SubfinderAdapter
from ...adapters.native import CrtShSource, NativeHttpProber, NativeResolver
from ...core.config import ProgramProfile
from ...core.models import Asset, Phase, Run
from ...core.scope import Scope, extract_host
from ...core.store import Store

DEFAULT_MAX_CANDIDATES = 500


@dataclass
class ReconSummary:
    program: str
    seeds: list[str] = field(default_factory=list)
    enumerated: int = 0
    in_scope_candidates: int = 0
    resolved: int = 0
    live: int = 0
    new_assets: int = 0
    enum_source: str = ""
    resolve_source: str = ""
    probe_source: str = ""

    def render(self) -> str:
        return "\n".join(
            [
                f"Recon summary for {self.program!r}:",
                f"  seeds:               {len(self.seeds)}",
                f"  enumerated hosts:    {self.enumerated}  (via {self.enum_source})",
                f"  in-scope candidates: {self.in_scope_candidates}",
                f"  resolved:            {self.resolved}  (via {self.resolve_source})",
                f"  live (HTTP):         {self.live}  (via {self.probe_source})",
                f"  new assets stored:   {self.new_assets}",
            ]
        )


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
    out: list[str] = []
    seen: set[str] = set()
    for s in seeds:
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


class ReconPipeline:
    """Orchestrates recon for one program. Every source is injectable for testing."""

    def __init__(
        self,
        profile: ProgramProfile,
        store: Store,
        subfinder: SubfinderAdapter | None = None,
        dnsx: DnsxAdapter | None = None,
        httpx: HttpxAdapter | None = None,
        crtsh: CrtShSource | None = None,
        resolver: NativeResolver | None = None,
        prober: NativeHttpProber | None = None,
        max_candidates: int = DEFAULT_MAX_CANDIDATES,
    ) -> None:
        self.profile = profile
        self.store = store
        # external tools (preferred when available)
        self.subfinder = subfinder or SubfinderAdapter()
        self.dnsx = dnsx or DnsxAdapter()
        self.httpx = httpx or HttpxAdapter()
        # native fallbacks (always available)
        self.crtsh = crtsh or CrtShSource()
        self.resolver = resolver or NativeResolver()
        self.prober = prober or NativeHttpProber()
        self.max_candidates = max_candidates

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

        # 1) Enumerate (subfinder, else crt.sh). Seeds are always candidates.
        candidates: set[str] = set(seeds)
        domain_seeds = [s for s in seeds if not _is_ip_or_cidr(s)]
        if self.subfinder.available:
            summary.enum_source = "subfinder"
            for seed in domain_seeds:
                candidates.update(self.subfinder.enumerate(seed))
        else:
            summary.enum_source = "crt.sh (native)"
            for seed in domain_seeds:
                candidates.update(self.crtsh.enumerate(seed))
        summary.enumerated = len(candidates)

        # 2) Scope gate — the hard filter. Nothing past here is out of scope.
        in_scope = sorted(h for h in candidates if scope.is_in_scope(h))
        in_scope = in_scope[: self.max_candidates]
        summary.in_scope_candidates = len(in_scope)

        # 3) Resolve (dnsx, else native DNS).
        if self.dnsx.available:
            summary.resolve_source = "dnsx"
            resolved = self.dnsx.resolve(in_scope)
        else:
            summary.resolve_source = "native-dns"
            resolved = self.resolver.resolve(in_scope)
        resolved = [h for h in resolved if scope.is_in_scope(h)]  # re-gate
        summary.resolved = len(resolved)

        # 4) Probe (httpx, else native HTTP prober) and persist live assets.
        if self.httpx.available:
            summary.probe_source = "httpx"
            results = self.httpx.probe(resolved, rate_limit_rps=self.profile.rate_limit_rps)
        else:
            summary.probe_source = "native-http"
            results = self.prober.probe(resolved, rate_limit_rps=self.profile.rate_limit_rps)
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
                source=summary.probe_source,
                tags=r.tech,
            )
            if self.store.upsert_asset(asset):
                summary.new_assets += 1

        self.store.finish_run(run_id, finished_at=time.time())
        return summary
