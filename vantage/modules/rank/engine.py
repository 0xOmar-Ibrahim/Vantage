"""The ranking engine: map & rank discovered assets.

For each asset the engine computes:
  - a *structural* attack-surface score (how interesting the asset itself is), and
  - a routed list of candidate techniques, each scored by how well the asset's
    signals match the technique.

The overall `surface_score` combines the structural score with the routed
techniques, so Phase 3 (hunt) can work the highest-value assets and their most
relevant techniques first instead of hunting blindly.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from ...core.models import Asset
from ...core.store import Store
from ...knowledge import Technique, default_techniques

# Ports that suggest a non-production / management surface.
INTERESTING_PORTS = {8080, 8443, 8000, 8888, 3000, 5000, 9000, 9090, 7001, 8161, 15672, 9200}

_STRUCTURAL_CAP = 40.0
_SURFACE_CAP = 100.0


@dataclass
class TechniqueMatch:
    technique_id: str
    score: float
    reasons: list[str] = field(default_factory=list)


@dataclass
class AssetRanking:
    asset_key: str
    host: str
    surface_score: float
    structural_score: float
    techniques: list[TechniqueMatch] = field(default_factory=list)

    @property
    def top_technique(self) -> str | None:
        return self.techniques[0].technique_id if self.techniques else None


def structural_score(asset: Asset) -> float:
    """How interesting the asset is on its own, independent of techniques."""
    score = 10.0
    if asset.port and asset.port not in (80, 443):
        score += 10.0
        if asset.port in INTERESTING_PORTS:
            score += 8.0
    if (asset.scheme or "").lower() == "http":
        score += 4.0
    # broader tech fingerprint -> more surface (capped contribution)
    score += 3.0 * min(len(asset.tags), 4)
    return round(min(score, _STRUCTURAL_CAP), 2)


def _match_technique(asset: Asset, tech: Technique) -> TechniqueMatch | None:
    """Score one technique against one asset; None if it does not apply."""
    reasons: list[str] = []
    tags = [t.lower() for t in asset.tags]
    path = (asset.path or "").lower()
    scheme = (asset.scheme or "").lower()

    for needle in tech.signals.tech_any:
        if any(needle in tag for tag in tags):
            reasons.append(f"tech~{needle}")
    if asset.port is not None and asset.port in tech.signals.port_any:
        reasons.append(f"port={asset.port}")
    for kw in tech.signals.path_any:
        if kw and kw in path:
            reasons.append(f"path~{kw}")
    if scheme and scheme in tech.signals.scheme_any:
        reasons.append(f"scheme={scheme}")

    hits = len(reasons)
    if hits == 0 and not tech.always_consider:
        return None

    baseline = 0.5 if tech.always_consider else 0.0
    score = round(tech.weight * (hits + baseline), 2)
    if tech.always_consider and hits == 0:
        reasons.append("baseline")
    return TechniqueMatch(technique_id=tech.id, score=score, reasons=reasons)


class RankEngine:
    """Ranks assets using the technique knowledge base (injectable for tests)."""

    def __init__(self, techniques: list[Technique] | None = None) -> None:
        self.techniques = techniques if techniques is not None else default_techniques()

    def rank_asset(self, asset: Asset) -> AssetRanking:
        structural = structural_score(asset)
        matches = [m for t in self.techniques if (m := _match_technique(asset, t))]
        matches.sort(key=lambda m: (-m.score, m.technique_id))
        surface = round(min(structural + sum(m.score for m in matches), _SURFACE_CAP), 2)
        return AssetRanking(
            asset_key=asset.key,
            host=asset.host,
            surface_score=surface,
            structural_score=structural,
            techniques=matches,
        )

    def rank_program(self, store: Store, program: str, persist: bool = True) -> list[AssetRanking]:
        """Rank every stored asset for a program, highest surface score first."""
        rankings = [self.rank_asset(a) for a in store.assets(program)]
        rankings.sort(key=lambda r: (-r.surface_score, r.host))
        if persist:
            now = time.time()
            for r in rankings:
                store.save_ranking(
                    program=program,
                    asset_key=r.asset_key,
                    host=r.host,
                    surface_score=r.surface_score,
                    techniques=[
                        {"technique_id": m.technique_id, "score": m.score, "reasons": m.reasons}
                        for m in r.techniques
                    ],
                    created_at=now,
                )
        return rankings
