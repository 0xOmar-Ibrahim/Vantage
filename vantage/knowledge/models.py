"""Knowledge data models: a Technique and the Signals that route it to an asset."""

from __future__ import annotations

from dataclasses import dataclass, field

from ..core.models import Severity


@dataclass
class Signals:
    """Conditions on an asset that make a technique relevant.

    Any single matching value counts as a hit; more hits raise the technique's
    score for that asset. All lists are OR-ed together and across fields.
    """

    tech_any: list[str] = field(default_factory=list)   # substring match on asset tags
    port_any: list[int] = field(default_factory=list)   # exact port match
    path_any: list[str] = field(default_factory=list)   # substring match on asset path
    scheme_any: list[str] = field(default_factory=list)  # exact scheme match


@dataclass
class Technique:
    """One vulnerability class Vantage can route to and (later) hunt for."""

    id: str
    name: str
    severity_hint: Severity
    weight: float = 1.0
    signals: Signals = field(default_factory=Signals)
    # If true, the technique is considered for any live HTTP asset even with no
    # signal hit (broadly-applicable classes like IDOR or reflected XSS).
    always_consider: bool = False
