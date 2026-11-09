"""Load and validate the technique knowledge base from YAML."""

from __future__ import annotations

from pathlib import Path

import yaml

from ..core.models import Severity
from .models import Signals, Technique

DEFAULT_TECHNIQUES_PATH = Path(__file__).parent / "techniques.yml"


class KnowledgeError(ValueError):
    """Raised when the technique knowledge base is missing or invalid."""


def _parse_signals(data: dict) -> Signals:
    data = data or {}
    try:
        ports = [int(p) for p in (data.get("port_any") or [])]
    except (TypeError, ValueError) as exc:
        raise KnowledgeError(f"port_any must be integers: {exc}") from exc
    return Signals(
        tech_any=[str(x).lower() for x in (data.get("tech_any") or [])],
        port_any=ports,
        path_any=[str(x).lower() for x in (data.get("path_any") or [])],
        scheme_any=[str(x).lower() for x in (data.get("scheme_any") or [])],
    )


def _parse_technique(raw: dict) -> Technique:
    if not isinstance(raw, dict):
        raise KnowledgeError("Each technique must be a mapping.")
    tid = str(raw.get("id", "")).strip()
    if not tid:
        raise KnowledgeError("Technique requires a non-empty 'id'.")
    name = str(raw.get("name", "")).strip() or tid
    sev_raw = str(raw.get("severity_hint", "info")).strip().lower()
    try:
        severity = Severity(sev_raw)
    except ValueError as exc:
        raise KnowledgeError(
            f"Technique {tid!r} has invalid severity_hint {sev_raw!r}."
        ) from exc
    try:
        weight = float(raw.get("weight", 1.0))
    except (TypeError, ValueError) as exc:
        raise KnowledgeError(f"Technique {tid!r} 'weight' must be a number.") from exc
    if weight <= 0:
        raise KnowledgeError(f"Technique {tid!r} 'weight' must be positive.")
    return Technique(
        id=tid,
        name=name,
        severity_hint=severity,
        weight=weight,
        signals=_parse_signals(raw.get("signals") or {}),
        always_consider=bool(raw.get("always_consider", False)),
    )


def load_techniques(path: str | Path = DEFAULT_TECHNIQUES_PATH) -> list[Technique]:
    """Load, validate, and return the techniques from a YAML file."""
    p = Path(path)
    if not p.is_file():
        raise KnowledgeError(f"Technique file not found: {p}")
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise KnowledgeError(f"Invalid YAML in {p}: {exc}") from exc
    if not isinstance(data, dict) or "techniques" not in data:
        raise KnowledgeError("Knowledge file must have a top-level 'techniques' list.")
    items = data["techniques"]
    if not isinstance(items, list) or not items:
        raise KnowledgeError("'techniques' must be a non-empty list.")

    techniques = [_parse_technique(t) for t in items]
    ids = [t.id for t in techniques]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise KnowledgeError(f"Duplicate technique ids: {sorted(dupes)}")
    return techniques


def default_techniques() -> list[Technique]:
    """Load the techniques shipped with Vantage."""
    return load_techniques(DEFAULT_TECHNIQUES_PATH)
