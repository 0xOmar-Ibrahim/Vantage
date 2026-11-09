"""Program profiles — per-program scope, authorization, and rules.

A profile is a YAML file. Loading one is the only way to obtain a Scope, and a
profile without a recorded `authorization` handle or any in-scope entry is
rejected: Vantage will not run against a target it cannot prove it is allowed to.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .scope import Scope


class ConfigError(ValueError):
    """Raised when a program profile is missing or invalid."""


@dataclass
class ProgramProfile:
    name: str
    authorization: str  # handle/URL/note proving the engagement is authorized
    scope: Scope
    accepted_impacts: list[str] = field(default_factory=list)
    rate_limit_rps: float = 5.0
    platform: str = ""  # e.g. hackerone, bugcrowd, private

    @classmethod
    def from_dict(cls, data: dict) -> "ProgramProfile":
        if not isinstance(data, dict):
            raise ConfigError("Program profile must be a mapping.")

        name = str(data.get("name", "")).strip()
        if not name:
            raise ConfigError("Program profile requires a non-empty 'name'.")

        authorization = str(data.get("authorization", "")).strip()
        if not authorization:
            raise ConfigError(
                f"Program {name!r} requires an 'authorization' handle "
                "(the program/URL/note that authorizes this engagement). "
                "Vantage will not run without recorded authorization."
            )

        scope_data = data.get("scope") or {}
        in_scope = [str(x) for x in (scope_data.get("in_scope") or [])]
        out_of_scope = [str(x) for x in (scope_data.get("out_of_scope") or [])]
        if not in_scope:
            raise ConfigError(
                f"Program {name!r} has an empty in-scope allowlist. "
                "At least one in-scope entry is required."
            )

        rate = data.get("rate_limit_rps", 5.0)
        try:
            rate_limit_rps = float(rate)
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"Program {name!r} 'rate_limit_rps' must be a number.") from exc
        if rate_limit_rps <= 0:
            raise ConfigError(f"Program {name!r} 'rate_limit_rps' must be positive.")

        return cls(
            name=name,
            authorization=authorization,
            scope=Scope(in_scope=in_scope, out_of_scope=out_of_scope),
            accepted_impacts=[str(x) for x in (data.get("accepted_impacts") or [])],
            rate_limit_rps=rate_limit_rps,
            platform=str(data.get("platform", "")).strip(),
        )

    @classmethod
    def load(cls, path: str | Path) -> "ProgramProfile":
        p = Path(path)
        if not p.is_file():
            raise ConfigError(f"Program profile not found: {p}")
        try:
            data = yaml.safe_load(p.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise ConfigError(f"Invalid YAML in {p}: {exc}") from exc
        return cls.from_dict(data or {})
