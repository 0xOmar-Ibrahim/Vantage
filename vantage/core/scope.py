"""Scope enforcement — the hard authorization gate.

Every target must clear `Scope.is_in_scope` before any probe fires. This is the
single most important safety control in Vantage: it is enforced in code, the
denylist always wins, and an empty allowlist denies everything.

Supported scope entries:
  - host globs:   example.com, *.example.com, api.*.example.com
  - exact IPs:    203.0.113.10
  - CIDR ranges:  203.0.113.0/24

A `*.example.com` entry matches subdomains only. Add `example.com` explicitly to
include the apex.
"""

from __future__ import annotations

import fnmatch
import ipaddress
from dataclasses import dataclass, field
from urllib.parse import urlparse


def extract_host(target: str) -> str:
    """Normalize a URL, host:port, or bare host down to a lowercase host.

    Returns "" if no host can be extracted (which callers treat as out of scope).
    """
    if not target or not target.strip():
        return ""
    t = target.strip()
    # Give urlparse a scheme so it populates netloc rather than path.
    if "://" not in t:
        t = "//" + t
    parsed = urlparse(t)
    host = parsed.hostname or ""
    return host.lower()


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _matches_entry(host: str, entry: str) -> bool:
    """Match a normalized host against one scope entry (glob, IP, or CIDR)."""
    entry = entry.strip().lower()
    if not entry:
        return False

    # CIDR range: only meaningful when the host is an IP.
    if "/" in entry:
        if not _is_ip(host):
            return False
        try:
            return ipaddress.ip_address(host) in ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return False

    # Exact IP or host glob.
    return fnmatch.fnmatch(host, entry)


@dataclass
class Scope:
    """An in-scope allowlist and an out-of-scope denylist for one program.

    `is_in_scope(target)` returns True only if the target matches at least one
    allow entry and no deny entry. Deny always wins; an empty allowlist denies all.
    """

    in_scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)

    def is_in_scope(self, target: str) -> bool:
        host = extract_host(target)
        if not host:
            return False
        if any(_matches_entry(host, d) for d in self.out_of_scope):
            return False
        return any(_matches_entry(host, a) for a in self.in_scope)

    def assert_in_scope(self, target: str) -> None:
        """Raise OutOfScopeError if the target is not authorized. Use at probe sites."""
        if not self.is_in_scope(target):
            raise OutOfScopeError(
                f"Target {target!r} is not in scope and must not be probed."
            )

    def filter(self, targets: list[str]) -> list[str]:
        """Return only the in-scope targets from a list (order preserved)."""
        return [t for t in targets if self.is_in_scope(t)]


class OutOfScopeError(RuntimeError):
    """Raised when an out-of-scope target would be probed."""
