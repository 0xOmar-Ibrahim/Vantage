"""Evidence hygiene — detect and redact sensitive data from captured evidence.

Used by the 7-Question Gate (Q4) to block findings whose evidence still contains
secrets, and by the report exporter to scrub output before it leaves the tool.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

REDACTED = "[REDACTED]"

# Ordered patterns; name is used in gate messages. Keep specific ones first.
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("authorization_header", re.compile(r"(?im)^\s*authorization:\s*.+$")),
    ("cookie_header", re.compile(r"(?im)^\s*(?:set-)?cookie:\s*.+$")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{12,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("password_kv", re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key)\b\s*[=:]\s*\S+")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
]


@dataclass
class SensitiveHit:
    kind: str
    match: str


def find_sensitive(text: str) -> list[SensitiveHit]:
    """Return every sensitive token found in `text` (empty list means clean)."""
    if not text:
        return []
    hits: list[SensitiveHit] = []
    for name, pattern in _PATTERNS:
        for m in pattern.finditer(text):
            hits.append(SensitiveHit(kind=name, match=m.group(0)))
    return hits


def is_clean(text: str) -> bool:
    """True if `text` contains no detectable secrets or PII."""
    return not find_sensitive(text)


def redact(text: str) -> str:
    """Return `text` with all detected sensitive tokens replaced by [REDACTED]."""
    if not text:
        return text
    out = text
    for _name, pattern in _PATTERNS:
        out = pattern.sub(REDACTED, out)
    return out
