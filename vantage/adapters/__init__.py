"""Adapters — thin wrappers over maintained OSS recon/scan CLIs.

Vantage shells out to these tools rather than reimplementing them; that is what
keeps it stable. Each adapter can report whether its binary is available and
degrades gracefully when it is not. Output parsing is kept in pure functions so
it is testable without the tools installed.
"""

from .base import HttpResult, ToolAdapter, tool_available
from .dnsx import DnsxAdapter
from .httpx import HttpxAdapter
from .subfinder import SubfinderAdapter

__all__ = [
    "DnsxAdapter",
    "HttpResult",
    "HttpxAdapter",
    "SubfinderAdapter",
    "ToolAdapter",
    "tool_available",
]
