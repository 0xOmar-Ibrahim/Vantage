"""HuntContext — the single enforced path for every hunt request.

No detector calls the HTTP client directly. They call `ctx.fetch`, which:
  1. refuses any out-of-scope URL (hard gate, defense in depth), and
  2. acquires a rate-limit token before the request leaves.

The canary is a benign, non-resolving marker used to detect reflection and
redirects without sending any harmful payload.
"""

from __future__ import annotations

from ...adapters.http import HttpClient, Response
from ...core.engine import RateLimiter
from ...core.scope import Scope

# A reserved, non-resolving origin (.invalid per RFC 2606). Used as a redirect /
# CORS canary; Vantage never actually navigates to it.
CANARY_ORIGIN = "https://canary.vantage.invalid"


class HuntContext:
    def __init__(
        self,
        client: HttpClient,
        scope: Scope,
        rate_limiter: RateLimiter,
        canary: str,
        timeout: int = 10,
    ) -> None:
        self.client = client
        self.scope = scope
        self.rate_limiter = rate_limiter
        self.canary = canary
        self.timeout = timeout
        self.requests_made = 0

    def fetch(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        allow_redirects: bool = True,
    ) -> Response | None:
        """Scope-gated, rate-limited GET. Returns None if out of scope or on error."""
        if not self.scope.is_in_scope(url):
            return None
        self.rate_limiter.acquire()
        self.requests_made += 1
        return self.client.get(
            url, headers=headers, allow_redirects=allow_redirects, timeout=self.timeout
        )
