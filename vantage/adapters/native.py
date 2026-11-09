"""Native, dependency-free recon fallbacks.

When the ProjectDiscovery CLIs are not installed, Vantage still does real recon
using only the Python standard library plus its own HTTP client:

  - CrtShSource     passive subdomain enumeration via crt.sh (certificate
                    transparency) — no API key, no installed tool
  - NativeResolver  DNS resolution via socket.getaddrinfo
  - NativeHttpProber HTTP/HTTPS probing via UrllibClient, with lightweight tech
                    fingerprinting from response headers and body

Each mirrors the interface of the external adapter it replaces, so the recon
pipeline can swap them in transparently.
"""

from __future__ import annotations

import json
import re
import socket
from collections.abc import Callable

from ..core.engine import RateLimiter
from .base import HttpResult
from .http import HttpClient, UrllibClient

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

# Body substrings -> technology label.
_BODY_SIGNATURES: list[tuple[str, str]] = [
    ("wp-content", "wordpress"),
    ("/_next/", "next.js"),
    ("window.__nuxt__", "nuxt"),
    ("ng-version", "angular"),
    ("data-reactroot", "react"),
    ("csrfmiddlewaretoken", "django"),
    ("drupal-settings-json", "drupal"),
    ("x-drupal", "drupal"),
    ("laravel_session", "laravel"),
]


def _guess_tech(headers: dict[str, str], body: str) -> list[str]:
    tech: list[str] = []
    server = headers.get("server", "")
    if server:
        tech.append(server.split("/")[0].strip())
    powered = headers.get("x-powered-by", "")
    if powered:
        tech.append(powered.split("/")[0].strip())
    if headers.get("x-generator"):
        tech.append(headers["x-generator"].split("/")[0].strip())
    low = body.lower()
    for needle, name in _BODY_SIGNATURES:
        if needle in low:
            tech.append(name)
    # de-dup case-insensitively, preserve order
    out: list[str] = []
    seen: set[str] = set()
    for t in tech:
        t = t.strip()
        if t and t.lower() not in seen:
            seen.add(t.lower())
            out.append(t)
    return out


class NativeResolver:
    """DNS liveness filtering via the standard library."""

    def __init__(self, resolve_fn: Callable[[str], object] | None = None) -> None:
        self._resolve = resolve_fn or (lambda h: socket.getaddrinfo(h, None))
        self.available = True

    def resolve(self, hosts: list[str], timeout: int = 600) -> list[str]:
        if not hosts:
            return []
        out: list[str] = []
        for h in hosts:
            try:
                self._resolve(h)
            except OSError:
                continue
            out.append(h)
        return out


class NativeHttpProber:
    """HTTP/HTTPS probing via UrllibClient, HTTPS first then HTTP."""

    def __init__(self, client: HttpClient | None = None) -> None:
        self.client = client or UrllibClient()
        self.available = True

    def probe(
        self,
        hosts: list[str],
        rate_limit_rps: float | None = None,
        timeout: int = 10,
    ) -> list[HttpResult]:
        if not hosts:
            return []
        limiter = RateLimiter(rate_limit_rps or 5)
        results: list[HttpResult] = []
        for host in hosts:
            res = self._probe_one(host, limiter, timeout)
            if res is not None:
                results.append(res)
        return results

    def _probe_one(self, host: str, limiter: RateLimiter, timeout: int) -> HttpResult | None:
        for scheme, port in (("https", 443), ("http", 80)):
            limiter.acquire()
            resp = self.client.get(f"{scheme}://{host}", timeout=timeout)
            if resp is None:
                continue
            body = resp.text or ""
            title = ""
            m = _TITLE_RE.search(body)
            if m:
                title = m.group(1).strip()[:200]
            return HttpResult(
                host=host,
                url=f"{scheme}://{host}",
                scheme=scheme,
                port=port,
                status_code=resp.status,
                title=title,
                webserver=resp.header("server") or "",
                tech=_guess_tech(resp.headers, body),
            )
        return None


def parse_crtsh(text: str, domain: str) -> list[str]:
    """Parse crt.sh JSON output into a sorted list of in-domain hostnames."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return []
    if not isinstance(data, list):
        return []
    names: set[str] = set()
    for row in data:
        if not isinstance(row, dict):
            continue
        value = str(row.get("name_value", ""))
        for name in value.splitlines():
            n = name.strip().lower().lstrip("*.")
            if n and "@" not in n and (n == domain or n.endswith("." + domain)):
                names.add(n)
    return sorted(names)


class CrtShSource:
    """Passive subdomain enumeration via crt.sh certificate transparency."""

    def __init__(self, client: HttpClient | None = None) -> None:
        # crt.sh responses can be large; allow a generous body cap.
        self.client = client or UrllibClient(max_bytes=8_000_000)
        self.available = True

    def enumerate(self, domain: str, timeout: int = 30) -> list[str]:
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        resp = self.client.get(url, timeout=timeout)
        if resp is None:
            return []
        return parse_crtsh(resp.text, domain)
