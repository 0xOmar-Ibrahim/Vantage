"""A minimal, injectable HTTP client for the hunt phase.

Detectors depend on the `HttpClient` protocol, never on this concrete class, so
tests inject a fake and never touch the network. The real client is read-only by
construction: GET requests only, a bounded response size, and optional control
over redirect following (needed to read `Location` for open-redirect checks).
"""

from __future__ import annotations

import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Protocol


@dataclass
class Response:
    status: int
    headers: dict[str, str] = field(default_factory=dict)  # keys lower-cased
    text: str = ""
    url: str = ""

    def header(self, name: str) -> str | None:
        return self.headers.get(name.lower())


class HttpClient(Protocol):
    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        allow_redirects: bool = True,
        timeout: int = 10,
    ) -> Response | None:
        ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401, ANN001
        return None  # do not follow; surfaces the 3xx as an HTTPError


def _response_from(obj, url: str, max_bytes: int) -> Response:
    try:
        raw = obj.read(max_bytes)
    except Exception:  # noqa: BLE001 - body is best-effort
        raw = b""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
    headers = {str(k).lower(): str(v) for k, v in dict(obj.headers).items()}
    status = getattr(obj, "status", None) or getattr(obj, "code", 0) or 0
    return Response(status=int(status), headers=headers, text=text, url=url)


class UrllibClient:
    """A read-only GET client built on urllib. User-Agent is a generic tool name."""

    def __init__(
        self,
        user_agent: str = "Vantage (authorized security testing)",
        max_bytes: int = 200_000,
    ) -> None:
        self.user_agent = user_agent
        self.max_bytes = max_bytes
        self._follow = urllib.request.build_opener()
        self._nofollow = urllib.request.build_opener(_NoRedirect)

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        allow_redirects: bool = True,
        timeout: int = 10,
    ) -> Response | None:
        h = {"User-Agent": self.user_agent}
        if headers:
            h.update(headers)
        try:
            req = urllib.request.Request(url, headers=h, method="GET")  # noqa: S310
        except ValueError:
            return None
        opener = self._follow if allow_redirects else self._nofollow
        try:
            resp = opener.open(req, timeout=timeout)  # noqa: S310
        except urllib.error.HTTPError as e:
            return _response_from(e, url, self.max_bytes)  # 3xx/4xx/5xx still a response
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            return None
        return _response_from(resp, resp.geturl(), self.max_bytes)
