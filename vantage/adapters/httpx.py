"""httpx adapter — HTTP probing and tech fingerprinting."""

from __future__ import annotations

import json

from .base import HttpResult, ToolAdapter


def _as_int(value: object) -> int | None:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def parse_httpx(output: str) -> list[HttpResult]:
    """Parse `httpx -json` output (one JSON object per line) into HttpResults.

    Malformed lines are skipped so one bad line never aborts a run.
    """
    results: list[HttpResult] = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        host = str(obj.get("host") or obj.get("input") or "").strip().lower()
        if not host:
            continue
        tech = obj.get("tech") or obj.get("technologies") or []
        if not isinstance(tech, list):
            tech = []
        results.append(
            HttpResult(
                host=host,
                url=str(obj.get("url") or ""),
                scheme=str(obj.get("scheme") or ""),
                port=_as_int(obj.get("port")),
                status_code=_as_int(obj.get("status_code")),
                title=str(obj.get("title") or ""),
                webserver=str(obj.get("webserver") or ""),
                tech=[str(t) for t in tech],
            )
        )
    return results


class HttpxAdapter(ToolAdapter):
    binary = "httpx"
    install_hint = "go install github.com/projectdiscovery/httpx/cmd/httpx@latest"

    def probe(
        self,
        hosts: list[str],
        rate_limit_rps: float | None = None,
        timeout: int = 600,
    ) -> list[HttpResult]:
        """Probe `hosts`, returning live HTTP endpoints. Empty if tool unavailable."""
        if not hosts:
            return []
        if not self.available:
            return []
        args = ["-silent", "-json", "-no-color"]
        if rate_limit_rps:
            args += ["-rate-limit", str(max(1, int(rate_limit_rps)))]
        run = self._run(args, input_text="\n".join(hosts), timeout=timeout)
        return parse_httpx(run.stdout)
