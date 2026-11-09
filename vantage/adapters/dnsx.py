"""dnsx adapter — DNS resolution / liveness filtering."""

from __future__ import annotations

from .base import ToolAdapter


def parse_dnsx(output: str) -> list[str]:
    """Parse `dnsx -silent` output (resolvable hostnames, one per line)."""
    hosts: list[str] = []
    for line in output.splitlines():
        host = line.strip().lower()
        if host:
            hosts.append(host)
    seen: set[str] = set()
    return [h for h in hosts if not (h in seen or seen.add(h))]


class DnsxAdapter(ToolAdapter):
    binary = "dnsx"
    install_hint = "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest"

    def resolve(self, hosts: list[str], timeout: int = 600) -> list[str]:
        """Return the subset of `hosts` that resolve.

        If the tool is unavailable, returns the input unchanged (callers treat
        this as "resolution skipped" and continue with graceful degradation).
        """
        if not hosts:
            return []
        if not self.available:
            return list(hosts)
        run = self._run(["-silent"], input_text="\n".join(hosts), timeout=timeout)
        return parse_dnsx(run.stdout)
