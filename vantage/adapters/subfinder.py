"""subfinder adapter — passive subdomain enumeration."""

from __future__ import annotations

from .base import ToolAdapter


def parse_subfinder(output: str) -> list[str]:
    """Parse `subfinder -silent` output (one hostname per line) into a list."""
    hosts: list[str] = []
    for line in output.splitlines():
        host = line.strip().lower()
        if host and "." in host:
            hosts.append(host)
    # de-dup, preserve order
    seen: set[str] = set()
    return [h for h in hosts if not (h in seen or seen.add(h))]


class SubfinderAdapter(ToolAdapter):
    binary = "subfinder"
    install_hint = "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"

    def enumerate(self, domain: str, timeout: int = 600) -> list[str]:
        """Return subdomains of `domain`. Empty list if the tool is unavailable."""
        if not self.available:
            return []
        run = self._run(["-silent", "-d", domain], timeout=timeout)
        return parse_subfinder(run.stdout)
