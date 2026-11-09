"""Base adapter plumbing: availability checks and subprocess execution."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field


@dataclass
class HttpResult:
    """A live HTTP endpoint discovered by the prober."""

    host: str
    url: str = ""
    scheme: str = ""
    port: int | None = None
    status_code: int | None = None
    title: str = ""
    webserver: str = ""
    tech: list[str] = field(default_factory=list)


@dataclass
class ToolRun:
    """The result of invoking an external tool."""

    returncode: int
    stdout: str
    stderr: str


def tool_available(binary: str) -> bool:
    """True if `binary` is resolvable on PATH."""
    return shutil.which(binary) is not None


class ToolAdapter:
    """Base class for a CLI wrapper.

    Subclasses set `binary` and `install_hint`, and implement their own parse +
    run methods. `available` is used by the pipeline for graceful degradation.
    """

    binary: str = ""
    install_hint: str = ""

    @property
    def available(self) -> bool:
        return tool_available(self.binary)

    def _run(
        self,
        args: list[str],
        input_text: str | None = None,
        timeout: int = 600,
    ) -> ToolRun:
        """Invoke the tool with a fixed argv (never shell=True). Returns a ToolRun.

        Raises FileNotFoundError if the binary is missing; callers should check
        `available` first for graceful degradation.
        """
        proc = subprocess.run(  # noqa: S603 — fixed argv, no shell
            [self.binary, *args],
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return ToolRun(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)
