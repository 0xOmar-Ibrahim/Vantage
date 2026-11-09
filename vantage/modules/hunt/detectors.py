"""Native, detection-only vulnerability detectors.

Each detector is keyed to a technique id from the knowledge base. All checks are
non-destructive: they look for reflected markers, permissive headers, or exposed
paths. They flag *candidates* for human validation — they never exploit.
"""

from __future__ import annotations

from typing import ClassVar
from urllib.parse import urlencode, urlsplit, urlunsplit

from ...core.models import Finding, Severity
from .context import CANARY_ORIGIN, HuntContext


def _with_query(base_url: str, param: str, value: str) -> str:
    parts = urlsplit(base_url)
    query = urlencode({param: value})
    existing = parts.query
    merged = f"{existing}&{query}" if existing else query
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", merged, ""))


class Detector:
    technique_id: str = ""
    name: str = ""

    def run(self, asset, base_url: str, ctx: HuntContext) -> list[Finding]:
        raise NotImplementedError


class OpenRedirectDetector(Detector):
    technique_id = "open-redirect"
    name = "Open Redirect"
    params: ClassVar[list[str]] = ["redirect", "url", "next", "dest", "return", "continue", "goto", "r"]

    def run(self, asset, base_url, ctx):
        findings: list[Finding] = []
        canary_host = urlsplit(CANARY_ORIGIN).netloc
        for param in self.params:
            url = _with_query(base_url, param, CANARY_ORIGIN)
            resp = ctx.fetch(url, allow_redirects=False)
            if resp is None or resp.status not in (301, 302, 303, 307, 308):
                continue
            location = resp.header("location") or ""
            if canary_host in location:
                findings.append(
                    Finding(
                        program=asset.program,
                        title=f"Open redirect via '{param}' parameter",
                        vuln_class=self.technique_id,
                        host=asset.host,
                        severity=Severity.LOW,
                        impact="open redirect",
                        evidence=f"GET {url}\n-> {resp.status} Location: {location}",
                        repro_steps=[
                            f"Request {url}",
                            (
                                f"Observe a {resp.status} redirect to the attacker-controlled "
                                f"host in the Location header ({location})"
                            ),
                        ],
                    )
                )
                break  # one confirmed redirect per asset is enough to flag
        return findings


class CorsDetector(Detector):
    technique_id = "cors"
    name = "CORS Misconfiguration"

    def run(self, asset, base_url, ctx):
        resp = ctx.fetch(base_url, headers={"Origin": CANARY_ORIGIN})
        if resp is None:
            return []
        acao = resp.header("access-control-allow-origin")
        acac = (resp.header("access-control-allow-credentials") or "").lower() == "true"
        if not acao:
            return []
        if acao == CANARY_ORIGIN:
            severity = Severity.HIGH if acac else Severity.MEDIUM
            detail = "reflects an arbitrary Origin" + (" with credentials" if acac else "")
        elif acao == "*" and acac:
            severity = Severity.MEDIUM
            detail = "allows any origin (*) with credentials"
        else:
            return []
        return [
            Finding(
                program=asset.program,
                title=f"CORS policy {detail}",
                vuln_class=self.technique_id,
                host=asset.host,
                severity=severity,
                impact="cors misconfiguration",
                evidence=(
                    f"GET {base_url} with Origin: {CANARY_ORIGIN}\n"
                    f"-> Access-Control-Allow-Origin: {acao}\n"
                    f"-> Access-Control-Allow-Credentials: {acac}"
                ),
                repro_steps=[
                    f"Send a request to {base_url} with header 'Origin: {CANARY_ORIGIN}'",
                    f"Observe the response reflects the origin ({acao})",
                ],
            )
        ]


class ExposedAdminDetector(Detector):
    technique_id = "exposed-admin"
    name = "Exposed Admin / Management Interface"
    paths: ClassVar[list[str]] = [
        "/admin", "/administrator", "/manager/html", "/actuator", "/actuator/health",
        "/console", "/server-status", "/phpmyadmin/", "/.git/config",
    ]

    def run(self, asset, base_url, ctx):
        findings: list[Finding] = []
        for path in self.paths:
            url = base_url.rstrip("/") + path
            resp = ctx.fetch(url, allow_redirects=False)
            if resp is None or resp.status != 200 or not resp.text.strip():
                continue
            findings.append(
                Finding(
                    program=asset.program,
                    title=f"Exposed management path {path} (HTTP 200)",
                    vuln_class=self.technique_id,
                    host=asset.host,
                    severity=Severity.MEDIUM,
                    impact="exposed admin interface",
                    evidence=f"GET {url} -> 200 ({len(resp.text)} bytes)",
                    repro_steps=[f"Request {url}", "Observe it returns HTTP 200 content"],
                )
            )
        return findings


class ReflectionDetector(Detector):
    """Flags unencoded reflection of input — a reflected-XSS *candidate*, not an exploit."""

    technique_id = "xss-reflected"
    name = "Reflected Input (potential XSS)"
    params: ClassVar[list[str]] = ["q", "search", "s", "query", "name", "redirect"]

    def run(self, asset, base_url, ctx):
        findings: list[Finding] = []
        token = f"vtgref{ctx.canary}"
        for param in self.params:
            url = _with_query(base_url, param, token)
            resp = ctx.fetch(url)
            if resp is None or token not in resp.text:
                continue
            findings.append(
                Finding(
                    program=asset.program,
                    title=f"Unencoded reflection of '{param}' parameter",
                    vuln_class=self.technique_id,
                    host=asset.host,
                    severity=Severity.MEDIUM,
                    impact="reflected xss",
                    evidence=(
                        f"GET {url}\n-> response reflects the marker {token!r} unencoded"
                    ),
                    repro_steps=[
                        f"Request {url}",
                        (
                            f"Observe the marker {token!r} is reflected verbatim in the "
                            "response (verify HTML context before claiming XSS)"
                        ),
                    ],
                )
            )
            break  # one reflecting parameter is enough to flag the candidate
        return findings


def default_detectors() -> list[Detector]:
    """The detectors Vantage ships, one (or more) per supported technique id."""
    return [
        OpenRedirectDetector(),
        CorsDetector(),
        ExposedAdminDetector(),
        ReflectionDetector(),
    ]
