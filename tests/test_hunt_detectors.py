from urllib.parse import parse_qs, urlsplit

from vantage.adapters.http import Response
from vantage.core.engine import RateLimiter
from vantage.core.models import Asset, Severity
from vantage.core.scope import Scope
from vantage.modules.hunt.context import CANARY_ORIGIN, HuntContext
from vantage.modules.hunt.detectors import (
    CorsDetector,
    ExposedAdminDetector,
    OpenRedirectDetector,
    ReflectionDetector,
)


class FakeClient:
    """Responds via a handler(url, headers, allow_redirects) -> Response | None."""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def get(self, url, headers=None, allow_redirects=True, timeout=10):
        self.calls.append((url, headers or {}, allow_redirects))
        return self.handler(url, headers or {}, allow_redirects)


def _ctx(handler, in_scope=("*.acme.com", "acme.com")):
    scope = Scope(in_scope=list(in_scope))
    rl = RateLimiter(1000, clock=lambda: 0.0, sleep=lambda _: None)
    client = FakeClient(handler)
    return HuntContext(client, scope, rl, canary="deadbeef", timeout=5), client


def _asset():
    return Asset(program="acme", host="app.acme.com", port=443, scheme="https")


def test_open_redirect_detected():
    def handler(url, headers, allow_redirects):
        q = parse_qs(urlsplit(url).query)
        if "redirect" in q and CANARY_ORIGIN in q["redirect"][0]:
            return Response(status=302, headers={"location": CANARY_ORIGIN + "/x"})
        return Response(status=200)

    ctx, _ = _ctx(handler)
    findings = OpenRedirectDetector().run(_asset(), "https://app.acme.com", ctx)
    assert findings
    assert findings[0].vuln_class == "open-redirect"
    assert findings[0].severity == Severity.LOW


def test_open_redirect_absent_when_no_location():
    ctx, _ = _ctx(lambda *a: Response(status=200))
    assert OpenRedirectDetector().run(_asset(), "https://app.acme.com", ctx) == []


def test_cors_reflects_origin_with_credentials_is_high():
    def handler(url, headers, allow_redirects):
        if headers.get("Origin") == CANARY_ORIGIN:
            return Response(
                status=200,
                headers={
                    "access-control-allow-origin": CANARY_ORIGIN,
                    "access-control-allow-credentials": "true",
                },
            )
        return Response(status=200)

    ctx, _ = _ctx(handler)
    findings = CorsDetector().run(_asset(), "https://app.acme.com", ctx)
    assert findings and findings[0].severity == Severity.HIGH


def test_cors_no_finding_when_not_reflected():
    ctx, _ = _ctx(lambda *a: Response(status=200, headers={}))
    assert CorsDetector().run(_asset(), "https://app.acme.com", ctx) == []


def test_exposed_admin_flags_200():
    def handler(url, headers, allow_redirects):
        if url.endswith("/admin"):
            return Response(status=200, text="<html>admin panel</html>")
        return Response(status=404, text="nope")

    ctx, _ = _ctx(handler)
    findings = ExposedAdminDetector().run(_asset(), "https://app.acme.com", ctx)
    assert any("/admin" in f.title for f in findings)


def test_exposed_admin_ignores_non_200():
    ctx, _ = _ctx(lambda *a: Response(status=404, text="x"))
    assert ExposedAdminDetector().run(_asset(), "https://app.acme.com", ctx) == []


def test_reflection_detected():
    def handler(url, headers, allow_redirects):
        q = parse_qs(urlsplit(url).query)
        reflected = next(iter(q.values()))[0] if q else ""
        return Response(status=200, text=f"<p>you searched {reflected}</p>")

    ctx, _ = _ctx(handler)
    findings = ReflectionDetector().run(_asset(), "https://app.acme.com", ctx)
    assert findings and findings[0].vuln_class == "xss-reflected"
    assert "vtgrefdeadbeef" in findings[0].evidence


def test_reflection_absent_when_encoded_away():
    ctx, _ = _ctx(lambda *a: Response(status=200, text="no marker here"))
    assert ReflectionDetector().run(_asset(), "https://app.acme.com", ctx) == []


def test_context_blocks_out_of_scope():
    ctx, client = _ctx(lambda *a: Response(status=200), in_scope=["*.acme.com"])
    # evil.com is out of scope: fetch returns None and never calls the client
    assert ctx.fetch("https://evil.com/") is None
    assert client.calls == []


def test_context_counts_and_rate_limits():
    clock = {"t": 0.0}
    slept = []

    def sleep(dt):
        slept.append(dt)
        clock["t"] += dt  # advance time so the limiter can refill and return

    scope = Scope(in_scope=["*.acme.com"])
    rl = RateLimiter(1, capacity=1, clock=lambda: clock["t"], sleep=sleep)
    ctx = HuntContext(FakeClient(lambda *a: Response(status=200)), scope, rl, canary="x")
    ctx.fetch("https://a.acme.com/")  # uses the one token
    ctx.fetch("https://a.acme.com/")  # must wait on the limiter
    assert ctx.requests_made == 2
    assert slept  # the limiter blocked at least once
