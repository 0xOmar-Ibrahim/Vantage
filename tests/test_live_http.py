"""Exercise the REAL UrllibClient and detectors against a local HTTP server.

These tests run the actual network code path (urllib, redirect control, header
parsing) that the fake-client unit tests cannot. If this sandbox forbids binding
a local socket, the whole module skips rather than failing.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from vantage.adapters.http import UrllibClient
from vantage.core.engine import RateLimiter
from vantage.core.models import Asset
from vantage.core.scope import Scope
from vantage.core.store import Store
from vantage.modules.hunt import HuntEngine
from vantage.modules.hunt.context import CANARY_ORIGIN, HuntContext
from vantage.modules.hunt.detectors import (
    CorsDetector,
    ExposedAdminDetector,
    OpenRedirectDetector,
    ReflectionDetector,
)

REDIRECT_PARAMS = ["redirect", "url", "next", "dest", "return", "continue", "goto", "r"]
REFLECT_PARAMS = ["q", "search", "s", "query", "name"]


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence
        pass

    def _send(self, code: int, body: bytes):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlsplit(self.path)
        qs = parse_qs(parsed.query)
        if parsed.path.rstrip("/") == "/admin":
            self._send(200, b"<html>admin panel</html>")
            return
        if parsed.path == "/":
            for p in REDIRECT_PARAMS:
                if p in qs:
                    self.send_response(302)
                    self.send_header("Location", qs[p][0])
                    self.end_headers()
                    return
            for p in REFLECT_PARAMS:
                if p in qs:
                    self._send(200, f"<p>you searched {qs[p][0]}</p>".encode())
                    return
            origin = self.headers.get("Origin")
            if origin:
                self.send_response(200)
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
                self.end_headers()
                self.wfile.write(b"cors")
                return
            self._send(200, b"root")
            return
        self._send(404, b"nope")


@pytest.fixture(scope="module")
def server():
    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    except OSError:  # pragma: no cover
        pytest.skip("cannot bind a local socket in this environment", allow_module_level=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    port = httpd.server_address[1]
    base = f"http://127.0.0.1:{port}"
    # sanity check: if we cannot reach it, skip the module
    if UrllibClient().get(base + "/", timeout=3) is None:  # pragma: no cover
        httpd.shutdown()
        pytest.skip("local HTTP loopback not reachable", allow_module_level=True)
    yield base
    httpd.shutdown()


def _ctx(base):
    scope = Scope(in_scope=["127.0.0.1"])
    rl = RateLimiter(1000, clock=lambda: 0.0, sleep=lambda _: None)
    return HuntContext(UrllibClient(), scope, rl, canary="livetest", timeout=5)


# --- real client ---------------------------------------------------------------

def test_client_200_and_headers(server):
    resp = UrllibClient().get(server + "/", timeout=5)
    assert resp is not None
    assert resp.status == 200
    assert resp.header("content-type") == "text/html"  # header lookup is case-insensitive


def test_client_404(server):
    resp = UrllibClient().get(server + "/missing", timeout=5)
    assert resp is not None and resp.status == 404


def test_client_no_follow_returns_302_location(server):
    resp = UrllibClient().get(
        server + "/?redirect=" + CANARY_ORIGIN, allow_redirects=False, timeout=5
    )
    assert resp is not None
    assert resp.status == 302
    assert CANARY_ORIGIN in (resp.header("location") or "")


def test_client_connection_error_returns_none():
    # port 1 is not listening -> URLError -> None (no crash)
    assert UrllibClient().get("http://127.0.0.1:1/", timeout=2) is None


# --- detectors over the real stack --------------------------------------------

def test_open_redirect_live(server):
    findings = OpenRedirectDetector().run(
        Asset(program="p", host="127.0.0.1"), server, _ctx(server)
    )
    assert findings and findings[0].vuln_class == "open-redirect"


def test_cors_live(server):
    findings = CorsDetector().run(
        Asset(program="p", host="127.0.0.1"), server, _ctx(server)
    )
    assert findings and findings[0].vuln_class == "cors"


def test_reflection_live(server):
    findings = ReflectionDetector().run(
        Asset(program="p", host="127.0.0.1"), server, _ctx(server)
    )
    assert findings and "vtgreflivetest" in findings[0].evidence


def test_exposed_admin_live(server):
    findings = ExposedAdminDetector().run(
        Asset(program="p", host="127.0.0.1"), server, _ctx(server)
    )
    assert any("/admin" in f.title for f in findings)


def test_full_engine_live(server):
    port = int(server.rsplit(":", 1)[1])
    scope = Scope(in_scope=["127.0.0.1"])
    with Store(":memory:") as store:
        store.upsert_asset(Asset(program="p", host="127.0.0.1", port=port, scheme="http"))
        summary = HuntEngine().run(
            store=store, program="p", scope=scope, client=UrllibClient(),
            authorization="auth",
            rate_limiter=RateLimiter(1000, clock=lambda: 0.0, sleep=lambda _: None),
        )
        findings = store.findings("p")
    # open-redirect, cors, and reflected input are all always-considered or routed
    classes = {f.vuln_class for f in findings}
    assert summary.assets_hunted == 1
    assert {"open-redirect", "cors", "xss-reflected"} & classes
    assert all(f.validated is False for f in findings)
