"""End-to-end: recon -> rank -> hunt -> validate, fully in-memory with fakes.

Proves the phases compose: assets flow into rankings, rankings drive hunting,
hunt candidates flow into the gate, and only gate-passing findings end validated.
No network, no external tools.
"""

from __future__ import annotations

from vantage.adapters.base import HttpResult
from vantage.adapters.http import Response
from vantage.core.config import ProgramProfile
from vantage.core.engine import RateLimiter
from vantage.core.store import Store
from vantage.modules.hunt import HuntEngine
from vantage.modules.rank import RankEngine
from vantage.modules.recon import ReconPipeline
from vantage.modules.validate import ValidateEngine


class FakeSub:
    available = True

    def __init__(self, hosts):
        self._hosts = hosts

    def enumerate(self, domain, timeout=600):
        return list(self._hosts)


class FakeDns:
    available = True

    def resolve(self, hosts, timeout=600):
        return list(hosts)


class FakeHttpx:
    available = True

    def __init__(self, results):
        self._results = results

    def probe(self, hosts, rate_limit_rps=None, timeout=600):
        return [r for r in self._results if r.host in set(hosts)]


class FakeClient:
    """A tiny site: /admin is exposed, root reflects input and allows any CORS origin."""

    def get(self, url, headers=None, allow_redirects=True, timeout=10):
        headers = headers or {}
        if url.rstrip("/").endswith("/admin"):
            return Response(status=200, text="<html>admin</html>")
        if "?q=" in url:
            token = url.split("?q=", 1)[1]
            return Response(status=200, text=f"reflected {token}")
        if headers.get("Origin"):
            return Response(
                status=200,
                headers={
                    "access-control-allow-origin": headers["Origin"],
                    "access-control-allow-credentials": "true",
                },
            )
        return Response(status=404, text="")


def _fast_rl():
    return RateLimiter(10000, clock=lambda: 0.0, sleep=lambda _: None)


def _profile():
    return ProgramProfile.from_dict(
        {
            "name": "acme",
            "authorization": "https://h1/acme",
            "scope": {"in_scope": ["*.acme.com"], "out_of_scope": ["blog.acme.com"]},
            "accepted_impacts": [
                "reflected xss", "cors misconfiguration", "exposed admin interface",
            ],
        }
    )


def test_full_pipeline_end_to_end():
    profile = _profile()
    with Store(":memory:") as store:
        # --- recon ---
        recon = ReconPipeline(
            profile, store,
            subfinder=FakeSub(["admin.acme.com", "blog.acme.com", "evil.com"]),
            dnsx=FakeDns(),
            httpx=FakeHttpx([
                HttpResult(host="admin.acme.com", scheme="http", port=8080, tech=["jenkins"]),
                HttpResult(host="blog.acme.com", scheme="https", port=443),  # out of scope
                HttpResult(host="evil.com", scheme="https", port=443),       # out of scope
            ]),
        )
        recon_summary = recon.run()
        assert recon_summary.new_assets == 1  # only admin.acme.com survived scope
        assert {a.host for a in store.assets("acme")} == {"admin.acme.com"}

        # --- rank ---
        rankings = RankEngine().rank_program(store, "acme")
        assert rankings and rankings[0].host == "admin.acme.com"
        # jenkins on :8080 must route the exposed-admin technique
        assert any(m.technique_id == "exposed-admin" for m in rankings[0].techniques)

        # --- hunt ---
        hunt_summary = HuntEngine().run(
            store=store, program="acme", scope=profile.scope, client=FakeClient(),
            authorization=profile.authorization, rate_limiter=_fast_rl(),
        )
        assert hunt_summary.new_findings >= 1
        candidates = store.findings("acme")
        assert candidates and all(not f.validated for f in candidates)
        # every probed host stayed in scope
        assert all(f.host == "admin.acme.com" for f in candidates)

        # --- validate ---
        val = ValidateEngine(profile).run(store)
        assert val.total_candidates == len(candidates)
        assert val.validated >= 1
        validated = [f for f in store.findings("acme") if f.validated]
        assert validated
        # validated findings' impacts are all on the accepted list
        for f in validated:
            assert f.impact in profile.accepted_impacts


def test_pipeline_blocks_unaccepted_impacts():
    # a program that accepts nothing the detectors produce -> everything blocked
    profile = ProgramProfile.from_dict(
        {
            "name": "acme",
            "authorization": "a",
            "scope": {"in_scope": ["*.acme.com"]},
            "accepted_impacts": ["remote code execution"],
        }
    )
    with Store(":memory:") as store:
        ReconPipeline(
            profile, store,
            subfinder=FakeSub(["admin.acme.com"]), dnsx=FakeDns(),
            httpx=FakeHttpx([HttpResult(host="admin.acme.com", scheme="http",
                                        port=8080, tech=["jenkins"])]),
        ).run()
        RankEngine().rank_program(store, "acme")
        HuntEngine().run(
            store=store, program="acme", scope=profile.scope, client=FakeClient(),
            authorization="a", rate_limiter=_fast_rl(),
        )
        val = ValidateEngine(profile).run(store)
    assert val.total_candidates >= 1
    assert val.validated == 0  # none of the impacts are accepted
    assert val.blocked == val.total_candidates
