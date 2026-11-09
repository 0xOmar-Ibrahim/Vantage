import json

from vantage.adapters.base import HttpResult
from vantage.adapters.http import Response
from vantage.core.config import ProgramProfile
from vantage.core.engine import RateLimiter
from vantage.core.store import Store
from vantage.modules.recon import ReconPipeline
from vantage.orchestrator import run_pipeline


class _FakeSub:
    available = True

    def __init__(self, hosts):
        self._hosts = hosts

    def enumerate(self, domain, timeout=600):
        return list(self._hosts)


class _FakeDns:
    available = True

    def resolve(self, hosts, timeout=600):
        return list(hosts)


class _FakeHttpx:
    available = True

    def __init__(self, results):
        self._results = results

    def probe(self, hosts, rate_limit_rps=None, timeout=600):
        return [r for r in self._results if r.host in set(hosts)]


def _offline_recon(profile, store):
    """A recon pipeline with fakes so the orchestrator never hits the network."""
    return ReconPipeline(
        profile, store,
        subfinder=_FakeSub(["acme.com"]),
        dnsx=_FakeDns(),
        httpx=_FakeHttpx([HttpResult(host="acme.com", scheme="http", port=8080,
                                     tech=["jenkins"])]),
    )


class FakeClient:
    """Root reflects input and allows any CORS origin; /admin is exposed."""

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


def _profile(accepted=None):
    return ProgramProfile.from_dict(
        {
            "name": "acme",
            "authorization": "https://h1/acme",
            "scope": {"in_scope": ["*.acme.com", "acme.com"]},
            "accepted_impacts": accepted
            if accepted is not None
            else ["reflected xss", "cors misconfiguration", "exposed admin interface"],
        }
    )


def test_run_pipeline_executes_all_phases():
    echoed = []
    profile = _profile()
    with Store(":memory:") as store:
        result = run_pipeline(
            profile, store,
            client=FakeClient(), rate_limiter=_fast_rl(),
            recon=_offline_recon(profile, store),
            echo=echoed.append,
        )
    assert result.recon.new_assets >= 1
    assert result.ranked_assets >= 1
    assert result.hunt.new_findings >= 1
    assert result.validate.total_candidates >= 1
    assert result.report is not None
    joined = "\n".join(echoed)
    for marker in ("[1/5]", "[2/5]", "[3/5]", "[4/5]", "[5/5]"):
        assert marker in joined


def test_run_pipeline_validated_findings_reach_report():
    profile = _profile()
    with Store(":memory:") as store:
        result = run_pipeline(
            profile, store,
            client=FakeClient(), rate_limiter=_fast_rl(),
            recon=_offline_recon(profile, store), report_fmt="json",
        )
        assert result.validate.validated >= 1
        doc = json.loads(result.report.content)
    assert doc["total"] == result.validate.validated
    assert doc["total"] >= 1


def test_run_pipeline_skip_report():
    profile = _profile()
    with Store(":memory:") as store:
        result = run_pipeline(
            profile, store,
            client=FakeClient(), rate_limiter=_fast_rl(),
            recon=_offline_recon(profile, store), do_report=False,
        )
    assert result.report is None


def test_run_pipeline_record_tracks_new():
    profile = _profile()
    with Store(":memory:") as store:
        first = run_pipeline(
            profile, store, client=FakeClient(), rate_limiter=_fast_rl(),
            recon=_offline_recon(profile, store), report_fmt="json", record=True,
        )
        second = run_pipeline(
            profile, store, client=FakeClient(), rate_limiter=_fast_rl(),
            recon=_offline_recon(profile, store), report_fmt="json", record=True,
        )
    assert first.report.new >= 1
    assert second.report.new == 0  # nothing new on the second full run


def test_run_pipeline_nothing_accepted_reports_empty():
    profile = _profile(accepted=["remote code execution"])
    with Store(":memory:") as store:
        result = run_pipeline(
            profile, store,
            client=FakeClient(), rate_limiter=_fast_rl(),
            recon=_offline_recon(profile, store),
        )
    assert result.validate.validated == 0
    assert result.report.total == 0
