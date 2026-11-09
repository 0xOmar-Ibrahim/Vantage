import json

from vantage.adapters.http import Response
from vantage.core.config import ProgramProfile
from vantage.core.engine import RateLimiter
from vantage.core.store import Store
from vantage.orchestrator import run_pipeline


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
            # recon degrades (no tools) and seeds the apex from scope
            "scope": {"in_scope": ["*.acme.com", "acme.com"]},
            "accepted_impacts": accepted
            if accepted is not None
            else ["reflected xss", "cors misconfiguration"],
        }
    )


def test_run_pipeline_executes_all_phases():
    echoed = []
    with Store(":memory:") as store:
        result = run_pipeline(
            _profile(), store,
            client=FakeClient(), rate_limiter=_fast_rl(),
            echo=echoed.append,
        )
    # every phase produced a result
    assert result.recon.new_assets >= 1          # apex seeded despite no tools
    assert result.ranked_assets >= 1
    assert result.hunt.new_findings >= 1
    assert result.validate.total_candidates >= 1
    assert result.report is not None
    # progress was emitted for each of the five stages
    joined = "\n".join(echoed)
    for marker in ("[1/5]", "[2/5]", "[3/5]", "[4/5]", "[5/5]"):
        assert marker in joined


def test_run_pipeline_validated_findings_reach_report():
    with Store(":memory:") as store:
        result = run_pipeline(
            _profile(), store,
            client=FakeClient(), rate_limiter=_fast_rl(),
            report_fmt="json",
        )
        assert result.validate.validated >= 1
        doc = json.loads(result.report.content)
    assert doc["total"] == result.validate.validated
    assert doc["total"] >= 1


def test_run_pipeline_skip_report():
    with Store(":memory:") as store:
        result = run_pipeline(
            _profile(), store,
            client=FakeClient(), rate_limiter=_fast_rl(),
            do_report=False,
        )
    assert result.report is None


def test_run_pipeline_record_tracks_new():
    with Store(":memory:") as store:
        first = run_pipeline(
            _profile(), store, client=FakeClient(), rate_limiter=_fast_rl(),
            report_fmt="json", record=True,
        )
        second = run_pipeline(
            _profile(), store, client=FakeClient(), rate_limiter=_fast_rl(),
            report_fmt="json", record=True,
        )
    assert first.report.new >= 1
    assert second.report.new == 0  # nothing new on the second full run


def test_run_pipeline_nothing_accepted_reports_empty():
    with Store(":memory:") as store:
        result = run_pipeline(
            _profile(accepted=["remote code execution"]), store,
            client=FakeClient(), rate_limiter=_fast_rl(),
        )
    assert result.validate.validated == 0
    assert result.report.total == 0
