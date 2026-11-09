from vantage.adapters.base import HttpResult
from vantage.core.config import ProgramProfile
from vantage.core.scope import Scope
from vantage.core.store import Store
from vantage.modules.recon import ReconPipeline, seeds_from_scope


def test_seeds_from_scope():
    scope = Scope(
        in_scope=["*.example.com", "api.example.net", "203.0.113.0/24", "198.51.100.5"]
    )
    seeds = seeds_from_scope(scope)
    assert "example.com" in seeds       # wildcard base
    assert "api.example.net" in seeds   # direct host
    assert "198.51.100.5" in seeds      # exact IP seeded
    assert "203.0.113.0/24" not in seeds  # CIDR not enumerated


# --- fake adapters for a tool-free, deterministic pipeline test ---------------

class FakeSubfinder:
    available = True

    def __init__(self, hosts):
        self._hosts = hosts

    def enumerate(self, domain, timeout=600):
        return list(self._hosts)


class FakeDnsx:
    available = True

    def resolve(self, hosts, timeout=600):
        return list(hosts)


class FakeHttpx:
    available = True

    def __init__(self, results):
        self._results = results

    def probe(self, hosts, rate_limit_rps=None, timeout=600):
        return [r for r in self._results if r.host in set(hosts)]


def _profile():
    return ProgramProfile.from_dict(
        {
            "name": "acme",
            "authorization": "https://h1/acme",
            "scope": {"in_scope": ["*.acme.com"], "out_of_scope": ["blog.acme.com"]},
        }
    )


def test_pipeline_scope_filters_and_stores():
    profile = _profile()
    subfinder = FakeSubfinder(
        ["api.acme.com", "blog.acme.com", "evil.com", "www.acme.com"]
    )
    httpx = FakeHttpx(
        [
            HttpResult(host="api.acme.com", scheme="https", port=443, status_code=200),
            HttpResult(host="www.acme.com", scheme="https", port=443, status_code=200),
            # these should never be probed because scope drops them first:
            HttpResult(host="blog.acme.com", scheme="https", port=443),
            HttpResult(host="evil.com", scheme="https", port=443),
        ]
    )
    with Store(":memory:") as store:
        pipeline = ReconPipeline(
            profile, store, subfinder=subfinder, dnsx=FakeDnsx(), httpx=httpx
        )
        summary = pipeline.run()
        assets = store.assets("acme")

    hosts = {a.host for a in assets}
    assert "api.acme.com" in hosts
    assert "www.acme.com" in hosts
    assert "blog.acme.com" not in hosts  # denylisted
    assert "evil.com" not in hosts       # out of scope
    assert summary.new_assets == 2
    assert summary.in_scope_candidates == 2


class UnavailableHttpx:
    available = False

    def probe(self, *a, **k):  # pragma: no cover - should not be called
        raise AssertionError("should not probe with the external tool when unavailable")


class FakeProber:
    """Stands in for the native HTTP prober."""

    available = True

    def __init__(self, results):
        self._results = results

    def probe(self, hosts, rate_limit_rps=None, timeout=10):
        return [r for r in self._results if r.host in set(hosts)]


def test_pipeline_uses_native_prober_when_httpx_missing():
    profile = _profile()
    with Store(":memory:") as store:
        pipeline = ReconPipeline(
            profile,
            store,
            subfinder=FakeSubfinder(["api.acme.com"]),
            dnsx=FakeDnsx(),
            httpx=UnavailableHttpx(),
            prober=FakeProber([HttpResult(host="api.acme.com", scheme="https", port=443,
                                          tech=["nginx"])]),
        )
        summary = pipeline.run()
        assets = store.assets("acme")

    assert summary.probe_source == "native-http"
    # the host was actually probed natively and stored as a live asset
    assert {a.host for a in assets} == {"api.acme.com"}
    assert assets[0].source == "native-http"
    assert assets[0].scheme == "https"
    assert assets[0].tags == ["nginx"]


def test_pipeline_dedups_across_runs():
    profile = _profile()
    with Store(":memory:") as store:
        kwargs = dict(
            subfinder=FakeSubfinder(["api.acme.com"]),
            dnsx=FakeDnsx(),
            httpx=FakeHttpx([HttpResult(host="api.acme.com", scheme="https", port=443)]),
        )
        first = ReconPipeline(profile, store, **kwargs).run()
        second = ReconPipeline(profile, store, **kwargs).run()
    assert first.new_assets == 1
    assert second.new_assets == 0  # already stored
