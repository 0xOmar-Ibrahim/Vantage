from vantage.adapters.base import HttpResult
from vantage.core.config import ProgramProfile
from vantage.core.scope import Scope
from vantage.core.store import Store
from vantage.modules.recon import ReconPipeline, ReconSummary, seeds_from_scope


def test_seeds_dedup_and_whitespace():
    scope = Scope(in_scope=["*.example.com", "example.com", "  ", "*.example.com"])
    seeds = seeds_from_scope(scope)
    assert seeds.count("example.com") == 1  # wildcard base + apex collapse to one


def test_seeds_empty_scope():
    assert seeds_from_scope(Scope(in_scope=[])) == []


def test_summary_render_contains_counts():
    s = ReconSummary(program="p", enumerated=5, in_scope_candidates=3, new_assets=2)
    text = s.render()
    assert "enumerated hosts:" in text and "5" in text
    assert "new assets stored:" in text
    assert "in-scope candidates: 3" in text


def test_summary_render_shows_sources():
    s = ReconSummary(program="p", enum_source="crt.sh (native)", probe_source="native-http")
    text = s.render()
    assert "crt.sh (native)" in text
    assert "native-http" in text


class _Sub:
    def __init__(self, hosts, available=True):
        self.available = available
        self._hosts = hosts

    def enumerate(self, domain, timeout=600):
        return list(self._hosts)


class _Crt:
    """Fake crt.sh source (returns canned subdomains, no network)."""

    available = True

    def __init__(self, hosts=None):
        self._hosts = hosts or []

    def enumerate(self, domain, timeout=30):
        return list(self._hosts)


class _Dns:
    available = True

    def resolve(self, hosts, timeout=600):
        return list(hosts)


class _Http:
    available = True

    def __init__(self, results):
        self._results = results

    def probe(self, hosts, rate_limit_rps=None, timeout=600):
        return [r for r in self._results if r.host in set(hosts)]


def _profile(in_scope, out=None):
    return ProgramProfile.from_dict(
        {
            "name": "acme",
            "authorization": "a",
            "scope": {"in_scope": in_scope, "out_of_scope": out or []},
        }
    )


def test_ip_scope_probed_without_enumeration():
    profile = _profile(["198.51.100.5"])
    with Store(":memory:") as store:
        pipeline = ReconPipeline(
            profile, store,
            subfinder=_Sub([], available=False),  # no enumeration for IPs anyway
            dnsx=_Dns(),
            httpx=_Http([HttpResult(host="198.51.100.5", scheme="http", port=80)]),
        )
        summary = pipeline.run()
        assets = store.assets("acme")
    assert {a.host for a in assets} == {"198.51.100.5"}
    assert summary.live == 1


def test_subfinder_absent_uses_crtsh_and_still_probes_seeds():
    profile = _profile(["*.acme.com", "acme.com"])
    with Store(":memory:") as store:
        pipeline = ReconPipeline(
            profile, store,
            subfinder=_Sub([], available=False),
            crtsh=_Crt(["extra.acme.com"]),  # native enumeration source
            dnsx=_Dns(),
            httpx=_Http([HttpResult(host="acme.com", scheme="https", port=443)]),
        )
        summary = pipeline.run()
    assert summary.enum_source == "crt.sh (native)"
    assert summary.new_assets == 1  # the apex seed got probed and stored


def test_native_resolve_and_probe_fallbacks():
    profile = _profile(["*.acme.com"])
    with Store(":memory:") as store:
        pipeline = ReconPipeline(
            profile, store,
            subfinder=_Sub(["api.acme.com"]),
            dnsx=_UnavailableDns(),
            resolver=_FakeResolver(),
            httpx=_UnavailableHttpx(),
            prober=_FakeProber([HttpResult(host="api.acme.com", scheme="https", port=443)]),
        )
        summary = pipeline.run()
    assert summary.resolve_source == "native-dns"
    assert summary.probe_source == "native-http"
    assert summary.new_assets == 1


class _UnavailableDns:
    available = False

    def resolve(self, *a, **k):  # pragma: no cover
        raise AssertionError("external dnsx should not run when unavailable")


class _UnavailableHttpx:
    available = False

    def probe(self, *a, **k):  # pragma: no cover
        raise AssertionError("external httpx should not run when unavailable")


class _FakeResolver:
    available = True

    def resolve(self, hosts, timeout=600):
        return list(hosts)


class _FakeProber:
    available = True

    def __init__(self, results):
        self._results = results

    def probe(self, hosts, rate_limit_rps=None, timeout=10):
        return [r for r in self._results if r.host in set(hosts)]


def test_out_of_scope_probe_result_never_stored():
    # even if the prober somehow returns an out-of-scope host, the final gate drops it
    profile = _profile(["*.acme.com"])
    with Store(":memory:") as store:
        pipeline = ReconPipeline(
            profile, store,
            subfinder=_Sub(["api.acme.com"]),
            dnsx=_Dns(),
            httpx=_Http([
                HttpResult(host="api.acme.com", scheme="https", port=443),
                HttpResult(host="evil.com", scheme="https", port=443),
            ]),
        )
        pipeline.run()
        hosts = {a.host for a in store.assets("acme")}
    assert hosts == {"api.acme.com"}


def test_run_recorded_in_store():
    profile = _profile(["*.acme.com"])
    with Store(":memory:") as store:
        ReconPipeline(
            profile, store,
            subfinder=_Sub(["api.acme.com"]), dnsx=_Dns(),
            httpx=_Http([HttpResult(host="api.acme.com", port=443)]),
        ).run()
        row = store.conn.execute(
            "SELECT phase, authorization, finished_at FROM runs"
        ).fetchone()
    assert row["phase"] == "recon"
    assert row["finished_at"] is not None
