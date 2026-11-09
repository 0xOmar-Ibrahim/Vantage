"""Adapter behavior when the underlying tool is unavailable or input is empty."""

from vantage.adapters import DnsxAdapter, HttpxAdapter, SubfinderAdapter


def _force_unavailable(adapter, monkeypatch):
    monkeypatch.setattr(type(adapter), "available", property(lambda self: False))


def test_subfinder_unavailable_returns_empty(monkeypatch):
    a = SubfinderAdapter()
    _force_unavailable(a, monkeypatch)
    assert a.enumerate("example.com") == []


def test_dnsx_unavailable_passthrough(monkeypatch):
    a = DnsxAdapter()
    _force_unavailable(a, monkeypatch)
    hosts = ["a.example.com", "b.example.com"]
    assert a.resolve(hosts) == hosts  # resolution skipped, input preserved


def test_dnsx_empty_input_returns_empty(monkeypatch):
    a = DnsxAdapter()
    _force_unavailable(a, monkeypatch)
    assert a.resolve([]) == []


def test_httpx_unavailable_returns_empty(monkeypatch):
    a = HttpxAdapter()
    _force_unavailable(a, monkeypatch)
    assert a.probe(["a.example.com"]) == []


def test_httpx_empty_input_returns_empty():
    # empty input short-circuits before availability is even consulted
    assert HttpxAdapter().probe([]) == []


def test_adapters_have_install_hints():
    for a in (SubfinderAdapter(), DnsxAdapter(), HttpxAdapter()):
        assert a.install_hint
        assert a.binary
