from vantage.adapters.http import Response
from vantage.adapters.native import (
    CrtShSource,
    NativeHttpProber,
    NativeResolver,
    parse_crtsh,
)

# --- crt.sh parsing (pure, no network) ----------------------------------------

def test_parse_crtsh_extracts_in_domain_names():
    text = (
        '[{"name_value":"forum.1win.io\\nwww.1win.io"},'
        '{"name_value":"*.api.1win.io"},'
        '{"name_value":"other.example.com"},'
        '{"name_value":"admin@1win.io"}]'
    )
    names = parse_crtsh(text, "1win.io")
    assert "forum.1win.io" in names
    assert "www.1win.io" in names
    assert "api.1win.io" in names         # wildcard stripped
    assert "other.example.com" not in names  # out of domain
    assert all("@" not in n for n in names)  # email entries dropped


def test_parse_crtsh_bad_json():
    assert parse_crtsh("not json", "x.com") == []
    assert parse_crtsh("", "x.com") == []
    assert parse_crtsh("{}", "x.com") == []  # not a list


def test_parse_crtsh_dedups_and_sorts():
    text = '[{"name_value":"b.x.com"},{"name_value":"a.x.com"},{"name_value":"a.x.com"}]'
    assert parse_crtsh(text, "x.com") == ["a.x.com", "b.x.com"]


# --- native resolver ----------------------------------------------------------

def test_native_resolver_filters_unresolvable():
    def fake_resolve(host):
        if host == "bad.example":
            raise OSError("nope")
        return [(2, 1, 6, "", ("1.2.3.4", 0))]

    r = NativeResolver(resolve_fn=fake_resolve)
    assert r.resolve(["good.example", "bad.example"]) == ["good.example"]


def test_native_resolver_empty():
    assert NativeResolver(resolve_fn=lambda h: []).resolve([]) == []


# --- native HTTP prober (injected client, no network) -------------------------

class _Client:
    def __init__(self, responder):
        self.responder = responder
        self.calls = []

    def get(self, url, headers=None, allow_redirects=True, timeout=10):
        self.calls.append(url)
        return self.responder(url)


def test_prober_prefers_https_and_fingerprints():
    def responder(url):
        if url.startswith("https://"):
            return Response(
                status=200,
                headers={"server": "nginx/1.25", "x-powered-by": "PHP/8.2"},
                text="<title>Forum</title> wp-content",
            )
        return None

    prober = NativeHttpProber(client=_Client(responder))
    results = prober.probe(["forum.1win.io"], rate_limit_rps=1000)
    assert len(results) == 1
    r = results[0]
    assert r.scheme == "https" and r.port == 443
    assert r.status_code == 200
    assert r.title == "Forum"
    assert "nginx" in r.tech
    assert "PHP" in r.tech
    assert "wordpress" in r.tech  # body signature


def test_prober_falls_back_to_http():
    def responder(url):
        return Response(status=200, text="plain") if url.startswith("http://") else None

    prober = NativeHttpProber(client=_Client(responder))
    results = prober.probe(["x.acme.com"], rate_limit_rps=1000)
    assert results and results[0].scheme == "http" and results[0].port == 80


def test_prober_skips_dead_host():
    prober = NativeHttpProber(client=_Client(lambda url: None))
    assert prober.probe(["dead.acme.com"], rate_limit_rps=1000) == []


def test_prober_empty_input():
    assert NativeHttpProber(client=_Client(lambda url: None)).probe([]) == []


# --- crt.sh source with injected client ---------------------------------------

def test_crtsh_source_with_injected_client():
    text = '[{"name_value":"forum.1win.io"}]'

    class C:
        def get(self, url, headers=None, allow_redirects=True, timeout=10):
            assert "crt.sh" in url and "1win.io" in url
            return Response(status=200, text=text)

    src = CrtShSource(client=C())
    assert src.enumerate("1win.io") == ["forum.1win.io"]


def test_crtsh_source_handles_no_response():
    class C:
        def get(self, *a, **k):
            return None

    assert CrtShSource(client=C()).enumerate("1win.io") == []
