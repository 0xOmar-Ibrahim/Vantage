from vantage.adapters.dnsx import parse_dnsx
from vantage.adapters.httpx import parse_httpx
from vantage.adapters.subfinder import parse_subfinder


def test_parse_subfinder_dedups_and_filters():
    out = "api.example.com\nAPI.example.com\nblank\n\nwww.example.com\n"
    hosts = parse_subfinder(out)
    assert hosts == ["api.example.com", "www.example.com"]  # lowercased, deduped
    assert "blank" not in hosts  # no dot -> dropped


def test_parse_dnsx():
    out = "a.example.com\nb.example.com\na.example.com\n"
    assert parse_dnsx(out) == ["a.example.com", "b.example.com"]


def test_parse_httpx_json():
    lines = (
        '{"host":"a.example.com","url":"https://a.example.com","scheme":"https",'
        '"port":443,"status_code":200,"tech":["nginx","php"]}\n'
        'not-json\n'
        '{"input":"b.example.com","port":80,"status_code":301}\n'
    )
    results = parse_httpx(lines)
    assert len(results) == 2  # bad line skipped
    assert results[0].host == "a.example.com"
    assert results[0].port == 443
    assert results[0].tech == ["nginx", "php"]
    assert results[1].host == "b.example.com"  # from "input" fallback


def test_parse_httpx_empty():
    assert parse_httpx("") == []
