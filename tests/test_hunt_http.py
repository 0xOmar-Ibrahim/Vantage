from vantage.adapters.http import Response


def test_response_header_case_insensitive():
    r = Response(status=200, headers={"content-type": "text/html"})
    assert r.header("Content-Type") == "text/html"
    assert r.header("content-type") == "text/html"
    assert r.header("missing") is None


def test_response_defaults():
    r = Response(status=204)
    assert r.text == ""
    assert r.headers == {}
    assert r.header("x") is None
