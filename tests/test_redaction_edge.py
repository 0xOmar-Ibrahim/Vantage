from vantage.core.redaction import find_sensitive, is_clean, redact


def test_cookie_header_detected():
    assert not is_clean("Set-Cookie: session=abc123; HttpOnly")
    assert not is_clean("Cookie: session=abc123")


def test_bearer_token_detected():
    assert not is_clean("auth via bearer aaaabbbbccccdddd1234")


def test_private_key_block_detected():
    text = "-----BEGIN RSA PRIVATE KEY-----\nMIIEx...\n-----END RSA PRIVATE KEY-----"
    assert not is_clean(text)


def test_multiple_hits_all_redacted():
    text = "email a@b.com and AKIAIOSFODNN7EXAMPLE and password=secret12345"
    kinds = {h.kind for h in find_sensitive(text)}
    assert {"email", "aws_access_key", "password_kv"} <= kinds
    out = redact(text)
    assert "a@b.com" not in out
    assert "AKIAIOSFODNN7EXAMPLE" not in out


def test_api_key_variants():
    assert not is_clean("api_key: abcdef123456")
    assert not is_clean("API-KEY=zzzzzzzzzzzz")


def test_redact_is_idempotent():
    text = "token eyJabc.def.ghi and more"
    once = redact(text)
    assert redact(once) == once


def test_benign_numbers_stay_clean():
    assert is_clean("status 200, latency 342ms, 3 retries on /v2/orders")
