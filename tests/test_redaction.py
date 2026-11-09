from vantage.core.redaction import find_sensitive, is_clean, redact


def test_detects_jwt():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fwpMeJf36"
    assert not is_clean(f"token: {jwt}")
    assert "REDACTED" in redact(f"token: {jwt}")


def test_detects_authorization_header():
    text = "Authorization: Bearer abcdef1234567890token"
    hits = find_sensitive(text)
    assert hits
    assert "REDACTED" in redact(text)


def test_detects_email_and_password():
    text = "user=admin@example.com password=hunter2value"
    kinds = {h.kind for h in find_sensitive(text)}
    assert "email" in kinds
    assert "password_kv" in kinds


def test_detects_aws_key():
    text = "key AKIAIOSFODNN7EXAMPLE here"
    assert not is_clean(text)


def test_clean_text():
    text = "GET /users/42 returned 200 with the other user's profile"
    assert is_clean(text)
    assert redact(text) == text


def test_redact_empty():
    assert redact("") == ""
    assert is_clean("")
