import time

import pytest

from app.services.entity_evidence_redaction import (
    redact_evidence_payload,
    redact_sensitive_text,
)


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("password=plain-value", "plain-value"),
        ('{"passwd":"json value"}', "json value"),
        ("pwd:short-value", "short-value"),
        ("secret='quoted value'", "quoted value"),
        ("token=long-high-entropy-token-0123456789-abcdefgh", "long-high-entropy-token"),
        ("api-key=api-value", "api-value"),
        ("Authorization: Bearer auth-value", "auth-value"),
        ('{"Authorization":"Bearer json-auth-value"}', "json-auth-value"),
        ("Bearer standalone-value", "standalone-value"),
        ("tool --password cli-value", "cli-value"),
        ("tool -p short-cli-value", "short-cli-value"),
        ("AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
        ("ASIA1234567890ABCDEF", "ASIA1234567890ABCDEF"),
    ],
)
def test_redacts_default_secret_formats(text, secret):
    redacted, count = redact_sensitive_text(text)

    assert secret not in redacted
    assert "[REDACTED" in redacted
    assert count >= 1


def test_redacts_private_key_blocks():
    text = (
        "before\n-----BEGIN RSA PRIVATE KEY-----\n"
        "synthetic-private-key-material\n-----END RSA PRIVATE KEY-----\nafter"
    )

    redacted, count = redact_sensitive_text(text)

    assert "synthetic-private-key-material" not in redacted
    assert "[REDACTED PRIVATE KEY BLOCK]" in redacted
    assert count == 1


def test_does_not_redact_plain_prose_without_secret_values():
    text = (
        "The password policy was reviewed. Tokenization is enabled, "
        "and authorization was granted."
    )

    redacted, count = redact_sensitive_text(text)

    assert redacted == text
    assert count == 0


def test_custom_secret_keys_are_configurable():
    redacted, count = redact_sensitive_text(
        "session_id=private-session",
        extra_keys=("session_id",),
    )

    assert "private-session" not in redacted
    assert count == 1


def test_large_evidence_is_redacted_and_bounded():
    started = time.perf_counter()
    result = redact_evidence_payload(
        {
            "normalized_event": {
                "password": "sensitive-value",
                "message": "x" * 3_000_000,
            },
        }
    )
    elapsed = time.perf_counter() - started

    assert result["redacted"] is True
    assert result["redacted_count"] == 1
    assert result["truncated"] is True
    assert "sensitive-value" not in result["raw_evidence"]
    assert len(result["raw_evidence"].encode("utf-8")) <= result["max_bytes"]
    assert elapsed < 2
