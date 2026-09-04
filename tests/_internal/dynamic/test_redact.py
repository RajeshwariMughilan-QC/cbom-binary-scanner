"""Tests for the untrusted-agent-event redaction boundary.

The load-bearing property: no raw agent payload shaped like real secret
material gets past `validate_raw_agent_event`, regardless of the field name
chosen or how deeply it's nested — and legitimate metadata-shaped payloads
pass through untouched.
"""

from __future__ import annotations

import pytest

from cbom_binary_scanner._internal.dynamic.redact import (
    MAX_METADATA_STRING_LENGTH,
    SecretMaterialRejected,
    validate_raw_agent_event,
)


def test_safe_metadata_event_passes() -> None:
    validate_raw_agent_event(
        {
            "operation": "sign",
            "algorithm": "RSA",
            "parameters": {"key_size_bits": 2048, "padding": "PSS", "hash_algorithm": "SHA256"},
            "location": {"function": "EVP_DigestSignInit", "module_path": "libcrypto.so.3"},
        }
    )  # must not raise


@pytest.mark.parametrize(
    "forbidden_key",
    [
        "key",
        "private_key",
        "privateKey",
        "PRIVATE_KEY",
        "secret_key",
        "master_key",
        "session_key",
        "plaintext",
        "ciphertext",
        "iv",
        "nonce",
        "password",
        "token",
        "cert_body",
        "raw_memory",
    ],
)
def test_forbidden_field_name_rejected_at_top_level(forbidden_key: str) -> None:
    with pytest.raises(SecretMaterialRejected):
        validate_raw_agent_event({"operation": "encrypt", forbidden_key: "whatever"})


def test_forbidden_field_name_rejected_when_nested() -> None:
    with pytest.raises(SecretMaterialRejected):
        validate_raw_agent_event(
            {"operation": "encrypt", "parameters": {"nested": {"iv": "deadbeef"}}}
        )


def test_forbidden_field_name_rejected_inside_list() -> None:
    with pytest.raises(SecretMaterialRejected):
        validate_raw_agent_event({"operation": "encrypt", "events": [{"password": "x"}]})


def test_oversized_string_value_rejected() -> None:
    with pytest.raises(SecretMaterialRejected):
        validate_raw_agent_event(
            {"operation": "sign", "algorithm": "x" * (MAX_METADATA_STRING_LENGTH + 1)}
        )


def test_string_value_at_the_cap_is_accepted() -> None:
    validate_raw_agent_event(
        {"operation": "sign", "algorithm": "x" * MAX_METADATA_STRING_LENGTH}
    )  # must not raise


def test_raw_bytes_value_always_rejected_regardless_of_length() -> None:
    with pytest.raises(SecretMaterialRejected):
        validate_raw_agent_event({"operation": "encrypt", "algorithm": b"AES"})


def test_rejection_message_never_echoes_the_offending_value() -> None:
    secret_value = "s3cr3t-do-not-leak-this"
    with pytest.raises(SecretMaterialRejected) as excinfo:
        validate_raw_agent_event({"operation": "encrypt", "password": secret_value})
    assert secret_value not in str(excinfo.value)
