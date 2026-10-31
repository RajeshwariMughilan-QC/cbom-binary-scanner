"""Cipher-suite decomposition tests (Phase D).

Do OpenSSL spellings resolve? Do TLS 1.3 suites omit key exchange? Do
unknown strings stay unparsed?
"""

from __future__ import annotations

import pytest

from cbom_binary_scanner._internal.x1.ciphersuites import decompose, lookup
from cbom_binary_scanner._internal.x1.ciphersuites_generated import (
    ALL_CIPHER_SUITES,
    SUITES_BY_NAME,
)
from cbom_binary_scanner._internal.x1.identity_generated import TLS_CIPHER_SUITES


def test_the_table_is_populated() -> None:
    assert len(ALL_CIPHER_SUITES) > 300


def test_every_suite_agrees_with_the_iana_registry_on_its_code_point() -> None:
    """Every suite's code point matches the IANA registry."""
    iana = {s.name: s.value.replace(" ", "").lower() for s in TLS_CIPHER_SUITES}
    checked = 0
    for suite in ALL_CIPHER_SUITES:
        registered = iana.get(suite.name)
        if registered is None:
            continue
        checked += 1
        assert suite.code_point.lower() == registered, suite.name
    assert checked > 300, f"only {checked} suites overlapped — the cross-check went hollow"


def test_an_openssl_config_spelling_resolves_to_the_same_suite() -> None:
    """OpenSSL spellings (used in `openssl.cnf`) resolve to the same suite."""
    iana = lookup("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
    openssl = lookup("ECDHE-RSA-AES128-GCM-SHA256")
    assert iana is not None
    assert openssl is iana


def test_a_suite_decomposes_into_its_four_algorithms_with_roles() -> None:
    parts = {a.role: a.name for a in decompose("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")}
    assert parts == {
        "key-exchange": "ECDHE",
        "authentication": "RSA",
        "encryption": "AES-128-GCM",
        "hash": "SHA-256",
    }


def test_a_tls13_suite_names_only_what_it_actually_names() -> None:
    """TLS 1.3 suites name only cipher and hash."""
    parts = {a.role for a in decompose("TLS_AES_256_GCM_SHA384")}
    assert parts == {"encryption", "hash"}


def test_tls_spells_hmac_sha1_as_plain_sha() -> None:
    """TLS `_SHA` means HMAC-SHA1 (RFC 5246 §A.5), reported as SHA-1."""
    parts = {a.role: a.name for a in decompose("TLS_RSA_WITH_3DES_EDE_CBC_SHA")}
    assert parts["hash"] == "SHA-1"
    assert parts["encryption"] == "3DES-EDE-CBC"


def test_a_null_cipher_yields_no_encryption_algorithm() -> None:
    """A NULL cipher yields no encryption algorithm."""
    parts = {a.role: a.name for a in decompose("TLS_RSA_WITH_NULL_MD5")}
    assert "encryption" not in parts
    assert parts["hash"] == "MD5"


@pytest.mark.parametrize(
    "value",
    ["nonsense", "", "   ", "SSLv3, RC4, DES, MD5withRSA", "TLS_NOT_A_REAL_SUITE"],
)
def test_an_unrecognised_string_is_silent_rather_than_parsed(value: str) -> None:
    """Unknown strings yield nothing (`java.security` entries are prohibitions)."""
    assert decompose(value) == ()
    assert lookup(value) is None


def test_no_name_resolves_to_two_different_suites() -> None:
    """No name maps to two suites (collisions are dropped)."""
    for name, suite in SUITES_BY_NAME.items():
        assert name in (suite.name, suite.openssl_name, suite.gnutls_name, *suite.openssl_aliases)


def test_decomposition_never_invents_a_role() -> None:
    allowed = {"key-exchange", "authentication", "encryption", "hash"}
    for suite in ALL_CIPHER_SUITES:
        for algorithm in decompose(suite.name):
            assert algorithm.role in allowed
            assert algorithm.name.strip() == algorithm.name
            assert algorithm.name


def test_openssl_names_the_sonar_table_leaves_blank_come_from_openssls_own_headers() -> None:
    """OpenSSL names missing from the sonar table (187 of 348) come from `ssl3.h`/`tls1.h`.

    E.g. `RC4-MD5` = TLS_RSA_WITH_RC4_128_MD5."""
    suite = lookup("RC4-MD5")
    assert suite is not None and suite.name == "TLS_RSA_WITH_RC4_128_MD5"
    assert [(a.role, a.name) for a in decompose("RC4-MD5")] == [
        ("key-exchange", "RSA"),
        ("authentication", "RSA"),
        ("encryption", "RC4-128"),
        ("hash", "MD5"),
    ]
    assert suite.security == "insecure"


def test_openssl_aliases_resolve_to_the_same_suite_as_the_primary_name() -> None:
    primary = lookup("DHE-RSA-DES-CBC3-SHA")
    alias = lookup("EDH-RSA-DES-CBC3-SHA")
    assert primary is not None and alias is primary
    assert "EDH-RSA-DES-CBC3-SHA" in primary.openssl_aliases


def test_the_header_parser_follows_aliases_and_requires_the_two_facts_to_agree() -> None:
    import importlib.util
    import sys
    from pathlib import Path
    from typing import Any

    path = Path(__file__).resolve().parents[3] / "scripts" / "generate_ciphersuites.py"
    spec = importlib.util.spec_from_file_location("generate_ciphersuites_under_test", path)
    assert spec is not None and spec.loader is not None
    module: Any = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    spellings = module.parse_openssl_headers()
    assert spellings["RC4-MD5"][0] == "TLS_RSA_WITH_RC4_128_MD5"
    assert spellings["EDH-RSA-DES-CBC3-SHA"][1] == spellings["DHE-RSA-DES-CBC3-SHA"][1]
    rows: list[dict[str, object]] = [
        {
            "name": "TLS_X",
            "code_point": "0x00,0x04",
            "openssl_name": None,
            "openssl_aliases": [],
        },
        {
            "name": "TLS_Y",
            "code_point": "0x00,0x05",
            "openssl_name": None,
            "openssl_aliases": [],
        },
    ]
    module.parse_openssl_headers = lambda: {"BAD": ("TLS_X", 5, "X")}  # name says X, code says Y
    _filled, _added, problems = module.apply_openssl_headers(rows)
    assert problems and "BAD" in problems[0]
