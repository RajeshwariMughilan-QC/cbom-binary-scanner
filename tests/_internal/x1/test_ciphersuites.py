"""Gates on the vendored TLS cipher-suite decomposition (Phase D).

The import earns its place only if it answers questions the existing tables
cannot, so these tests are written against those questions rather than
against the table's shape: does an OpenSSL config spelling resolve, does a
TLS 1.3 suite stop claiming a key exchange it does not name, and does a
string the table has never seen stay silent instead of being parsed.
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
    """Two independent sources: IANA registers the code point, and the
    vendored table is assembled from implementation documentation. Agreement
    across the whole overlap is what makes the decomposition trustworthy —
    a table that disagreed on the part we *can* check would not be worth
    believing on the part we cannot."""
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
    """The reason this import exists at all. An `openssl.cnf` never contains
    an IANA name, so M4 could read a `ciphers` line and match nothing."""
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
    """TLS 1.3 negotiates key exchange and authentication independently of
    the suite. Reporting them as unknown would be a different and equally
    wrong claim: the suite does not fail to say, it has nothing to say."""
    parts = {a.role for a in decompose("TLS_AES_256_GCM_SHA384")}
    assert parts == {"encryption", "hash"}


def test_tls_spells_hmac_sha1_as_plain_sha() -> None:
    """RFC 5246 §A.5 — `TLS_RSA_WITH_AES_128_CBC_SHA` uses HMAC-SHA1. Left
    verbatim it would put a component named "SHA" in the inventory, ambiguous
    in exactly the dimension a CBOM exists to pin down, and it would hide
    that a deprecated hash is in the configuration."""
    parts = {a.role: a.name for a in decompose("TLS_RSA_WITH_3DES_EDE_CBC_SHA")}
    assert parts["hash"] == "SHA-1"
    assert parts["encryption"] == "3DES-EDE-CBC"


def test_a_null_cipher_yields_no_encryption_algorithm() -> None:
    """A NULL cipher is the absence of encryption. Emitting "NULL" as a
    component would put a non-algorithm in the inventory as though somebody
    had chosen it."""
    parts = {a.role: a.name for a in decompose("TLS_RSA_WITH_NULL_MD5")}
    assert "encryption" not in parts
    assert parts["hash"] == "MD5"


@pytest.mark.parametrize(
    "value",
    ["nonsense", "", "   ", "SSLv3, RC4, DES, MD5withRSA", "TLS_NOT_A_REAL_SUITE"],
)
def test_an_unrecognised_string_is_silent_rather_than_parsed(value: str) -> None:
    """Load-bearing beyond the usual reason: a `java.security` ProtocolConfig
    carries *disabled-algorithm directives*, not suite names. A parser
    willing to guess would turn a policy prohibition into evidence that the
    algorithm is in use — exactly backwards."""
    assert decompose(value) == ()
    assert lookup(value) is None


def test_no_name_resolves_to_two_different_suites() -> None:
    """The index is built with collisions dropped rather than resolved; this
    asserts that rule held, so a lookup can never silently pick one of two
    meanings."""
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
    """RC4-MD5 is OpenSSL's spelling of TLS_RSA_WITH_RC4_128_MD5; the vendored sonar table has
    no OpenSSL name for it (187 of 348 are blank), so an nginx.conf saying `RC4-MD5`
    decomposed to nothing until ssl3.h / tls1.h were read."""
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
