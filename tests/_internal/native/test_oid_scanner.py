"""OID scanner tests: synthetic buffers plus real corpus libraries.

OpenSSL's libcrypto.a has OIDs for RSA, Curve25519, Ed25519, secp256r1 and
SHA-256; BoringSSL has SHA-256's.

`tests/fixtures/native/libcrypto_openssl_3_5_8_x86_64.a` is checked in for
SLH-DSA (added in 3.5.0; the corpus pins 3.3.2). Built from tag
`openssl-3.5.8` in `ubuntu:24.04` with `./Configure linux-x86_64 no-shared
no-tests -DCFLAGS="-O2" && make build_libs` (same as `corpus/recipes.py`)."""

from __future__ import annotations

from pathlib import Path

import pytest

from cbom_binary_scanner._internal.native.oid_scanner import index_for_profiles, scan_oids
from cbom_binary_scanner._internal.x1.oid import oid_to_der
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES, CURVE25519, RSA

_CORPUS_ROOT = Path(__file__).parent.parent.parent.parent / "corpus" / "build"
_CORPUS_OPENSSL = _CORPUS_ROOT / "openssl" / "gcc-O2" / "libcrypto.a"
_CORPUS_BORINGSSL = _CORPUS_ROOT / "boringssl" / "gcc-O2" / "libcrypto.a"
_OPENSSL_3_5_8 = (
    Path(__file__).parent.parent.parent / "fixtures" / "native" / "libcrypto_openssl_3_5_8_x86_64.a"
)


def test_finds_a_synthetically_embedded_oid() -> None:
    der = oid_to_der(CURVE25519.oids[0])
    data = b"padding-before" + der + b"padding-after"

    hits = scan_oids(data, index_for_profiles((CURVE25519,)))

    assert len(hits) == 1
    assert hits[0].registry_ref == "curve25519"
    assert hits[0].offset == len(b"padding-before")


def test_finds_no_hits_in_unrelated_data() -> None:
    assert scan_oids(b"nothing cryptographic here" * 50, index_for_profiles(ALL_PROFILES)) == ()


def test_rsa_profile_oid_is_scanned_independently_of_its_fixed_byte_marker() -> None:
    der = oid_to_der(RSA.oids[0])
    hits = scan_oids(der, index_for_profiles((RSA,)))
    assert len(hits) == 1
    assert hits[0].oid == "1.2.840.113549.1.1.1"


def test_finds_multiple_occurrences_of_the_same_oid() -> None:
    der = oid_to_der(CURVE25519.oids[0])
    data = der + b"gap" + der

    hits = scan_oids(data, index_for_profiles((CURVE25519,)))

    assert len(hits) == 2


@pytest.mark.skipif(
    not _CORPUS_OPENSSL.exists(),
    reason="Phase 0 corpus not built locally (needs the full `make corpus` run)",
)
def test_real_corpus_openssl_contains_multiple_profile_oids() -> None:
    data = _CORPUS_OPENSSL.read_bytes()
    hits = scan_oids(data, index_for_profiles(ALL_PROFILES))
    refs = {h.registry_ref for h in hits}
    assert {"rsa", "curve25519", "ed25519", "secp256r1", "sha-256"} <= refs


@pytest.mark.skipif(
    not _CORPUS_BORINGSSL.exists(),
    reason="Phase 0 corpus not built locally (needs the full `make corpus` run)",
)
def test_real_corpus_boringssl_contains_sha256_oid() -> None:
    data = _CORPUS_BORINGSSL.read_bytes()
    hits = scan_oids(data, index_for_profiles(ALL_PROFILES))
    assert any(h.registry_ref == "sha-256" for h in hits)


@pytest.mark.skipif(
    not _CORPUS_OPENSSL.exists(),
    reason="Phase 0 corpus not built locally (needs the full `make corpus` run)",
)
def test_real_corpus_openssl_contains_phase3_profile_oids() -> None:
    """OpenSSL contains the Phase 3 profile OIDs, including SHA-1's."""
    data = _CORPUS_OPENSSL.read_bytes()
    hits = scan_oids(data, index_for_profiles(ALL_PROFILES))
    refs = {h.registry_ref for h in hits}
    assert {"ed448", "rsa-oaep", "rsa-pss", "sha-1", "sha-384", "sha-512", "x448"} <= refs


def test_real_openssl_3_5_8_contains_slh_dsa_sha2_128s_oid() -> None:
    """OpenSSL 3.5.8 contains the SLH-DSA-SHA2-128s OID (checked-in fixture, always runs)."""
    data = _OPENSSL_3_5_8.read_bytes()
    hits = scan_oids(data, index_for_profiles(ALL_PROFILES))
    refs = {h.registry_ref for h in hits}
    assert "slh-dsa-sha2-128s" in refs
