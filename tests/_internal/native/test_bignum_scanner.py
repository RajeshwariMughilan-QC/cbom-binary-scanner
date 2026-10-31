from __future__ import annotations

from pathlib import Path

import pytest

from cbom_binary_scanner._internal.native.bignum_scanner import scan_bignum_constants
from cbom_binary_scanner._internal.x1.compiled import CURVE_SCAN_PROFILES
from cbom_binary_scanner._internal.x1.materializer import Representation, materialize
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES, CURVE25519, RSA

# What the pipeline scans with: hand profiles plus the compiled standard curves.
_SCANNED = ALL_PROFILES + CURVE_SCAN_PROFILES

_CORPUS_ROOT = Path(__file__).parent.parent.parent.parent / "corpus" / "build"
_CORPUS_LIBSODIUM = _CORPUS_ROOT / "libsodium" / "gcc-O2" / "libsodium.a"
_CORPUS_OPENSSL = _CORPUS_ROOT / "openssl" / "gcc-O2" / "libcrypto.a"


def _be(value: int, width: int) -> bytes:
    return materialize(value, width, (Representation.BIG_ENDIAN,))[Representation.BIG_ENDIAN]


def test_a_structured_prime_alone_is_not_a_curve() -> None:
    """The Curve25519 prime alone (mostly FF bytes) does not identify a curve."""
    prime = CURVE25519.big_integer_constants[0].value
    assert scan_bignum_constants(b"padding-before" + _be(prime, 32) + b"after", _SCANNED) == ()


def test_a_structured_prime_is_reported_beside_an_informative_parameter() -> None:
    prime = CURVE25519.big_integer_constants[0].value
    order = next(
        c.value
        for p in CURVE_SCAN_PROFILES
        if p.registry_ref == "curve25519"
        for c in p.big_integer_constants
        if c.name == "n"
    )
    data = b"padding-before" + _be(prime, 32) + b"--" + _be(order, 32)

    hits = scan_bignum_constants(data, _SCANNED)

    prime_hits = [
        h
        for h in hits
        if h.registry_ref == "curve25519"
        and h.constant_name == "p"
        and h.representation is Representation.BIG_ENDIAN
    ]
    assert len(prime_hits) == 1
    assert prime_hits[0].offset == len(b"padding-before")
    assert any(h.registry_ref == "curve25519" and h.constant_name == "n" for h in hits)


def test_pkcs1_padding_and_ff_fill_are_not_secp521r1() -> None:
    """PKCS#1 padding and FF fill are not reported as P-521."""
    pkcs1_pad = b"\x00\x01" + b"\xff" * 202 + b"\x00"
    fill = b"\xff" * 4096 + (1).to_bytes(8, "little")
    for data in (pkcs1_pad, fill):
        assert not {h.registry_ref for h in scan_bignum_constants(data, _SCANNED)}


def test_finds_no_hits_in_unrelated_data() -> None:
    assert scan_bignum_constants(b"nothing cryptographic here" * 50, ALL_PROFILES) == ()


def test_rsa_profile_with_no_big_integer_constants_produces_no_hits() -> None:
    """RSA has no fixed big-integer constant, so no hits."""
    assert scan_bignum_constants(b"anything at all", (RSA,)) == ()


@pytest.mark.skipif(
    not _CORPUS_LIBSODIUM.exists(),
    reason="Phase 0 corpus not built locally — run `make corpus-smoke` first",
)
def test_real_corpus_libsodium_contains_the_curve25519_prime() -> None:
    """libsodium contains the Curve25519 prime as flat little-endian bytes."""
    data = _CORPUS_LIBSODIUM.read_bytes()
    hits = scan_bignum_constants(data, _SCANNED)
    assert any(
        h.registry_ref == "curve25519"
        and h.constant_name == "p"
        and h.representation is Representation.LE64_LIMBS
        for h in hits
    )


@pytest.mark.skipif(
    not _CORPUS_OPENSSL.exists(),
    reason="Phase 0 corpus not built locally (needs the full `make corpus` run)",
)
def test_real_corpus_openssl_contains_phase3_profile_bignum_constants() -> None:
    """OpenSSL 3.3.2 contains the long constants and none of the short ones.

    This used to expect ML-KEM, ML-DSA and X448 hits, but OpenSSL 3.3.2 has no
    ML-KEM/ML-DSA (added in 3.5). Those hits came from 2-3 byte scalars matching
    by chance (~430 times each). See `_MIN_FINGERPRINT_BYTES` and D14.
    X448's 56-byte prime is also absent.
    """
    data = _CORPUS_OPENSSL.read_bytes()
    hits = scan_bignum_constants(data, _SCANNED)
    refs = {h.registry_ref for h in hits}

    # Long, distinctive constants: still found, and these are the real ones.
    assert {"secp521r1", "modp-group-16"} <= refs

    # Post-quantum in a library that has none is the defect, not a feature.
    assert not {r for r in refs if r.startswith(("ml-kem", "ml-dsa"))}
    assert "x448" not in refs
