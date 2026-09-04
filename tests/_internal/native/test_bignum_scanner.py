from __future__ import annotations

from pathlib import Path

import pytest

from cbom_binary_scanner._internal.native.bignum_scanner import scan_bignum_constants
from cbom_binary_scanner._internal.x1.materializer import Representation, materialize
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES, CURVE25519, RSA

_CORPUS_ROOT = Path(__file__).parent.parent.parent.parent / "corpus" / "build"
_CORPUS_LIBSODIUM = _CORPUS_ROOT / "libsodium" / "gcc-O2" / "libsodium.a"
_CORPUS_OPENSSL = _CORPUS_ROOT / "openssl" / "gcc-O2" / "libcrypto.a"


def test_finds_a_synthetically_embedded_curve25519_prime() -> None:
    prime = CURVE25519.big_integer_constants[0].value
    pattern = materialize(prime, 32, (Representation.BIG_ENDIAN,))[Representation.BIG_ENDIAN]
    data = b"padding-before" + pattern + b"padding-after"

    hits = scan_bignum_constants(data, (CURVE25519,))

    matches = [
        h for h in hits if h.constant_name == "p" and h.representation is Representation.BIG_ENDIAN
    ]
    assert len(matches) == 1
    assert matches[0].offset == len(b"padding-before")
    assert matches[0].registry_ref == "curve25519"


def test_finds_no_hits_in_unrelated_data() -> None:
    assert scan_bignum_constants(b"nothing cryptographic here" * 50, ALL_PROFILES) == ()


def test_rsa_profile_with_no_big_integer_constants_produces_no_hits() -> None:
    """RSA's modulus is per-key, not a fixed constant — nothing to scan for
    here (its DigestInfo prefix is a fixed-byte marker, handled separately,
    not by this module)."""
    assert scan_bignum_constants(b"anything at all", (RSA,)) == ()


@pytest.mark.skipif(
    not _CORPUS_LIBSODIUM.exists(),
    reason="Phase 0 corpus not built locally — run `make corpus-smoke` first",
)
def test_real_corpus_libsodium_contains_the_curve25519_prime() -> None:
    """Confirmed independently before writing this test: libsodium's
    scalarmult implementation embeds the literal field prime as a flat
    little-endian byte array (LE64_LIMBS and LE32_LIMBS coincide here since
    the value is tightly packed at 32 bytes — see the module docstring in
    bignum_scanner.py for why that's expected, not a bug)."""
    data = _CORPUS_LIBSODIUM.read_bytes()
    hits = scan_bignum_constants(data, (CURVE25519,))
    assert any(
        h.constant_name == "p" and h.representation is Representation.LE64_LIMBS for h in hits
    )


@pytest.mark.skipif(
    not _CORPUS_OPENSSL.exists(),
    reason="Phase 0 corpus not built locally (needs the full `make corpus` run)",
)
def test_real_corpus_openssl_contains_phase3_profile_bignum_constants() -> None:
    """Gap-closure roadmap Phase 3: confirms real corpus round-trip hits for
    the new profiles' big-integer constants — directly checked before
    writing this test, not assumed. The ML-KEM-512/1024 and ML-DSA-44/87
    hits are expected here precisely because they reuse the same already
    corpus-confirmed q/qinv/R and q/zeta scalars as ML-KEM-768/ML-DSA-65."""
    data = _CORPUS_OPENSSL.read_bytes()
    hits = scan_bignum_constants(data, ALL_PROFILES)
    refs = {h.registry_ref for h in hits}
    assert {
        "secp521r1",
        "x448",
        "modp-group-16",
        "ml-kem-512",
        "ml-kem-1024",
        "ml-dsa-44",
        "ml-dsa-87",
    } <= refs
