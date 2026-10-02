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
    """The Curve25519 prime is 7F FF..FF ED: two informative bytes in 32. Fill,
    padding and resources contain such runs; on its own it identifies nothing."""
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
    """Measured false positives: P-521's prime is 0x01 then 65 bytes of FF —
    exactly a PKCS#1 v1.5 signature pad, and a run of FF fill."""
    pkcs1_pad = b"\x00\x01" + b"\xff" * 202 + b"\x00"
    fill = b"\xff" * 4096 + (1).to_bytes(8, "little")
    for data in (pkcs1_pad, fill):
        assert not {h.registry_ref for h in scan_bignum_constants(data, _SCANNED)}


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
    """Real corpus round-trip for the long constants — and, since the width
    floor, the absence of the short ones.

    **This test previously asserted the opposite and was wrong.** It required
    `ml-kem-512/1024`, `ml-dsa-44/87` and `x448` to hit in this build, on the
    stated grounds that they "reuse the same already corpus-confirmed
    q/qinv/R and q/zeta scalars". That reasoning confuses *these bytes occur*
    with *this algorithm is present*: OpenSSL 3.3.2 contains **no** ML-KEM or
    ML-DSA at all — they arrived in 3.5, and a symbol scan of this very
    archive finds zero `mlkem`/`kyber` names among 8,075. The scalars are only
    two and three bytes wide, so they matched ~430 times each by chance, once
    inside `sha1_multi_block_avx2`. See `_MIN_FINGERPRINT_BYTES` and D14.

    `x448` is the same story: its 56-byte prime `p` is genuinely absent, and
    the only thing that ever matched was the two-byte `a24`.
    """
    data = _CORPUS_OPENSSL.read_bytes()
    hits = scan_bignum_constants(data, _SCANNED)
    refs = {h.registry_ref for h in hits}

    # Long, distinctive constants: still found, and these are the real ones.
    assert {"secp521r1", "modp-group-16"} <= refs

    # Post-quantum in a library that has none is the defect, not a feature.
    assert not {r for r in refs if r.startswith(("ml-kem", "ml-dsa"))}
    assert "x448" not in refs
