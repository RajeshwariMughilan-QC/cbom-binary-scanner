"""The S-box/SHA-256-hash values themselves are derived algebraically in
x1/derivations.py (never hand-typed), attached to the AES_256/SHA_256
detection profiles as FixedByteMarkers, and generated into YARA rules here
(constants.py is now a generator, not a hand-maintained rule source — see
its module docstring). These tests spot-check the derivation against
independently-known published reference points (not by re-deriving the same
way derivations.py does, which would just test itself), confirm the
generated YARA rules actually find them in a buffer, and confirm a real one
in the Phase 0 corpus's own SHA-256 implementation when available.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from cbom_binary_scanner._internal.native.constants import scan_constants
from cbom_binary_scanner._internal.x1.derivations import (
    compute_aes_sbox,
    compute_sha256_initial_hash,
)
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES

_AES_SBOX = compute_aes_sbox()
_SHA256_H_LE = compute_sha256_initial_hash()

_CORPUS_ROOT = Path(__file__).parent.parent.parent.parent / "corpus" / "build"
_CORPUS_LIBSODIUM = _CORPUS_ROOT / "libsodium" / "gcc-O2" / "libsodium.a"
_CORPUS_OPENSSL = _CORPUS_ROOT / "openssl" / "gcc-O2" / "libcrypto.a"


def test_aes_sbox_matches_published_fips197_spot_checks() -> None:
    # Independently known reference points from the published FIPS 197
    # Table 4 (not re-derived — just the well-known first/last/mid entries).
    assert _AES_SBOX[0x00] == 0x63
    assert _AES_SBOX[0x01] == 0x7C
    assert _AES_SBOX[0x53] == 0xED  # row 5, col 3 of the published table
    assert _AES_SBOX[0xFF] == 0x16
    assert len(_AES_SBOX) == 256


def test_sha256_initial_hash_matches_fips180_4_published_values() -> None:
    published_big_endian = [
        0x6A09E667,
        0xBB67AE85,
        0x3C6EF372,
        0xA54FF53A,
        0x510E527F,
        0x9B05688C,
        0x1F83D9AB,
        0x5BE0CD19,
    ]
    words_le = [_SHA256_H_LE[i : i + 4] for i in range(0, 32, 4)]
    for expected, actual_le_bytes in zip(published_big_endian, words_le, strict=True):
        assert int.from_bytes(actual_le_bytes, "little") == expected


def test_scan_finds_aes_sbox_embedded_in_larger_buffer() -> None:
    """Attributed to `aes`, not `aes-256-gcm`: AES-128, AES-192 and AES-256
    share one S-box byte for byte, so the constant proves the cipher and says
    nothing about key size or mode. It was attributed to `aes-256-gcm` until
    the legacy-algorithm pass added the sized profiles and made the
    over-specification obvious."""
    data = b"padding-before" + _AES_SBOX + b"padding-after"
    hits = scan_constants(data)
    assert any(h.registry_ref == "aes" and h.marker_name == "sbox" for h in hits)
    assert not any(h.registry_ref == "aes-256-gcm" for h in hits)


def test_scan_finds_sha256_initial_hash_embedded_in_larger_buffer() -> None:
    data = b"padding-before" + _SHA256_H_LE + b"padding-after"
    hits = scan_constants(data)
    matches = [h for h in hits if h.registry_ref == "sha-256" and h.marker_name == "initial_hash"]
    assert len(matches) == 1
    assert matches[0].offset == len(b"padding-before")


def test_scan_finds_nothing_in_unrelated_data() -> None:
    assert scan_constants(b"nothing cryptographic in here at all" * 20) == ()


def test_every_profile_fixed_byte_marker_has_a_generated_rule() -> None:
    """Proves the generator pattern: adding a FixedByteMarker to any profile
    is sufficient for it to be scanned for — no separate registration step."""
    expected = {
        (profile.registry_ref, marker.name)
        for profile in ALL_PROFILES
        for marker in profile.fixed_byte_markers
    }
    found: set[tuple[str, str]] = set()
    for registry_ref, marker_name in expected:
        marker_bytes = next(
            m.value
            for p in ALL_PROFILES
            if p.registry_ref == registry_ref
            for m in p.fixed_byte_markers
            if m.name == marker_name
        )
        hits = scan_constants(marker_bytes)
        found.update((h.registry_ref, h.marker_name) for h in hits)
    assert found == expected


@pytest.mark.skipif(
    not _CORPUS_LIBSODIUM.exists(),
    reason="Phase 0 corpus not built locally — run `make corpus-smoke` first",
)
def test_real_corpus_libsodium_contains_sha256_initial_hash() -> None:
    """libsodium's own crypto_hash/sha256 implementation embeds the literal
    initial hash constants — a genuine real-world N3 hit, not a synthetic
    one. (Its AES implementation is bitsliced/hardware-only, so no S-box hit
    is expected — consistent with the documented N3 ceiling, not a bug.)"""
    hits = scan_constants(_CORPUS_LIBSODIUM.read_bytes())
    assert any(h.registry_ref == "sha-256" and h.marker_name == "initial_hash" for h in hits)


@pytest.mark.skipif(
    not _CORPUS_OPENSSL.exists(),
    reason="Phase 0 corpus not built locally (needs the full `make corpus` run)",
)
def test_real_corpus_openssl_contains_phase3_fixed_byte_markers() -> None:
    """Gap-closure roadmap Phase 3: real corpus hits for SHA-384/SHA-512's
    algebraically-derived initial hashes and ChaCha20-Poly1305's RFC 8439
    constant — directly checked before writing this test. SHA-1's marker
    intentionally excluded here — confirmed NOT to hit in this fixture; see
    profiles.py's SHA_1 sources tuple for that honestly-documented negative
    result (its OID still round-trips, in test_oid_scanner.py)."""
    hits = scan_constants(_CORPUS_OPENSSL.read_bytes())
    found = {(h.registry_ref, h.marker_name) for h in hits}
    assert ("sha-384", "initial_hash") in found
    assert ("sha-512", "initial_hash") in found
    assert ("chacha20-poly1305", "constant") in found


def _marker(registry_ref: str, name: str) -> bytes:
    profile = next(p for p in ALL_PROFILES if p.registry_ref == registry_ref)
    return next(m.value for m in profile.fixed_byte_markers if m.name == name)


_PAD = b"\x00" * 64


def test_blake2_only_binary_is_not_reported_as_sha2() -> None:
    """RFC 7693 2.6: BLAKE2b's IV is SHA-512's and BLAKE2s's is SHA-256's.

    A file with the BLAKE2 message schedule and the shared IV but no SHA-2 round
    constants is BLAKE2, and the IV match must not name a SHA-2 hash."""
    data = (
        _marker("blake2-compression", "sigma")
        + _PAD
        + _marker("sha-512", "initial_hash")
        + _PAD
        + _marker("sha-256", "initial_hash")
    )
    found = {(h.registry_ref, h.marker_name) for h in scan_constants(data)}
    assert ("blake2-compression", "sigma") in found
    assert ("sha-512", "initial_hash") not in found
    assert ("sha-256", "initial_hash") not in found


def test_sha2_is_still_reported_beside_blake2_when_its_round_constants_are_present() -> None:
    """libsodium ships both: K{512} proves a real SHA-512, so its IV stays."""
    data = (
        _marker("blake2-compression", "sigma")
        + _PAD
        + _marker("sha-512", "initial_hash")
        + _PAD
        + _marker("sha512-compression", "round_constants")
    )
    found = {(h.registry_ref, h.marker_name) for h in scan_constants(data)}
    assert ("sha-512", "initial_hash") in found
    assert ("sha512-compression", "round_constants") in found


def test_shared_iv_without_blake2_is_unchanged() -> None:
    """The withdrawal is conditional on BLAKE2 evidence; a bare IV is still SHA-2's."""
    found = {
        (h.registry_ref, h.marker_name) for h in scan_constants(_marker("sha-512", "initial_hash"))
    }
    assert ("sha-512", "initial_hash") in found


@pytest.mark.skipif(not _CORPUS_OPENSSL.is_file(), reason="corpus not built")
def test_stripped_openssl_exposes_the_primitive_tables() -> None:
    """The W5 gate: tables lifted from the specification find the stripped build's ciphers."""
    stripped = _CORPUS_OPENSSL.with_name("libcrypto.stripped.a")
    if not stripped.is_file():
        pytest.skip("stripped corpus archive not built")
    found = {h.registry_ref for h in scan_constants(stripped.read_bytes())}
    assert {"aria", "camellia", "rc2", "seed", "sm3", "whirlpool"} <= found
