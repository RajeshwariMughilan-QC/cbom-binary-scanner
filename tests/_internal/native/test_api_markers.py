from __future__ import annotations

import pytest

from cbom_binary_scanner._internal.native.api_markers import (
    _PROFILE_SYMBOLS,
    ApiFamily,
    MarkerIndex,
    find_api_markers,
    symbol_tokens,
)


def test_finds_a_profile_derived_symbol_and_resolves_its_registry_ref() -> None:
    """X25519 is unique to the CURVE25519 profile's symbols — should resolve
    directly, not require a hand-maintained name table in this module."""
    data = b"junk-prefix-bytes\x00" + b"X25519" + b"\x00junk-suffix-bytes"
    hits = find_api_markers(data)
    assert any(h.marker == "X25519" and h.registry_ref == "curve25519" for h in hits)


def test_finds_rsa_generate_key_ex_and_resolves_to_rsa_profile() -> None:
    data = b"...RSA_generate_key_ex..."
    hits = find_api_markers(data)
    assert any(h.marker == "RSA_generate_key_ex" and h.registry_ref == "rsa" for h in hits)


def test_symbol_shared_by_multiple_profiles_is_not_resolved_to_any_one() -> None:
    """EC_KEY_new_by_curve_name is listed by secp256r1/secp384r1/secp256k1 —
    ambiguous among them, so it must NOT appear in the profile-symbol map,
    and a hit on it must carry registry_ref=None (falls through as generic)."""
    assert "EC_KEY_new_by_curve_name" not in _PROFILE_SYMBOLS
    data = b"...EC_KEY_new_by_curve_name..."
    hits = find_api_markers(data)
    matches = [h for h in hits if h.marker == "EC_KEY_new_by_curve_name"]
    assert len(matches) == 1
    assert matches[0].registry_ref is None
    assert matches[0].family is ApiFamily.GENERIC_ASYMMETRIC_OPERATION


def test_finds_windows_cng_marker_as_generic_family() -> None:
    data = b"...BCryptOpenAlgorithmProvider..."
    hits = find_api_markers(data)
    assert any(
        h.marker == "BCryptOpenAlgorithmProvider" and h.family is ApiFamily.WINDOWS_CNG
        for h in hits
    )


def test_finds_bignum_modexp_marker_as_generic_family() -> None:
    """Handoff doc §7.4: near-unambiguous asymmetric-crypto marker, but not
    tied to one specific algorithm."""
    data = b"symtab...BN_mod_exp_mont_consttime...strtab"
    hits = find_api_markers(data)
    assert any(
        h.marker == "BN_mod_exp_mont_consttime" and h.family is ApiFamily.BIGNUM_MODEXP
        for h in hits
    )


def test_no_false_positive_on_unrelated_bytes() -> None:
    assert find_api_markers(b"nothing interesting here at all") == ()


def test_can_find_multiple_distinct_markers_of_different_kinds() -> None:
    data = b"RSA_generate_key_ex ... C_GenerateKeyPair ... X25519"
    hits = find_api_markers(data)
    assert any(h.registry_ref == "rsa" for h in hits)
    assert any(h.registry_ref == "curve25519" for h in hits)
    assert any(h.family is ApiFamily.PKCS11 for h in hits)


# --- symbol matching engine (W1 P2) -----------------------------------------


def _matches(blob: bytes, *markers: str) -> frozenset[str]:
    return MarkerIndex(markers).matches(symbol_tokens(blob))


@pytest.mark.parametrize(
    ("blob", "marker"),
    [
        (b"\x00EVP_EncryptUpdate\x00", "EVP_EncryptUpdate"),  # ELF string table
        (b"\x00_EVP_EncryptUpdate\x00", "EVP_EncryptUpdate"),  # Mach-O
        (b"\x00__imp_BCryptEncrypt\x00", "BCryptEncrypt"),  # PE import thunk
        (b"\x00__KeccakF1600\x00", "KeccakF1600"),  # internal __alias
        (b"\x00gnutls_hkdf_expand\x00", "hkdf_expand"),  # namespaced API
        (b"\x00ossl_ed25519_sign\x00", "ed25519_sign"),
        (b"\x00hkdf_expand_label\x00", "hkdf_expand"),
        (b"\x00EVP_PKEY_X25519_keygen\x00", "X25519"),  # single-segment marker
        (b"\x00_ZN5Botan6Sodium18crypto_hash_sha256EPhPKhm\x00", "crypto_hash_sha256"),
    ],
)
def test_marker_matches_whole_names_and_whole_segment_runs(blob: bytes, marker: str) -> None:
    assert marker in _matches(blob, marker)


@pytest.mark.parametrize(
    ("blob", "marker"),
    [
        (b"\x00gnutls_init\x00", "tls_init"),  # gnu + tls_init
        (b"\x00vpaes_encrypt\x00", "aes_encrypt"),  # vp + aes_encrypt
        (b"\x00CBC_Encryption\x00", "C_Encrypt"),
        (b"\x00nettle_rsa_generate_keypair\x00", "rsa_generate_key"),  # keypair != key
        (b"paddingRSA_generate_key_expadding", "RSA_generate_key_ex"),  # glued to text
    ],
)
def test_marker_never_matches_inside_a_segment(blob: bytes, marker: str) -> None:
    assert marker not in _matches(blob, marker)


def test_mangled_names_contribute_qualified_class_markers() -> None:
    # `Twofish` alone is a bare name help text also carries; `Botan::Twofish`
    # only exists where the class does.
    tokens = symbol_tokens(b"\x00_ZN5Botan7Twofish12key_scheduleEPKhm\x00")
    assert {"Botan", "Twofish", "Botan::Twofish", "Twofish::key_schedule"} <= tokens
    assert "Botan::Twofish" in MarkerIndex(["Botan::Twofish"]).matches(tokens)
