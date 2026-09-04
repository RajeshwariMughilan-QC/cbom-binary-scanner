from __future__ import annotations

from cbom_binary_scanner._internal.native.api_markers import (
    _PROFILE_SYMBOLS,
    ApiFamily,
    find_api_markers,
)


def test_finds_a_profile_derived_symbol_and_resolves_its_registry_ref() -> None:
    """X25519 is unique to the CURVE25519 profile's symbols — should resolve
    directly, not require a hand-maintained name table in this module."""
    data = b"junk-prefix-bytes" + b"X25519" + b"junk-suffix-bytes"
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
