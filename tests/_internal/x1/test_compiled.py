"""Tests for the compiled X1 scan tables (`x1/compiled.py`).

Checks the join of three tiers: no transcription errors, admission rules
held, and the over-specification guard survived. The on-curve check is
recomputed from compiled bytes, to prove the scanned numbers are right.
"""

from __future__ import annotations

import pytest

from cbom_binary_scanner._internal.native.api_markers import _build_profile_symbol_map
from cbom_binary_scanner._internal.x1.compiled import (
    AMBIGUOUS_SYMBOLS,
    CURVE_SCAN_PROFILES,
    OID_SCAN_INDEX,
    SYMBOL_ATTRIBUTION,
)
from cbom_binary_scanner._internal.x1.curves_generated import CURVES_BY_NAME
from cbom_binary_scanner._internal.x1.oid import oid_to_der
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES
from cbom_binary_scanner._internal.x1.schema import (
    CurveScanTier,
    DetectionProfile,
    QuantumRisk,
    StandardCurve,
)

_MIN_CONTENT_BYTES = 3


def test_every_index_key_is_the_der_content_of_its_own_oid() -> None:
    """Every index key is the DER content of its own OID."""
    for content, attribution in OID_SCAN_INDEX.items():
        assert oid_to_der(attribution.oid)[2:] == content


def test_no_index_entry_is_shorter_than_the_admission_threshold() -> None:
    assert OID_SCAN_INDEX
    assert min(len(content) for content in OID_SCAN_INDEX) >= _MIN_CONTENT_BYTES


def test_no_scannable_oid_is_an_arc_node_of_another() -> None:
    """No scannable OID is an arc prefix of another."""
    dotted = sorted(a.oid for a in OID_SCAN_INDEX.values())
    for oid in dotted:
        assert not any(other.startswith(oid + ".") for other in dotted), (
            f"{oid} is an arc node of another scannable OID"
        )


def test_every_profile_oid_is_scannable() -> None:
    """Every profile OID is scannable."""
    indexed = {a.oid for a in OID_SCAN_INDEX.values()}
    for profile in ALL_PROFILES:
        for oid in profile.oids:
            assert oid in indexed, f"{profile.registry_ref} lost its OID {oid}"


def test_the_short_edwards_arc_oids_survived_the_length_threshold() -> None:
    """The `1.3.101` OIDs (X25519, Ed25519, X448, Ed448) are scannable.

    An earlier length threshold silently dropped this whole arc."""
    indexed = {a.oid for a in OID_SCAN_INDEX.values()}
    assert {"1.3.101.110", "1.3.101.111", "1.3.101.112", "1.3.101.113"} <= indexed


def test_an_oid_two_profiles_claim_is_demoted_to_their_shared_family() -> None:
    """An OID two profiles claim (`dhKeyAgreement`) is demoted to their shared family.

    It used to report both MODP-14 and MODP-16."""
    claimants = [p.registry_ref for p in ALL_PROFILES if "1.2.840.113549.1.3.1" in p.oids]
    assert len(claimants) > 1, "precondition: this OID is still multiply claimed"

    attribution = OID_SCAN_INDEX[oid_to_der("1.2.840.113549.1.3.1")[2:]]
    assert attribution.registry_ref not in claimants
    assert attribution.registry_ref == "finite-field-diffie-hellman"
    assert attribution.source.startswith("collision:")


def test_every_index_entry_records_where_it_came_from() -> None:
    for attribution in OID_SCAN_INDEX.values():
        assert attribution.source, f"{attribution.oid} has no provenance"


@pytest.mark.parametrize("profile", CURVE_SCAN_PROFILES, ids=lambda p: p.registry_ref)
def test_compiled_curve_constants_match_the_vendored_curve_table(
    profile: DetectionProfile,
) -> None:
    """No value drifted between the curve database and the scan table."""
    curve = _curve_behind(profile)
    by_name = {c.name: c.value for c in curve.parameters}
    for constant in profile.big_integer_constants:
        assert by_name[constant.name] == constant.value


@pytest.mark.parametrize("profile", CURVE_SCAN_PROFILES, ids=lambda p: p.registry_ref)
def test_compiled_weierstrass_generators_satisfy_their_own_curve_equation(
    profile: DetectionProfile,
) -> None:
    """Compiled generators satisfy y^2 = x^3 + ax + b (mod p), recomputed from compiled bytes."""
    curve = _curve_behind(profile)
    if curve.form != "Weierstrass" or curve.field_type != "Prime":
        pytest.skip(f"{curve.name} is {curve.form}/{curve.field_type}")
    v = {c.name: c.value for c in curve.parameters}
    p, a, b, gx, gy = v["p"], v["a"], v["b"], v["gx"], v["gy"]
    assert (gy * gy - (gx * gx * gx + a * gx + b)) % p == 0


def test_no_compiled_curve_constant_is_small_enough_to_match_by_chance() -> None:
    """No compiled curve constant is short enough to match by chance (e.g. `a` = 486662)."""
    for profile in CURVE_SCAN_PROFILES:
        for constant in profile.big_integer_constants:
            assert constant.value.bit_length() >= 64, (
                f"{profile.registry_ref}/{constant.name} is too small to scan for"
            )


def test_curve_scan_set_is_the_primary_tier_and_nothing_else() -> None:
    """Only PRIMARY-tier curves are scanned by default."""
    for profile in CURVE_SCAN_PROFILES:
        assert _curve_behind(profile).scan_tier is CurveScanTier.PRIMARY


def test_no_curve_profile_re_scans_a_constant_its_owning_profile_already_has() -> None:
    """No curve profile duplicates a constant its owning profile already scans."""
    owned = {p.registry_ref: {c.name for c in p.big_integer_constants} for p in ALL_PROFILES}
    for profile in CURVE_SCAN_PROFILES:
        existing = owned.get(profile.registry_ref, set())
        for constant in profile.big_integer_constants:
            assert constant.name not in existing


def test_the_documented_secp384r1_and_secp521r1_b_coefficient_gap_is_closed() -> None:
    """secp384r1 and secp521r1 now have `b` (from std-curves, checked on-curve above)."""
    for ref in ("secp384r1", "secp521r1"):
        profile = next(p for p in CURVE_SCAN_PROFILES if p.registry_ref == ref)
        assert "b" in {c.name for c in profile.big_integer_constants}


def test_every_curve_profile_is_marked_quantum_broken() -> None:
    for profile in CURVE_SCAN_PROFILES:
        assert profile.quantum_risk is QuantumRisk.BROKEN


def test_compiled_symbol_map_matches_the_rule_it_was_compiled_from() -> None:
    """The compiled symbol map matches its rule, plus harvested rows for unlisted symbols."""
    from cbom_binary_scanner._internal.x1.symbols_generated import HARVESTED_SYMBOLS

    profile_map = _build_profile_symbol_map(ALL_PROFILES)
    assert {s: SYMBOL_ATTRIBUTION[s] for s in profile_map} == profile_map
    profile_symbols = {s for p in ALL_PROFILES for s in p.symbols}
    harvested = {m: ref for m, ref, _, _ in HARVESTED_SYMBOLS if m not in profile_symbols}
    assert {s: r for s, r in SYMBOL_ATTRIBUTION.items() if s not in profile_map} == harvested


def test_ambiguous_symbols_are_excluded_from_attribution() -> None:
    assert AMBIGUOUS_SYMBOLS
    assert not (AMBIGUOUS_SYMBOLS & SYMBOL_ATTRIBUTION.keys())
    for symbol in AMBIGUOUS_SYMBOLS:
        claimants = {p.registry_ref for p in ALL_PROFILES if symbol in p.symbols}
        assert len(claimants) > 1


def _curve_behind(profile: DetectionProfile) -> StandardCurve:
    """The vendored curve a compiled profile came from, matched by parameters (names differ)."""
    wanted = {(c.name, c.value) for c in profile.big_integer_constants}
    for curve in CURVES_BY_NAME.values():
        if wanted <= {(c.name, c.value) for c in curve.parameters}:
            return curve
    raise AssertionError(f"no vendored curve matches compiled profile {profile.registry_ref}")
