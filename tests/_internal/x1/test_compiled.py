"""Gates on the compiled X1 scan tables (`x1/compiled.py`, Phase 4).

The compiler joins three tiers that were previously verified in isolation,
so these tests check the *join* rather than re-checking the inputs: that
nothing was transcribed wrongly on the way through, that the admission
rules actually held, and that the refuse-to-over-specify guard survived
being moved from runtime into generated data.

The on-curve check is deliberately recomputed here from the compiled bytes
rather than trusted from `test_curves_generated.py`. That test proves the
*vendored* table is right; this one proves the numbers the scanner will
actually search for are the same numbers — which is a different claim, and
the one that would break if the compiler mangled a value.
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
    """The index is keyed by content octets for scan speed; if a key and its
    declared dotted OID ever disagreed, every hit would be reported under
    the wrong name and nothing else would notice."""
    for content, attribution in OID_SCAN_INDEX.items():
        assert oid_to_der(attribution.oid)[2:] == content


def test_no_index_entry_is_shorter_than_the_admission_threshold() -> None:
    assert OID_SCAN_INDEX
    assert min(len(content) for content in OID_SCAN_INDEX) >= _MIN_CONTENT_BYTES


def test_no_scannable_oid_is_an_arc_node_of_another() -> None:
    """The leaf rule. An arc node's DER content is a byte prefix of every OID
    beneath it, so admitting one would fire on all of its children under the
    arc's own meaningless name."""
    dotted = sorted(a.oid for a in OID_SCAN_INDEX.values())
    for oid in dotted:
        assert not any(other.startswith(oid + ".") for other in dotted), (
            f"{oid} is an arc node of another scannable OID"
        )


def test_every_profile_oid_is_scannable() -> None:
    """Tier 1 must never lose to the tiers layered under it: a profile is the
    source of truth for any identity it claims."""
    indexed = {a.oid for a in OID_SCAN_INDEX.values()}
    for profile in ALL_PROFILES:
        for oid in profile.oids:
            assert oid in indexed, f"{profile.registry_ref} lost its OID {oid}"


def test_the_short_edwards_arc_oids_survived_the_length_threshold() -> None:
    """Regression. An earlier threshold reasoned about content octets alone
    and silently dropped this whole arc — every `1.3.101` OID encodes to
    exactly three content octets, which is a five-byte TLV match and
    perfectly safe. Named explicitly because the failure was invisible:
    the catalog simply stopped finding X25519/Ed25519/X448/Ed448."""
    indexed = {a.oid for a in OID_SCAN_INDEX.values()}
    assert {"1.3.101.110", "1.3.101.111", "1.3.101.112", "1.3.101.113"} <= indexed


def test_an_oid_two_profiles_claim_is_demoted_to_their_shared_family() -> None:
    """`1.2.840.113549.1.3.1` is PKCS#3 `dhKeyAgreement` — it names the
    scheme, not the group, and both MODP profiles carry it. Before the
    compiler, a binary embedding it was reported as specifically MODP-14
    *and* specifically MODP-16, which cannot both be the finding."""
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
    """y^2 == x^3 + ax + b (mod p), computed here from the compiled numbers.

    Recomputed rather than inherited: this asserts the bytes the scanner
    will search for describe the curve they are labelled with.
    """
    curve = _curve_behind(profile)
    if curve.form != "Weierstrass" or curve.field_type != "Prime":
        pytest.skip(f"{curve.name} is {curve.form}/{curve.field_type}")
    v = {c.name: c.value for c in curve.parameters}
    p, a, b, gx, gy = v["p"], v["a"], v["b"], v["gx"], v["gy"]
    assert (gy * gy - (gx * gx * gx + a * gx + b)) % p == 0


def test_no_compiled_curve_constant_is_small_enough_to_match_by_chance() -> None:
    """The false-positive guard. Curve25519's `a` is 486662 — three bytes,
    which occurs constantly in unrelated data and would be reported as a
    curve finding."""
    for profile in CURVE_SCAN_PROFILES:
        for constant in profile.big_integer_constants:
            assert constant.value.bit_length() >= 64, (
                f"{profile.registry_ref}/{constant.name} is too small to scan for"
            )


def test_curve_scan_set_is_the_primary_tier_and_nothing_else() -> None:
    """EXTENDED curves are named and carried but deliberately off the
    default scan path — `CurveScanTier`'s whole reason for existing."""
    for profile in CURVE_SCAN_PROFILES:
        assert _curve_behind(profile).scan_tier is CurveScanTier.PRIMARY


def test_no_curve_profile_re_scans_a_constant_its_owning_profile_already_has() -> None:
    """Duplicate patterns would mean duplicate evidence records at identical
    offsets for one physical finding."""
    owned = {p.registry_ref: {c.name for c in p.big_integer_constants} for p in ALL_PROFILES}
    for profile in CURVE_SCAN_PROFILES:
        existing = owned.get(profile.registry_ref, set())
        for constant in profile.big_integer_constants:
            assert constant.name not in existing


def test_the_documented_secp384r1_and_secp521r1_b_coefficient_gap_is_closed() -> None:
    """`docs/x1-knowledge-base.md` listed both curves' `b` as omitted for
    want of an independent check. std-curves supplies it, and the on-curve
    test above is that independent check."""
    for ref in ("secp384r1", "secp521r1"):
        profile = next(p for p in CURVE_SCAN_PROFILES if p.registry_ref == ref)
        assert "b" in {c.name for c in profile.big_integer_constants}


def test_every_curve_profile_is_marked_quantum_broken() -> None:
    for profile in CURVE_SCAN_PROFILES:
        assert profile.quantum_risk is QuantumRisk.BROKEN


def test_compiled_symbol_map_matches_the_rule_it_was_compiled_from() -> None:
    """Moving the map into generated data must not have changed the rule —
    only made its output reviewable in a diff. Since W1 the corpus harvest
    fills in beneath it: every profile claim survives verbatim, and every
    other entry is exactly a harvested row for a symbol no profile lists."""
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
    """The vendored curve a compiled scan profile was built from.

    Matched by parameter values rather than by name, because a profile
    compiled onto an existing `registry_ref` (`secp384r1`) carries the
    hand-authored name while the curve is published under another (`P-384`).
    """
    wanted = {(c.name, c.value) for c in profile.big_integer_constants}
    for curve in CURVES_BY_NAME.values():
        if wanted <= {(c.name, c.value) for c in curve.parameters}:
            return curve
    raise AssertionError(f"no vendored curve matches compiled profile {profile.registry_ref}")
