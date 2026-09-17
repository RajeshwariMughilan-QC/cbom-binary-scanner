"""Phase 2 gate: the generated curve table is mathematically sound and
agrees with the constants this project already hand-authored and shipped.

The plan's rule for tiers we author ourselves is spec + independent
corroboration + behavioural check. For curve parameters that comes out as:

- **Independent check, not transcription trust.** Every prime-field curve's
  own generator point is verified against its own curve equation, computed
  here from `p`, `a`, `b`/`d` — arithmetic this test does itself. A curve
  whose parameters were mis-transcribed upstream, mis-parsed by the
  generator, or truncated somewhere in between cannot satisfy its own
  equation by accident.
- **Corroboration against what we already trusted.** The eight curve
  profiles in `profiles.py` were hand-authored from RFC/SEC text and verified
  independently when they were written. If the generated table disagrees with
  any of them, one of the two is wrong and neither should ship — so that
  comparison is a test, not a migration note.
"""

from __future__ import annotations

import pytest

from cbom_binary_scanner._internal.x1.curves_generated import (
    ALL_STANDARD_CURVES,
    CURVES_BY_NAME,
    CURVES_BY_OID,
)
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES
from cbom_binary_scanner._internal.x1.schema import CurveScanTier, StandardCurve


def _parameters(curve: StandardCurve) -> dict[str, int]:
    return {constant.name: constant.value for constant in curve.parameters}


def _verifiable_curves() -> list[StandardCurve]:
    """Prime-field curves carrying both a generator and the coefficients their
    form needs. Binary and extension fields are excluded because their
    arithmetic is not integers mod p — they are named and OID-matched, never
    claimed to be verified here."""
    out = []
    for curve in ALL_STANDARD_CURVES:
        if curve.field_type != "Prime":
            continue
        values = _parameters(curve)
        if not {"p", "gx", "gy"} <= values.keys():
            continue
        if curve.form in {"Weierstrass"} and "b" not in values:
            continue
        if curve.form in {"TwistedEdwards", "Edwards"} and "d" not in values:
            continue
        out.append(curve)
    return out


_VERIFIABLE = _verifiable_curves()


def test_the_generated_table_is_not_empty_and_dedups_names() -> None:
    assert len(ALL_STANDARD_CURVES) > 100
    # More names than curves: the same curve is published under several
    # names, which is exactly what deduplication collapses.
    assert len(CURVES_BY_NAME) > len(ALL_STANDARD_CURVES)


def test_most_curves_are_verifiable_so_the_check_below_means_something() -> None:
    """Guards a silent-skip failure: if a parsing change made
    `_verifiable_curves()` return a handful of curves, every parametrised
    check below would still pass while verifying almost nothing."""
    assert len(_VERIFIABLE) > 100


@pytest.mark.parametrize("curve", _VERIFIABLE, ids=lambda c: c.name)
def test_the_generator_point_satisfies_its_own_curve_equation(curve: StandardCurve) -> None:
    values = _parameters(curve)
    p, x, y = values["p"], values["gx"], values["gy"]

    if curve.form == "Weierstrass":
        # y^2 == x^3 + ax + b  (mod p); `a` defaults to 0 when unstated
        left = (y * y) % p
        right = (x * x * x + values.get("a", 0) * x + values["b"]) % p
    elif curve.form == "Montgomery":
        # by^2 == x^3 + ax^2 + x  (mod p)
        left = (values.get("b", 1) * y * y) % p
        right = (x * x * x + values.get("a", 0) * x * x + x) % p
    elif curve.form == "TwistedEdwards":
        # ax^2 + y^2 == 1 + d x^2 y^2  (mod p)
        left = (values.get("a", 1) * x * x + y * y) % p
        right = (1 + values["d"] * x * x % p * (y * y)) % p
    elif curve.form == "Edwards":
        # x^2 + y^2 == c^2 (1 + d x^2 y^2)  (mod p)
        c = values.get("c", 1)
        left = (x * x + y * y) % p
        right = (c * c % p * (1 + values["d"] * x * x % p * (y * y))) % p
    else:  # pragma: no cover — a new upstream form should fail loudly, not silently pass
        pytest.fail(f"unhandled curve form {curve.form!r} for {curve.name}")

    assert left == right, f"{curve.name}: generator does not lie on the curve"


# Upstream's `bits` is a *nominal* field size, not always the exact bit
# length: measured across the snapshot, 154 of 157 prime curves match exactly,
# gost512 declares 512 for a 511-bit prime and Tom-521 declares 521 for a
# 522-bit one. Those are naming conventions, so the check below tolerates ±1.
#
# Curve383187 is different: it declares 283 bits for a 383-bit prime
# (p = 2^383 - 187, and the curve is *named* 383187), which is an upstream
# typo rather than a convention. Allowlisted by name with the reason, so the
# tripwire still fires for a genuinely truncated transcription — a truncation
# would show a large delta exactly like this one, and silently widening the
# tolerance to 100 bits would disable the check for every curve.
_KNOWN_UPSTREAM_BIT_DISCREPANCIES = {
    "Curve383187": "upstream declares bits=283 for a 383-bit prime (p = 2^383 - 187)",
}


@pytest.mark.parametrize("curve", _VERIFIABLE, ids=lambda c: c.name)
def test_the_field_prime_is_odd_and_matches_its_declared_bit_length(
    curve: StandardCurve,
) -> None:
    values = _parameters(curve)
    p = values["p"]
    assert p > 2
    assert p % 2 == 1, f"{curve.name}: prime field modulus is even"
    if curve.field_bits is None or curve.name in _KNOWN_UPSTREAM_BIT_DISCREPANCIES:
        return
    assert abs(p.bit_length() - curve.field_bits) <= 1, (
        f"{curve.name}: modulus is {p.bit_length()} bits, declared {curve.field_bits} "
        "— a truncated or padded transcription"
    )


# (profile registry_ref, constant name) -> (generated curve alias, generated
# parameter name). The two vocabularies differ where the profile carries a
# derived value rather than a raw parameter: `a24` is `(a - 2) / 4`, the form
# RFC 7748 implementations actually store, which is why it is compared by
# derivation below rather than by lookup.
#
# **`ed448` maps to `Ed448-Goldilocks`, not to the entry std-curves calls
# `Ed448`** — a genuine name collision, found by this very comparison failing.
# RFC 8032 §5.2's Ed448 is the untwisted curve with `d = -39081 mod p`, which
# std-curves publishes under the name `Ed448-Goldilocks`. Its `Ed448` entry is
# the 4-isogenous twisted variant, `d = 39082/39081 mod p` — a different
# curve, correctly recorded, under the name most people mean by the other one.
# Both values verified here before the mapping was corrected; neither source
# is wrong.
_PROFILE_TO_GENERATED = {
    ("curve25519", "p"): ("Curve25519", "p"),
    ("ed25519", "p"): ("Ed25519", "p"),
    ("secp256r1", "p"): ("secp256r1", "p"),
    ("secp256r1", "b"): ("secp256r1", "b"),
    ("secp384r1", "p"): ("secp384r1", "p"),
    ("secp256k1", "p"): ("secp256k1", "p"),
    ("secp521r1", "p"): ("secp521r1", "p"),
    ("x448", "p"): ("Curve448", "p"),
    ("ed448", "p"): ("Ed448-Goldilocks", "p"),
    ("ed448", "d"): ("Ed448-Goldilocks", "d"),
}


def _hand_authored_constants() -> list[tuple[str, str, int]]:
    return [
        (profile.registry_ref, constant.name, constant.value)
        for profile in ALL_PROFILES
        for constant in profile.big_integer_constants
        if (profile.registry_ref, constant.name) in _PROFILE_TO_GENERATED
    ]


@pytest.mark.parametrize(
    ("registry_ref", "constant_name", "value"),
    _hand_authored_constants(),
    ids=lambda v: v if isinstance(v, str) else "",
)
def test_generated_parameters_agree_with_the_hand_authored_profiles(
    registry_ref: str, constant_name: str, value: int
) -> None:
    """Independent corroboration in the plan's sense: two derivations of the
    same number, from different sources, years apart. A disagreement means one
    is wrong and must be resolved before either ships — never silently
    preferring the newer one."""
    alias, parameter_name = _PROFILE_TO_GENERATED[(registry_ref, constant_name)]
    generated = _parameters(CURVES_BY_NAME[alias])

    assert generated[parameter_name] == value, (
        f"{registry_ref}.{constant_name} disagrees with std-curves {alias}.{parameter_name}"
    )


def test_every_hand_authored_curve_constant_is_covered_by_the_comparison() -> None:
    """The mapping above is hand-written, so it can rot. This fails if a
    profile grows a curve constant nobody added to the cross-check —
    otherwise a new hand-authored value would ship uncorroborated."""
    curve_families = {
        "weierstrass-curve",
        "montgomery-curve",
        "twisted-edwards-curve",
        "edwards-curve",
    }
    uncovered = {
        (profile.registry_ref, constant.name)
        for profile in ALL_PROFILES
        if profile.family in curve_families
        for constant in profile.big_integer_constants
        if (profile.registry_ref, constant.name) not in _PROFILE_TO_GENERATED
    }

    # `a24` values are derived, not raw parameters — covered by the test below.
    assert uncovered == {("curve25519", "a24"), ("x448", "a24")}


@pytest.mark.parametrize(
    ("registry_ref", "alias"), [("curve25519", "Curve25519"), ("x448", "Curve448")]
)
def test_the_derived_a24_constants_follow_from_the_generated_coefficient(
    registry_ref: str, alias: str
) -> None:
    """`a24 = (A - 2) / 4` (RFC 7748 §5) — the form implementations store,
    rather than `A` itself. Checked by deriving it here from the generated
    `a`, so the hand-authored value is corroborated rather than assumed."""
    profile = next(p for p in ALL_PROFILES if p.registry_ref == registry_ref)
    a24 = next(c.value for c in profile.big_integer_constants if c.name == "a24")
    generated_a = _parameters(CURVES_BY_NAME[alias])["a"]

    assert a24 == (generated_a - 2) // 4


def test_the_ed448_name_collision_stays_pinned() -> None:
    """Two different curves, one popular name — pinned so a future rename or
    remapping cannot quietly swap them.

    RFC 8032 §5.2's Ed448 (the one implementations mean) is untwisted with
    `d = -39081 mod p`, and std-curves publishes it as `Ed448-Goldilocks`.
    The entry std-curves calls `Ed448` is the 4-isogenous twisted variant,
    `d = 39082/39081 mod p`. Mapping our profile to the obvious name would
    have shipped the wrong coefficient under the right label.
    """
    p = _parameters(CURVES_BY_NAME["Ed448-Goldilocks"])["p"]

    goldilocks_d = _parameters(CURVES_BY_NAME["Ed448-Goldilocks"])["d"]
    twisted_d = _parameters(CURVES_BY_NAME["Ed448"])["d"]

    assert goldilocks_d == p - 39081  # RFC 8032 §5.2
    assert twisted_d == (39082 * pow(39081, -1, p)) % p  # the isogenous twist
    assert goldilocks_d != twisted_d


def test_scan_tiers_are_assigned_and_primary_stays_small() -> None:
    """Cost is linear in patterns (measured: ~1.06 ms per pattern per 10 MiB),
    so the default-scanned set must stay curated. This test is the tripwire
    for someone promoting curves into PRIMARY without measuring."""
    primary = [c for c in ALL_STANDARD_CURVES if c.scan_tier is CurveScanTier.PRIMARY]
    identity_only = [c for c in ALL_STANDARD_CURVES if c.scan_tier is CurveScanTier.IDENTITY_ONLY]

    assert 10 <= len(primary) <= 40
    assert {"P-256", "Curve25519", "Ed25519", "secp256k1"} <= {c.name for c in primary}
    # Extension/tower fields carry coefficient vectors, not integers.
    assert all(c.field_type in {"Extension", "Tower"} for c in identity_only)


def test_oid_lookup_resolves_the_well_known_curves() -> None:
    assert CURVES_BY_OID["1.2.840.10045.3.1.7"].name == "P-256"
    assert CURVES_BY_OID["1.3.132.0.10"].name == "secp256k1"
    assert len(CURVES_BY_OID) > 50
