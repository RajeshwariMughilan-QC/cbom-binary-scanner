"""N3b: limb-aware big-integer constant scanner (architecture doc §7).

YARA (N3) covers exact byte tables (AES S-box, SHA-256 constants). This
covers asymmetric and curve constants, whose layout varies by implementation.

`LE64_LIMBS` and `LE32_LIMBS` equal flat little-endian when the byte length
divides both limb sizes (e.g. Curve25519's prime in libsodium). They differ
only for over-allocated limbs (top limb padded).

Over-allocated scanning was measured and not shipped:
- 237 extra patterns; 60 occur in the corpus (mbedTLS brainpool/P-192/P-224,
  BoringSSL and libsodium Curve25519 order, OpenSSL P-224 prime).
- Zero new algorithms across all 81 corpus artifacts: each padded copy sits
  beside a packed one.
- About 60% more N3b scan time.
Revisit only for artifacts that store constants exclusively over-allocated.
(113 of 114 padded matches were LE64.)
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache

from cbom_binary_scanner._internal.x1.materializer import Representation, materialize
from cbom_binary_scanner._internal.x1.schema import BigIntegerConstant, DetectionProfile

_CURVE_FAMILIES_WITH_RADIX_FORMS = frozenset({"montgomery-curve", "twisted-edwards-curve"})

# A constant narrower than this is not a fingerprint, it is noise, and it is
# skipped no matter how correct its value is.
#
# **Measured, not chosen** (see docs/plans/localization-first-native-tiers.md
# D14). Scanning `corpus/build/openssl/gcc-O2/libcrypto.a`, hits per constant
# width were:
#
#     2 bytes -> 1,831 hits        20 bytes ->  8      48 bytes -> 11
#     3 bytes ->    11 hits        24 bytes -> 34      56 bytes ->  2
#                                  28 bytes -> 25      64 bytes ->  8
#                                  32 bytes -> 15     256 bytes ->  2
#
# ML-KEM's modulus q=3329 is two bytes and matched **430 times per profile**
# in a build of OpenSSL 3.3.2, which contains no ML-KEM at all (it arrived in
# 3.5 — confirmed: zero `mlkem`/`kyber` symbols among 8,075). One ML-DSA
# "match" landed inside `sha1_multi_block_avx2`, hand-written SHA-1 assembly.
# Six false post-quantum assets reached the output that way, and localization
# (Phase L2/L3) is what made them visible.
#
# The project's constant-verification standard is about whether a value is
# *correct*, and q is correct. This is the separate question of whether a
# correct value carries enough information to identify anything, and 16 bits
# does not. Every profile constant is either <= 3 bytes or >= 20, so the exact
# threshold inside that gap is not load-bearing; 16 bytes states the intent —
# a fingerprint needs at least 128 bits of specificity.
#
# Filtering on the constant's own width rather than the materialized pattern
# length is deliberate: `LE64_LIMBS` pads a 2-byte value to 8 bytes of mostly
# zeroes, which is longer but no more distinctive.
_MIN_FINGERPRINT_BYTES = 16

# Width is not information either. Every standard curve prime is a special
# form chosen for fast reduction — P-521's is 2**521 - 1, P-224's
# 2**224 - 2**96 + 1 — so as bytes it is runs of FF and 00 with one to three
# other bytes: 66 bytes wide, ~1 byte of content. Those runs occur in
# padding, resources and fill: P-224's prime matched in 28 of 1,232 System32
# files, P-521's is exactly PKCS#1 v1.5 padding, and Chakra.dll "contained"
# Ed448, X448 and P-192.
#
# **Measured, not chosen.** Across every scannable constant (hand profiles
# plus the compiled standard-curve set), the share of bytes that are neither
# 00 nor FF is bimodal: <= 10% (13 primes, six `a = p - 3`, Ed448's `d`, one
# `gy`) or >= 50% (everything else), nothing between. The threshold sits in
# the gap. Such a *structured* constant is never evidence on its own: it is
# reported only where the same identity also matched an informative
# parameter (b, n, a generator coordinate) in the same file. Cost: X448,
# whose standard parameters are all structured or tiny, is no longer found
# by constants alone — symbols and OIDs still find it.
_MIN_INFORMATIVE_FRACTION = 0.25


def _is_informative(value: int) -> bool:
    raw = value.to_bytes(_byte_length_for(value), "big")
    return sum(b not in (0x00, 0xFF) for b in raw) >= _MIN_INFORMATIVE_FRACTION * len(raw)


@dataclass(frozen=True)
class BignumHit:
    registry_ref: str
    constant_name: str
    representation: Representation
    offset: int


def _byte_length_for(value: int) -> int:
    return max(1, (value.bit_length() + 7) // 8)


def _representations_for(
    profile: DetectionProfile, constant: BigIntegerConstant
) -> tuple[Representation, ...]:
    reps = [Representation.BIG_ENDIAN, Representation.LE64_LIMBS, Representation.LE32_LIMBS]
    if constant.is_modulus:
        reps.append(Representation.DERIVED_MINUS_TWO)
    is_curve_sized = 250 <= constant.value.bit_length() <= 256
    if profile.family in _CURVE_FAMILIES_WITH_RADIX_FORMS and is_curve_sized:
        reps.extend((Representation.RADIX_51, Representation.RADIX_25_5))
    return tuple(reps)


def _find_all(data: bytes, pattern: bytes) -> list[int]:
    if not pattern:
        return []
    offsets: list[int] = []
    start = 0
    while True:
        idx = data.find(pattern, start)
        if idx == -1:
            return offsets
        offsets.append(idx)
        start = idx + 1


@cache
def _pattern_table(
    profiles: tuple[DetectionProfile, ...],
) -> tuple[tuple[bytes, tuple[tuple[str, str, Representation, bool], ...]], ...]:
    """Distinct byte pattern -> every claim it satisfies.

    - Each distinct pattern is searched once: 422 claims collapse to 292
      patterns (limb layouts often equal flat LE), ~31% faster, same output.
    - Built once per profile set, not per file.
    """
    claims: dict[bytes, list[tuple[str, str, Representation, bool]]] = {}
    for profile in profiles:
        modulus = next((c.value for c in profile.big_integer_constants if c.is_modulus), None)
        for constant in profile.big_integer_constants:
            if _byte_length_for(constant.value) < _MIN_FINGERPRINT_BYTES:
                continue
            representations = _representations_for(profile, constant)
            needs_modulus = Representation.MONTGOMERY_LE64 in representations
            variants = materialize(
                constant.value,
                _byte_length_for(constant.value),
                representations,
                modulus=modulus if needs_modulus else None,
            )
            informative = _is_informative(constant.value)
            for rep, pattern in variants.items():
                if not pattern:
                    continue
                claims.setdefault(pattern, []).append(
                    (profile.registry_ref, constant.name, rep, informative)
                )
    return tuple((pattern, tuple(entries)) for pattern, entries in claims.items())


def scan_bignum_constants(
    data: bytes, profiles: tuple[DetectionProfile, ...]
) -> tuple[BignumHit, ...]:
    hits: list[tuple[BignumHit, bool]] = []
    for pattern, claims in _pattern_table(profiles):
        offsets = _find_all(data, pattern)
        if not offsets:
            continue
        for registry_ref, constant_name, rep, informative in claims:
            for offset in offsets:
                hits.append((BignumHit(registry_ref, constant_name, rep, offset), informative))
    # A structured constant (see `_MIN_INFORMATIVE_FRACTION`) stands only beside
    # an informative one for the same identity; alone it is fill, not a curve.
    corroborated = {hit.registry_ref for hit, informative in hits if informative}
    return tuple(
        hit for hit, informative in hits if informative or hit.registry_ref in corroborated
    )
