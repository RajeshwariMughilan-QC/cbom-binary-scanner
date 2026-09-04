"""N3b — the limb-aware bignum scanner (architecture doc §7, Tier N3b).

Scans raw bytes for every materialized representation of every profile's
big-integer constants — YARA (N3) handles the cheap exact-byte-table cases
(AES S-box, SHA-256 constants); this is "the rest": asymmetric/curve
constants whose storage layout varies by implementation.

**A real-world nuance worth stating plainly, found while testing this
against the Phase 0 corpus:** ``LE64_LIMBS`` and ``LE32_LIMBS`` reduce to
the *same bytes* as a flat little-endian encoding whenever the value's byte
length already divides evenly into both limb widths (confirmed: Curve25519's
prime hits both representations at the identical offset in
``corpus/build/libsodium/gcc-O2/libsodium.a``). They only diverge from a
flat encoding — and from each other — when an implementation stores the
value in an *over-allocated* limb count (e.g. a 255-bit prime in five
64-bit limbs, with the top limb padded), which real multi-precision
libraries do for alignment/register-count reasons. This scanner tries the
tightly-packed size by default (see ``_byte_length_for``); scanning
additional over-allocated sizes is a real extension, not implemented in
this pass.
"""

from __future__ import annotations

from dataclasses import dataclass

from cbom_binary_scanner._internal.x1.materializer import Representation, materialize
from cbom_binary_scanner._internal.x1.schema import BigIntegerConstant, DetectionProfile

_CURVE_FAMILIES_WITH_RADIX_FORMS = frozenset({"montgomery-curve", "twisted-edwards-curve"})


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


def scan_bignum_constants(
    data: bytes, profiles: tuple[DetectionProfile, ...]
) -> tuple[BignumHit, ...]:
    hits: list[BignumHit] = []
    for profile in profiles:
        modulus = next((c.value for c in profile.big_integer_constants if c.is_modulus), None)
        for constant in profile.big_integer_constants:
            byte_length = _byte_length_for(constant.value)
            representations = _representations_for(profile, constant)
            needs_modulus = Representation.MONTGOMERY_LE64 in representations
            variants = materialize(
                constant.value,
                byte_length,
                representations,
                modulus=modulus if needs_modulus else None,
            )
            for rep, pattern in variants.items():
                for offset in _find_all(data, pattern):
                    hits.append(BignumHit(profile.registry_ref, constant.name, rep, offset))
    return tuple(hits)
