"""Generates every plausible storage-layout variant of a big-integer
constant from its mathematical value — the reason a naive byte search finds
roughly half of real implementations (handoff doc §7.5): different
libraries store the same field prime with different limb widths, different
limb orderings, in Montgomery form (in which the literal prime never
appears at all), or in a reduced radix specific to one curve family.

Every function here is a pure transform from ``int`` to ``bytes`` — no
hidden state, independently testable against values computed a different
way in the test file (never by calling this module's own functions to
"verify" themselves).
"""

from __future__ import annotations

from enum import Enum


class Representation(Enum):
    BIG_ENDIAN = "big_endian"  # single blob, matches how a spec document prints the value
    LE64_LIMBS = "le64_limbs"  # array of 64-bit little-endian limbs, ascending significance
    LE32_LIMBS = "le32_limbs"  # array of 32-bit little-endian limbs, ascending significance
    MONTGOMERY_LE64 = "montgomery_le64"  # value * R mod modulus, R = 2^(64 * num_limbs)
    DERIVED_MINUS_TWO = "derived_minus_two"  # modulus - 2, for Fermat's little theorem inversion
    RADIX_51 = "radix_51"  # Curve25519-specific: 5 limbs of 51 bits, each stored in a 64-bit word
    RADIX_25_5 = "radix_25_5"  # Curve25519 ref10-specific: 10 limbs alternating 26/25 bits


def to_big_endian(value: int, byte_length: int) -> bytes:
    return value.to_bytes(byte_length, "big")


def to_le_limbs(value: int, limb_bits: int, num_limbs: int) -> bytes:
    limb_bytes = limb_bits // 8
    limb_mask = (1 << limb_bits) - 1
    out = bytearray()
    remaining = value
    for _ in range(num_limbs):
        out += (remaining & limb_mask).to_bytes(limb_bytes, "little")
        remaining >>= limb_bits
    return bytes(out)


def to_montgomery_le64_limbs(value: int, modulus: int, num_limbs: int) -> bytes:
    r = 1 << (64 * num_limbs)
    montgomery_value = (value * r) % modulus
    return to_le_limbs(montgomery_value, 64, num_limbs)


def to_radix_51(value: int) -> bytes:
    """5 limbs of 51 bits (2^255 total), each limb stored as a full 64-bit
    little-endian word with the top 13 bits unused — the representation
    used by Curve25519 "donna"-style and amd64-optimised implementations."""
    mask = (1 << 51) - 1
    limbs = []
    remaining = value
    for _ in range(5):
        limbs.append(remaining & mask)
        remaining >>= 51
    return b"".join(limb.to_bytes(8, "little") for limb in limbs)


def to_radix_25_5(value: int) -> bytes:
    """10 limbs alternating 26/25 bits (5*26 + 5*25 = 255 total), each
    stored as a 32-bit little-endian word — the representation used by the
    original ref10 Curve25519 implementation."""
    bit_widths = (26, 25, 26, 25, 26, 25, 26, 25, 26, 25)
    limbs = []
    remaining = value
    for bits in bit_widths:
        limbs.append(remaining & ((1 << bits) - 1))
        remaining >>= bits
    return b"".join(limb.to_bytes(4, "little") for limb in limbs)


def materialize(
    value: int,
    byte_length: int,
    representations: tuple[Representation, ...],
    modulus: int | None = None,
) -> dict[Representation, bytes]:
    """Computes only the representations asked for — a profile requests the
    subset that's meaningful for its constant (e.g. RADIX_51 only makes
    sense for a Curve25519-family prime), not every representation for
    every constant."""
    num_limbs_64 = (byte_length * 8 + 63) // 64
    num_limbs_32 = (byte_length * 8 + 31) // 32
    result: dict[Representation, bytes] = {}
    for rep in representations:
        if rep is Representation.BIG_ENDIAN:
            result[rep] = to_big_endian(value, byte_length)
        elif rep is Representation.LE64_LIMBS:
            result[rep] = to_le_limbs(value, 64, num_limbs_64)
        elif rep is Representation.LE32_LIMBS:
            result[rep] = to_le_limbs(value, 32, num_limbs_32)
        elif rep is Representation.MONTGOMERY_LE64:
            if modulus is None:
                msg = "MONTGOMERY_LE64 requires a modulus"
                raise ValueError(msg)
            result[rep] = to_montgomery_le64_limbs(value, modulus, num_limbs_64)
        elif rep is Representation.DERIVED_MINUS_TWO:
            result[rep] = to_le_limbs(value - 2, 64, num_limbs_64)
        elif rep is Representation.RADIX_51:
            result[rep] = to_radix_51(value)
        elif rep is Representation.RADIX_25_5:
            result[rep] = to_radix_25_5(value)
    return result
