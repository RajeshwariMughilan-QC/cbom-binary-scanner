"""Every representation is checked by reconstructing the original value
from the produced bytes via an independently-written recombination routine
(not by calling materializer.py's own functions), or against a value
computed a different way — never a tautological "does it equal itself" check.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.x1.materializer import (
    Representation,
    materialize,
    to_big_endian,
    to_le_limbs,
    to_montgomery_le64_limbs,
    to_radix_25_5,
    to_radix_51,
)

CURVE25519_PRIME = 2**255 - 19


def test_big_endian_matches_direct_int_conversion() -> None:
    value = 0x0102030405
    assert to_big_endian(value, 8) == b"\x00\x00\x00\x01\x02\x03\x04\x05"


def test_le_limbs_round_trips_via_independent_recombination() -> None:
    value = 0x0000000000000002_0000000000000001  # limb0=1, limb1=2 conceptually
    encoded = to_le_limbs(value, 64, 2)
    # Recombine independently: split the byte string into 8-byte chunks,
    # interpret each little-endian, weight by limb position.
    reconstructed = sum(
        int.from_bytes(encoded[i * 8 : i * 8 + 8], "little") << (64 * i) for i in range(2)
    )
    assert reconstructed == value


def test_le_limbs_of_curve25519_prime_round_trips() -> None:
    num_limbs = (255 + 63) // 64 + 1  # generous limb count, matches materialize()'s sizing style
    encoded = to_le_limbs(CURVE25519_PRIME, 64, num_limbs)
    reconstructed = sum(
        int.from_bytes(encoded[i * 8 : i * 8 + 8], "little") << (64 * i) for i in range(num_limbs)
    )
    assert reconstructed == CURVE25519_PRIME


def test_montgomery_form_recovers_original_value_after_dividing_out_r() -> None:
    modulus = 17
    value = 5
    num_limbs = 1
    encoded = to_montgomery_le64_limbs(value, modulus, num_limbs)
    montgomery_value = int.from_bytes(encoded, "little")
    r = 1 << 64
    r_inverse = pow(r, -1, modulus)
    recovered = (montgomery_value * r_inverse) % modulus
    assert recovered == value % modulus


def test_montgomery_form_of_the_modulus_itself_is_never_the_literal_modulus() -> None:
    """The whole point of Montgomery form (handoff doc §7.5): the literal
    prime never appears in memory. A materializer that just re-emitted the
    plain value would defeat the purpose."""
    modulus = CURVE25519_PRIME
    encoded = to_montgomery_le64_limbs(modulus, modulus, num_limbs=4)
    assert encoded != to_le_limbs(modulus, 64, 4)


def test_radix_51_round_trips_via_independent_recombination() -> None:
    encoded = to_radix_51(CURVE25519_PRIME)
    assert len(encoded) == 5 * 8
    limbs = [int.from_bytes(encoded[i * 8 : i * 8 + 8], "little") for i in range(5)]
    assert all(limb < (1 << 51) for limb in limbs)  # top 13 bits of each word genuinely unused
    reconstructed = sum(limb << (51 * i) for i, limb in enumerate(limbs))
    assert reconstructed == CURVE25519_PRIME


def test_radix_25_5_round_trips_via_independent_recombination() -> None:
    encoded = to_radix_25_5(CURVE25519_PRIME)
    assert len(encoded) == 10 * 4
    bit_widths = (26, 25, 26, 25, 26, 25, 26, 25, 26, 25)
    limbs = [int.from_bytes(encoded[i * 4 : i * 4 + 4], "little") for i in range(10)]
    for limb, bits in zip(limbs, bit_widths, strict=True):
        assert limb < (1 << bits)
    reconstructed = 0
    shift = 0
    for limb, bits in zip(limbs, bit_widths, strict=True):
        reconstructed |= limb << shift
        shift += bits
    assert reconstructed == CURVE25519_PRIME


def test_materialize_only_computes_requested_representations() -> None:
    result = materialize(
        CURVE25519_PRIME,
        byte_length=32,
        representations=(Representation.BIG_ENDIAN, Representation.RADIX_51),
    )
    assert set(result.keys()) == {Representation.BIG_ENDIAN, Representation.RADIX_51}


def test_materialize_montgomery_without_modulus_raises() -> None:
    import pytest

    with pytest.raises(ValueError, match="requires a modulus"):
        materialize(
            CURVE25519_PRIME, byte_length=32, representations=(Representation.MONTGOMERY_LE64,)
        )


def test_materialize_derived_minus_two_is_exactly_two_less() -> None:
    result = materialize(
        CURVE25519_PRIME, byte_length=32, representations=(Representation.DERIVED_MINUS_TWO,)
    )
    encoded = result[Representation.DERIVED_MINUS_TWO]
    reconstructed = int.from_bytes(encoded, "little")
    assert reconstructed == CURVE25519_PRIME - 2
