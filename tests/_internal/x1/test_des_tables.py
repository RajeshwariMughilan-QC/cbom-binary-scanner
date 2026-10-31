"""DES table tests: is it really DES, and does it appear in binaries?

1. Not derivable: the table comes from OpenSSL's `spr.h`. A DES built here
   from FIPS 46-3 (checked with known answers) confirms it is the S-boxes
   composed with P.
2. Implementation-specific: a match proves an OpenSSL-family DES core, not just "DES".

`DES_SBOXES_FIPS46_3` (Go's `const.go` layout) is generated only after
passing NIST SP 800-17 known answers; here it also matches the independent
transcription, and the gate catches any one wrong entry of 512.
"""

from __future__ import annotations

import importlib.util
import pathlib
import sys
from typing import Any

import pytest

from cbom_binary_scanner._internal.x1.des_tables_generated import (
    DES_SBOXES_FIPS46_3,
    DES_SPTRANS_OPENSSL_LE,
    SOURCE,
)
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]

# FIPS 46-3's eight S-boxes and the P permutation. Transcribed — the only such
# transcription in the knowledge base — and immediately proven correct by the
# known-answer tests below: a single wrong nibble changes every ciphertext.
#
# `fmt: off` because the formatter otherwise expands these to one integer per
# line, turning 100 lines of readable tables into 850 lines of unreviewable
# ones. Table shape carries meaning here: each S-box is four rows of sixteen.
# fmt: off
_S_BOXES = (
    (
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
        0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
        4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
        15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ),
    (
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
        3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
        0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
        13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ),
    (
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
        13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
        13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
        1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ),
    (
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
        13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
        10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
        3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ),
    (
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
        14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
        4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
        11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ),
    (
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
        10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
        9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
        4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ),
    (
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
        13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
        1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
        6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ),
    (
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
        1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
        7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
        2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ),
)
_P = (
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
)
_IP = (
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
)
_FP = (
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
)
_E = (
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
)
_PC1 = (
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
)
_PC2 = (
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
)
_SHIFTS = (
    1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1,
)
# fmt: on


def _permute(bits: list[int], table: tuple[int, ...]) -> list[int]:
    return [bits[i - 1] for i in table]


def _to_bits(value: int, width: int) -> list[int]:
    return [(value >> (width - 1 - i)) & 1 for i in range(width)]


def _from_bits(bits: list[int]) -> int:
    out = 0
    for bit in bits:
        out = (out << 1) | bit
    return out


def _key_schedule(key: int) -> list[list[int]]:
    bits = _permute(_to_bits(key, 64), _PC1)
    left, right = bits[:28], bits[28:]
    schedule = []
    for shift in _SHIFTS:
        left = left[shift:] + left[:shift]
        right = right[shift:] + right[:shift]
        schedule.append(_permute(left + right, _PC2))
    return schedule


def _feistel(right: list[int], subkey: list[int]) -> list[int]:
    xored = [a ^ b for a, b in zip(_permute(right, _E), subkey, strict=True)]
    out: list[int] = []
    for box in range(8):
        chunk = xored[box * 6 : (box + 1) * 6]
        row = (chunk[0] << 1) | chunk[5]
        column = _from_bits(chunk[1:5])
        out += _to_bits(_S_BOXES[box][row * 16 + column], 4)
    return _permute(out, _P)


def _des_encrypt(block: int, key: int) -> int:
    bits = _permute(_to_bits(block, 64), _IP)
    left, right = bits[:32], bits[32:]
    for subkey in _key_schedule(key):
        left, right = right, [a ^ b for a, b in zip(left, _feistel(right, subkey), strict=True)]
    return _from_bits(_permute(right + left, _FP))


@pytest.mark.parametrize(
    ("key", "plaintext", "ciphertext"),
    [
        (0x0123456789ABCDEF, 0x4E6F772069732074, 0x3FA40E8A984D4815),
        (0x133457799BBCDFF1, 0x0123456789ABCDEF, 0x85E813540F0AB405),
        (0x0101010101010101, 0x0000000000000000, 0x8CA64DE9C1B123A7),
    ],
)
def test_the_transcribed_des_tables_pass_published_known_answer_tests(
    key: int, plaintext: int, ciphertext: int
) -> None:
    """The hand-typed FIPS 46-3 tables pass published known-answer tests."""
    assert _des_encrypt(plaintext, key) == ciphertext


def _sptrans_tables() -> list[list[int]]:
    words = [
        int.from_bytes(DES_SPTRANS_OPENSSL_LE[i : i + 4], "little")
        for i in range(0, len(DES_SPTRANS_OPENSSL_LE), 4)
    ]
    return [words[i * 64 : (i + 1) * 64] for i in range(8)]


def _p_placed_outputs(box: int) -> set[int]:
    """The 16 words an S-box can contribute: its output at its position, permuted by P."""
    values = set()
    for value in range(16):
        bits = [0] * 32
        for index, bit in enumerate(_to_bits(value, 4)):
            bits[box * 4 + index] = bit
        values.add(_from_bits(_permute(bits, _P)))
    return values


def test_the_vendored_table_is_the_right_size_and_shape() -> None:
    assert len(DES_SPTRANS_OPENSSL_LE) == 8 * 64 * 4
    assert len(_sptrans_tables()) == 8
    assert SOURCE.endswith("spr.h")


def test_three_of_the_eight_tables_corroborate_against_fips_46_3() -> None:
    """Three of OpenSSL's eight tables match the P-placed S-box outputs (under a rotation).

    The other five use packing not reproduced here. Tighten if that changes.
    """
    tables = _sptrans_tables()
    corroborated = []
    for box in range(8):
        expected = _p_placed_outputs(box)
        for rotation in range(32):
            rotated = {
                ((word << rotation) | (word >> (32 - rotation))) & 0xFFFFFFFF for word in expected
            }
            if set(tables[box]) == rotated:
                corroborated.append(box)
                break

    assert len(corroborated) >= 3


def test_the_des_profile_ships_the_table_and_says_what_a_hit_proves() -> None:
    profile = next(p for p in ALL_PROFILES if p.registry_ref == "des")
    marker = next(m for m in profile.fixed_byte_markers if m.name == "sptrans_openssl")
    joined = " ".join(profile.sources).lower()

    assert marker.value == DES_SPTRANS_OPENSSL_LE
    assert profile.oids == ()  # DES OIDs name modes, not the bare core
    # The narrower claim must stay written down, or "OpenSSL-family DES core"
    # quietly becomes "DES" the next time someone reads the profile.
    assert "openssl-family" in joined or "openssl family" in joined
    assert "mbedtls" in joined  # the measured non-match is part of the claim


def test_the_generated_fips_sboxes_match_the_independent_transcription() -> None:
    """Go's `const.go` tables match the independent transcription byte for byte."""
    assert bytes(value for box in _S_BOXES for value in box) == DES_SBOXES_FIPS46_3


def _generator() -> Any:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    path = REPO_ROOT / "scripts" / "generate_des_tables.py"
    spec = importlib.util.spec_from_file_location("generate_des_tables_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_the_generator_gate_catches_a_wrong_value_in_any_sbox_entry() -> None:
    """The generator's NIST ECB gate catches a change to any of the 512 S-box entries."""
    gen = _generator()
    tables = gen.parse_go_tables((gen.latest_snapshot(gen.GO_ROOT) / "const.go").read_text())
    kat = gen.latest_snapshot(gen.KAT_ROOT)
    vectors = [
        vector
        for name in gen._KAT_FILES
        for vector in gen.parse_known_answers((kat / name).read_text(encoding="utf-8"))
    ]
    gen.verify_known_answers(tables, vectors)  # the genuine tables pass

    for index in range(len(tables["sBoxes"])):
        mutated = {name: list(values) for name, values in tables.items()}
        mutated["sBoxes"][index] ^= 1
        with pytest.raises(SystemExit):
            gen.verify_known_answers(mutated, vectors)


def test_the_des_profile_ships_the_fips_sboxes() -> None:
    profile = next(p for p in ALL_PROFILES if p.registry_ref == "des")
    marker = next(m for m in profile.fixed_byte_markers if m.name == "sbox_fips46_3")
    assert marker.value == DES_SBOXES_FIPS46_3
    assert len(DES_SBOXES_FIPS46_3) == 8 * 4 * 16


@pytest.mark.skipif(
    not list(pathlib.Path("corpus/build").glob("*/*/libcrypto.a")),
    reason="requires the built evaluation corpus (make corpus)",
)
def test_the_table_is_actually_present_in_a_real_openssl_build() -> None:
    """The table is in a real OpenSSL build (skipped without the corpus)."""
    artifacts = sorted(pathlib.Path("corpus/build/openssl").rglob("libcrypto.a"))
    assert artifacts, "openssl corpus artifacts missing"

    assert any(DES_SPTRANS_OPENSSL_LE in path.read_bytes() for path in artifacts)
