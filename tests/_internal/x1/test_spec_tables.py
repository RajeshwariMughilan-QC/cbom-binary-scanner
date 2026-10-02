"""Known-answer proof for every table in `spec_tables_generated` (docs/research/0007).

A table is only as good as the algorithm it reproduces. Each test here runs the
real algorithm, with the table under test, through a reference implementation
written from the specification (`reference_ciphers.py`) and requires the
published or library-computed answer:

* RC2, Camellia, SM3, RIPEMD-160, BLAKE2b: an independent library
  (Cryptodome, `cryptography`, `hashlib`);
* SEED, ARIA, Whirlpool, GOST 28147-89, Streebog, Kuznyechik: the vectors
  printed in the vendored RFCs / the official Whirlpool test set.

The vectors are read out of the vendored RFC text rather than retyped.
"""

from __future__ import annotations

import hashlib
import random
import re
import struct
from pathlib import Path

import pytest

from cbom_binary_scanner._internal.x1 import spec_derivations as sd
from cbom_binary_scanner._internal.x1 import spec_tables_generated as t
from cbom_binary_scanner._internal.x1.derivations import (
    compute_aes_sbox,
    compute_sha256_initial_hash,
    compute_sha512_initial_hash,
)
from tests._internal.x1 import reference_ciphers as ref

_VENDOR = Path(__file__).resolve().parents[3] / "vendor" / "ietf-cipher-specs"


def _rfc(name: str) -> str:
    snapshot = sorted(p for p in _VENDOR.iterdir() if p.is_dir())[-1]
    return (snapshot / name).read_text(encoding="utf-8")


def _words(blob: bytes, width: int) -> tuple[int, ...]:
    return ref.words_from_be(blob, width)


# ---------------------------------------------------------------------------
# structure checks
# ---------------------------------------------------------------------------


def test_byte_tables_are_permutations() -> None:
    for name in (
        "RC2_PITABLE",
        "SEED_S0",
        "SEED_S1",
        "ARIA_SB1",
        "ARIA_SB2",
        "ARIA_SB3",
        "ARIA_SB4",
        "CAMELLIA_SBOX1",
        "CAMELLIA_SBOX2",
        "CAMELLIA_SBOX3",
        "CAMELLIA_SBOX4",
        "WHIRLPOOL_SBOX",
        "STREEBOG_PI",
        "KUZNYECHIK_PI",
        "KUZNYECHIK_PI_INV",
    ):
        assert sd.is_permutation(getattr(t, name)), name


def test_aria_sb1_is_the_aes_sbox_so_it_is_no_aria_evidence() -> None:
    assert compute_aes_sbox() == t.ARIA_SB1


def test_streebog_and_kuznyechik_share_one_sbox() -> None:
    assert t.STREEBOG_PI == t.KUZNYECHIK_PI
    assert sd.invert_permutation(t.KUZNYECHIK_PI) == t.KUZNYECHIK_PI_INV


def test_blake2_iv_is_the_sha2_iv() -> None:
    # The reason BLAKE2 was reported as SHA-2: RFC 7693 §2.6 says so, and this
    # repository already derives SHA-2's IV from the square roots of the primes.
    assert "same as SHA-512 IV" in _rfc("rfc7693.txt").replace("\n   ", " ")
    assert len(compute_sha512_initial_hash()) == 64
    assert len(compute_sha256_initial_hash()) == 32


# ---------------------------------------------------------------------------
# RC2
# ---------------------------------------------------------------------------


def test_rc2_matches_rfc_2268_vectors() -> None:
    text = _rfc("rfc2268.txt")
    pattern = re.compile(
        r"Key length \(bytes\) = (\d+)\s+Effective key length \(bits\) = (\d+)\s+"
        r"Key = ([0-9a-f ]+)\n\s+Plaintext = ([0-9a-f ]+)\n\s+Ciphertext = ([0-9a-f ]+)\n"
    )
    vectors = pattern.findall(text)
    assert len(vectors) >= 5
    for _length, effective, key, plaintext, ciphertext in vectors:
        out = ref.rc2_encrypt(
            bytes.fromhex(key.replace(" ", "")),
            bytes.fromhex(plaintext.replace(" ", "")),
            t.RC2_PITABLE,
            int(effective),
        )
        assert out == bytes.fromhex(ciphertext.replace(" ", ""))


def test_rc2_matches_cryptodome_over_random_keys() -> None:
    arc2 = pytest.importorskip("Cryptodome.Cipher.ARC2")
    rng = random.Random(2268)  # noqa: S311 - reproducible test data
    for _ in range(40):
        length = rng.randint(5, 16)
        effective = rng.choice((40, 64, 128, 8 * length))
        key = bytes(rng.randrange(256) for _ in range(length))
        block = bytes(rng.randrange(256) for _ in range(8))
        expected = arc2.new(key, arc2.MODE_ECB, effective_keylen=effective).encrypt(block)
        assert ref.rc2_encrypt(key, block, t.RC2_PITABLE, effective) == expected


# ---------------------------------------------------------------------------
# SEED
# ---------------------------------------------------------------------------


def test_seed_matches_rfc_4269_vectors() -> None:
    text = _rfc("rfc4269.txt")
    vectors = re.findall(
        r"Key\s+: ([0-9A-F ]+)\n\s+Plaintext\s+: ([0-9A-F ]+)\n\s+Ciphertext\s*: ([0-9A-F ]+)\n",
        text,
    )
    assert len(vectors) >= 4
    ss = tuple(_words(getattr(t, f"SEED_SS{n}_BE"), 4) for n in range(4))
    kc = _words(t.SEED_KC_BE, 4)
    for key, plaintext, ciphertext in vectors:
        out = ref.seed_encrypt(
            bytes.fromhex(key.replace(" ", "")),
            bytes.fromhex(plaintext.replace(" ", "")),
            ss,
            kc,
        )
        assert out == bytes.fromhex(ciphertext.replace(" ", ""))


# ---------------------------------------------------------------------------
# ARIA
# ---------------------------------------------------------------------------


def test_aria128_matches_rfc_5794_example() -> None:
    text = _rfc("rfc5794.txt")
    diffusion = [
        [int(j) for j in re.findall(r"x(\d+)", row)]
        for row in re.findall(r"^\s+y\d+\s*= ([x0-9 ^]+)[,.]$", text, re.MULTILINE)
    ]
    assert len(diffusion) == 16 and all(len(r) == 7 for r in diffusion)
    constants = [int(c, 16) for c in re.findall(r"C[123] =  0x([0-9a-f]{32})", text)]
    assert len(constants) == 3
    key, plain, cipher = re.search(
        r"A\.1\.  128-Bit Key\s+- Key\s+: ([0-9a-f]+)\s+- Plaintext : ([0-9a-f]+)\s+- Ciphertext: ([0-9a-f]+)",  # noqa: E501
        text,
    ).groups()  # type: ignore[union-attr]
    out = ref.aria128_encrypt(
        bytes.fromhex(key),
        bytes.fromhex(plain),
        (t.ARIA_SB1, t.ARIA_SB2, t.ARIA_SB3, t.ARIA_SB4),
        diffusion,
        constants,
    )
    assert out == bytes.fromhex(cipher)


# ---------------------------------------------------------------------------
# Camellia
# ---------------------------------------------------------------------------


def test_camellia128_matches_cryptography_and_rfc_3713() -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.decrepit.ciphers import algorithms as decrepit
    from cryptography.hazmat.primitives.ciphers import Cipher, modes

    sigma = _words(t.CAMELLIA_SIGMA_BE, 8)
    boxes = (t.CAMELLIA_SBOX1, t.CAMELLIA_SBOX2, t.CAMELLIA_SBOX3, t.CAMELLIA_SBOX4)
    rfc_key = bytes.fromhex("0123456789abcdeffedcba9876543210")
    assert ref.camellia128_encrypt(rfc_key, rfc_key, boxes, sigma) == bytes.fromhex(
        "67673138549669730857065648eabe43"
    )
    rng = random.Random(3713)  # noqa: S311
    for _ in range(20):
        key = bytes(rng.randrange(256) for _ in range(16))
        block = bytes(rng.randrange(256) for _ in range(16))
        enc = Cipher(decrepit.Camellia(key), modes.ECB()).encryptor()  # noqa: S305 - single-block KAT
        assert ref.camellia128_encrypt(key, block, boxes, sigma) == enc.update(block)


def test_camellia_lane_tables_follow_the_rfc_p_function() -> None:
    """The 32-bit tables an implementation precomputes are the columns of the
    F-function's P matrix: derive them from the RFC's own y1..y4 equations."""
    text = _rfc("rfc3713.txt")
    equations = re.findall(r"y([1-4]) = ((?:t\d(?: \^ )?)+);", text)
    assert len(equations) == 4
    uses = {int(n): {int(i) for i in re.findall(r"t(\d)", eq)} for n, eq in equations}
    # Input t_n goes through SBOX_n (n = 1..4) and feeds the outputs listed in y1..y4;
    # a table's name gives, lane by lane (y1 first), the S-box used or 0 if unused.
    for sbox_number, name in ((1, "1110"), (4, "4404"), (2, "0222"), (3, "3033")):
        lanes = [sbox_number in uses[y] for y in (1, 2, 3, 4)]
        assert [digit != "0" for digit in name] == lanes, (sbox_number, name)
        assert set(name) - {"0"} == {str(sbox_number)}
    lane = sd.camellia_lane_tables(
        t.CAMELLIA_SBOX1, t.CAMELLIA_SBOX2, t.CAMELLIA_SBOX3, t.CAMELLIA_SBOX4
    )
    for table, name in zip(lane, ("1110", "4404", "0222", "3033"), strict=True):
        assert sd.pack(table, 4, "big") == getattr(t, f"CAMELLIA_LANE_{name}_BE")


# ---------------------------------------------------------------------------
# hashes with a library oracle
# ---------------------------------------------------------------------------

_MESSAGES = (b"", b"abc", b"a" * 55, b"a" * 56, b"a" * 64, bytes(range(256)) * 3)


def test_sm3_matches_hashlib() -> None:
    for message in _MESSAGES:
        out = ref.sm3_digest(message, t.SM3_IV, t.SM3_T)
        assert out == hashlib.new("sm3", message).digest()


def test_ripemd160_matches_hashlib_with_derived_constants() -> None:
    hashlib.new("ripemd160")  # skips loudly on a build without it
    left, right = t.RIPEMD160_K_LEFT, t.RIPEMD160_K_RIGHT
    assert (left, right) == sd.ripemd160_round_constants()
    for message in _MESSAGES:
        assert (
            ref.ripemd160_digest(message, left, right) == hashlib.new("ripemd160", message).digest()
        )


def test_blake2b_matches_hashlib_with_sigma_from_rfc_7693() -> None:
    sha512_iv = compute_sha512_initial_hash()  # stored little-endian, as a binary holds it
    iv = tuple(int.from_bytes(sha512_iv[i : i + 8], "little") for i in range(0, 64, 8))
    for message in _MESSAGES:
        assert ref.blake2b_digest(message, t.BLAKE2_SIGMA, iv) == hashlib.blake2b(message).digest()


# ---------------------------------------------------------------------------
# Whirlpool: official ISO test vectors, plus an OpenSSL-generated set
# ---------------------------------------------------------------------------

_WHIRLPOOL_VECTORS = Path(__file__).with_name("whirlpool_vectors.txt")


def test_whirlpool_matches_iso_and_openssl_vectors() -> None:
    c0 = _words(t.WHIRLPOOL_C0_BE, 8)
    rc = _words(t.WHIRLPOOL_RC_BE, 8)
    lines = [ln for ln in _WHIRLPOOL_VECTORS.read_text().splitlines() if ln and ln[0] != "#"]
    assert len(lines) >= 8
    for line in lines:
        message_hex, digest_hex = line.split()
        message = bytes.fromhex(message_hex) if message_hex != "-" else b""
        assert ref.whirlpool_digest(message, c0, rc).hex() == digest_hex


# ---------------------------------------------------------------------------
# GOST 28147-89 and Magma
# ---------------------------------------------------------------------------


def _hex_words(text: str) -> bytes:
    return bytes.fromhex(re.sub(r"\s+", "", text))


def test_gost_digest_test_paramset_equals_the_table_printed_in_rfc_5831() -> None:
    text = _rfc("rfc5831.txt")
    start = text.index("7.1.  Usage of the Algorithm GOST 28147-89")
    rows = re.findall(r"^\s+(\d+)   ((?:[0-9A-F] ){7}[0-9A-F])\s*$", text[start:], re.MULTILINE)[
        :16
    ]
    assert len(rows) == 16
    # Columns are printed pi[8] .. pi[1]; box index k = 0 is pi[1], the last column.
    printed = [[int(v, 16) for v in cols.split()] for _row, cols in rows]
    boxes = bytes(printed[x][7 - k] for k in range(8) for x in range(16))
    assert boxes == t.GOST3411_94_TEST


def test_gost28147_paramsets_match_gost_engine_vectors() -> None:
    """Every RFC 4357 cipher parameter set against an independent implementation
    (gost-engine under OpenSSL; provenance in the vector file's header)."""
    vectors = Path(__file__).with_name("gost28147_vectors.txt")
    lines = [ln for ln in vectors.read_text().splitlines() if ln and ln[0] != "#"]
    assert len(lines) >= 20
    seen = set()
    for line in lines:
        name, key_hex, plain_hex, cipher_hex = line.split()
        seen.add(name)
        keys = list(struct.unpack("<8I", bytes.fromhex(key_hex)))
        n1, n2 = struct.unpack("<2I", bytes.fromhex(plain_hex))
        out = ref.gost_feistel(keys, n1, n2, getattr(t, f"GOST28147_{name}"))
        assert struct.pack("<2I", *out).hex() == cipher_hex, name
    assert seen == {"TEST", "CRYPTOPRO_A", "CRYPTOPRO_B", "CRYPTOPRO_C", "CRYPTOPRO_D"}


def test_gost_tc26_paramset_matches_magma_vector_from_rfc_8891() -> None:
    text = _rfc("rfc8891.txt")
    key = bytes.fromhex(re.search(r"K = ([0-9a-f]{64}),", text).group(1))  # type: ignore[union-attr]
    plain = re.search(r"a = ([0-9a-f]{16}),", text).group(1)  # type: ignore[union-attr]
    cipher = re.search(r"b = G\^\*\[K_32\].* = ([0-9a-f]{16})\.", text).group(1)  # type: ignore[union-attr]
    keys = [int.from_bytes(key[4 * i : 4 * i + 4], "big") for i in range(8)]
    a1, a0 = int(plain[:8], 16), int(plain[8:], 16)
    # Magma's G[k](a1, a0) = (a0, g[k](a0) ^ a1): N1 starts as a0, N2 as a1.
    n1, n2 = ref.gost_feistel(keys, a0, a1, t.GOST28147_TC26_Z)
    assert f"{n2:08x}{n1:08x}" == cipher


@pytest.mark.parametrize(
    "name",
    [
        "GOST3411_94_TEST",
        "GOST3411_94_CRYPTOPRO",
        "GOST28147_TEST",
        "GOST28147_CRYPTOPRO_A",
        "GOST28147_CRYPTOPRO_B",
        "GOST28147_CRYPTOPRO_C",
        "GOST28147_CRYPTOPRO_D",
        "GOST28147_TC26_Z",
    ],
)
def test_gost_paramsets_are_sets_of_eight_permutations(name: str) -> None:
    table: bytes = getattr(t, name)
    assert len(table) == 128
    for k in range(8):
        assert sorted(table[k * 16 : k * 16 + 16]) == list(range(16))


# ---------------------------------------------------------------------------
# Streebog and Kuznyechik: vectors printed in RFC 6986 / RFC 7801
# ---------------------------------------------------------------------------


def _hash_vectors_6986() -> list[tuple[bytes, int, str]]:
    text = _rfc("rfc6986.txt")
    out = []
    for name, message, bits in (
        ("M1", b"012345678901234567890123456789012345678901234567890123456789012", 512),
        ("M1", b"012345678901234567890123456789012345678901234567890123456789012", 256),
    ):
        section = text.split(f"H({name}) = ")
        # the 512-bit example comes first in the RFC, the 256-bit one second
        raw = section[1 if bits == 512 else 2]
        digest = re.match(r"((?:[0-9a-f]+\s+)+)", raw).group(1)  # type: ignore[union-attr]
        out.append((message, bits, re.sub(r"\s+", "", digest)))
    return out


def test_streebog_matches_rfc_6986_examples() -> None:
    a_rows = _words(t.STREEBOG_A_BE, 8)
    c_consts = [int.from_bytes(t.STREEBOG_C[64 * i : 64 * i + 64], "big") for i in range(12)]
    for message, bits, digest_hex in _hash_vectors_6986():
        out = ref.streebog_digest(message, t.STREEBOG_PI, t.STREEBOG_TAU, a_rows, c_consts, bits)
        assert out.hex() == digest_hex[: bits // 4], bits


def test_kuznyechik_matches_rfc_7801_example() -> None:
    text = _rfc("rfc7801.txt")
    section = text[text.index("5.5.  Test Encryption") :]
    plain = re.search(r"\n   a = ([0-9a-f]{32}),", section).group(1)  # type: ignore[union-attr]
    cipher = re.search(r"b = X\[K_10\]LSX.* = ([0-9a-f]{32})\.", section).group(1)  # type: ignore[union-attr]
    key = "".join(re.search(rf"K_{n} = ([0-9a-f]{{32}})", text).group(1) for n in (1, 2))  # type: ignore[union-attr]
    out = ref.kuznyechik_encrypt(
        bytes.fromhex(key), bytes.fromhex(plain), t.KUZNYECHIK_PI, t.KUZNYECHIK_LINEAR
    )
    assert out.hex() == cipher


# ---------------------------------------------------------------------------
# Salsa20 / ChaCha constants (shared by both families)
# ---------------------------------------------------------------------------


def test_sigma_and_tau_drive_salsa20_and_chacha20() -> None:
    salsa = pytest.importorskip("Cryptodome.Cipher.Salsa20")
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

    rng = random.Random(8439)  # noqa: S311
    for key_len, constants in ((32, sd.SALSA_CHACHA_SIGMA), (16, sd.SALSA_CHACHA_TAU)):
        key = bytes(rng.randrange(256) for _ in range(key_len))
        nonce = bytes(rng.randrange(256) for _ in range(8))
        expected = salsa.new(key, nonce).encrypt(bytes(64))
        assert ref.salsa20_block(key, nonce, 0, constants) == expected
    key = bytes(rng.randrange(256) for _ in range(32))
    nonce12 = bytes(rng.randrange(256) for _ in range(12))
    ietf = Cipher(algorithms.ChaCha20(key, (1).to_bytes(4, "little") + nonce12), mode=None)
    assert ref.chacha20_block(key, 1, nonce12, sd.SALSA_CHACHA_SIGMA) == ietf.encryptor().update(
        bytes(64)
    )
