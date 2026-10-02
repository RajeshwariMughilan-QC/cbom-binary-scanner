"""Phase 3 gate: the legacy/weak-algorithm constants are derived correctly
*and* actually drive the algorithms they are named after.

The plan's rule for constants we author ourselves is spec + independent
recomputation + behavioural check, and the third one is the point of this
file. Rederiving a table proves only internal consistency — it cannot catch
attaching SHA-512's IV to the wrong parameter set, or an off-by-one in a
round-constant index that still produces plausible-looking bytes. So each
constant here is fed into a complete implementation of its algorithm, whose
output is compared against `hashlib`: an independent implementation, written
by other people, shipped with Python.

A single wrong byte anywhere in these tables changes the digest, so these
tests fail loudly rather than subtly.
"""

from __future__ import annotations

import hashlib

import pytest

from cbom_binary_scanner._internal.x1.derivations import (
    compute_aes_sbox,
    compute_keccak_round_constants,
    compute_md5_t_table,
)
from cbom_binary_scanner._internal.x1.profiles import ALL_PROFILES

_MASK32 = 0xFFFFFFFF
_MASK64 = 0xFFFFFFFFFFFFFFFF

_MD5_SHIFTS = (
    (7, 12, 17, 22),
    (5, 9, 14, 20),
    (4, 11, 16, 23),
    (6, 10, 15, 21),
)


def _md5_from_table(message: bytes, table: list[int]) -> str:
    """A complete MD5 (RFC 1321 §3.4) whose only constants are the ones under
    test. Everything else — padding, the round functions, the shift amounts —
    is structural and defined by the RFC."""
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    padded = bytearray(message)
    padded.append(0x80)
    while len(padded) % 64 != 56:
        padded.append(0)
    padded += (len(message) * 8 & _MASK64).to_bytes(8, "little")

    for offset in range(0, len(padded), 64):
        block = padded[offset : offset + 64]
        words = [int.from_bytes(block[i : i + 4], "little") for i in range(0, 64, 4)]
        a, b, c, d = state
        for i in range(64):
            if i < 16:
                f, g = (b & c) | (~b & d), i
            elif i < 32:
                f, g = (d & b) | (~d & c), (5 * i + 1) % 16
            elif i < 48:
                f, g = b ^ c ^ d, (3 * i + 5) % 16
            else:
                f, g = c ^ (b | ~d), (7 * i) % 16
            rotate = _MD5_SHIFTS[i // 16][i % 4]
            temp = (a + (f & _MASK32) + table[i] + words[g]) & _MASK32
            a, d, c = d, c, b
            b = (b + (((temp << rotate) | (temp >> (32 - rotate))) & _MASK32)) & _MASK32
        state = [(x + y) & _MASK32 for x, y in zip(state, (a, b, c, d), strict=True)]

    return b"".join(word.to_bytes(4, "little") for word in state).hex()


_KECCAK_ROTATIONS = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def _keccak_f1600(lanes: list[list[int]], round_constants: list[int]) -> None:
    """Keccak-f[1600] (FIPS 202 §3.3) operating in place. Only the round
    constants come from the profile; theta/rho/pi/chi are structural."""
    for rc in round_constants:
        parity = [
            lanes[x][0] ^ lanes[x][1] ^ lanes[x][2] ^ lanes[x][3] ^ lanes[x][4] for x in range(5)
        ]
        for x in range(5):
            d = parity[(x - 1) % 5] ^ _rotate64(parity[(x + 1) % 5], 1)
            for y in range(5):
                lanes[x][y] ^= d

        rotated = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                rotated[y][(2 * x + 3 * y) % 5] = _rotate64(lanes[x][y], _KECCAK_ROTATIONS[x][y])

        for x in range(5):
            for y in range(5):
                lanes[x][y] = rotated[x][y] ^ (
                    (~rotated[(x + 1) % 5][y] & _MASK64) & rotated[(x + 2) % 5][y]
                )

        lanes[0][0] ^= rc


def _rotate64(value: int, amount: int) -> int:
    amount %= 64
    return ((value << amount) | (value >> (64 - amount))) & _MASK64


def _sha3_256_from_constants(message: bytes, round_constants: list[int]) -> str:
    rate_bytes = 136  # 1600 - 2*256 bits
    padded = bytearray(message)
    padded.append(0x06)  # SHA-3 domain separation, FIPS 202 §6.1
    while len(padded) % rate_bytes != 0:
        padded.append(0)
    padded[-1] |= 0x80

    lanes = [[0] * 5 for _ in range(5)]
    for offset in range(0, len(padded), rate_bytes):
        block = padded[offset : offset + rate_bytes]
        for i in range(rate_bytes // 8):
            lanes[i % 5][i // 5] ^= int.from_bytes(block[i * 8 : i * 8 + 8], "little")
        _keccak_f1600(lanes, round_constants)

    out = bytearray()
    while len(out) < 32:
        for i in range(rate_bytes // 8):
            if len(out) >= 32:
                break
            out += lanes[i % 5][i // 5].to_bytes(8, "little")
    return bytes(out[:32]).hex()


def _table_words(marker_value: bytes, word_bytes: int) -> list[int]:
    return [
        int.from_bytes(marker_value[i : i + word_bytes], "little")
        for i in range(0, len(marker_value), word_bytes)
    ]


def _marker(registry_ref: str, marker_name: str) -> bytes:
    profile = next(p for p in ALL_PROFILES if p.registry_ref == registry_ref)
    return next(m.value for m in profile.fixed_byte_markers if m.name == marker_name)


def test_the_md5_table_has_the_shape_rfc_1321_defines() -> None:
    table = compute_md5_t_table()

    assert len(table) == 64 * 4
    # T[1] = floor(2^32 * abs(sin(1))) = 0xd76aa478, RFC 1321 §3.4's first entry.
    assert table[:4] == (0xD76AA478).to_bytes(4, "little")


@pytest.mark.parametrize(
    "message",
    [b"", b"abc", b"The quick brown fox jumps over the lazy dog", bytes(range(256)) * 3],
)
def test_md5_built_from_the_derived_table_matches_hashlib(message: bytes) -> None:
    """The behavioural gate: `hashlib.md5` is an independent implementation, so
    agreement proves the derived constants are MD5's, not merely
    self-consistent."""
    table = _table_words(_marker("md5", "t_table"), 4)

    assert _md5_from_table(message, table) == hashlib.md5(message).hexdigest()  # noqa: S324


def test_the_keccak_round_constants_have_the_shape_fips_202_defines() -> None:
    constants = compute_keccak_round_constants()

    assert len(constants) == 24 * 8
    assert constants[:8] == (0x0000000000000001).to_bytes(8, "little")  # RC[0]
    assert constants[8:16] == (0x0000000000008082).to_bytes(8, "little")  # RC[1]


@pytest.mark.parametrize(
    "message",
    [b"", b"abc", b"The quick brown fox jumps over the lazy dog", bytes(range(200)) * 2],
)
def test_sha3_256_built_from_the_derived_constants_matches_hashlib(message: bytes) -> None:
    constants = _table_words(_marker("keccak-f1600", "round_constants"), 8)

    assert _sha3_256_from_constants(message, constants) == hashlib.sha3_256(message).hexdigest()


def test_the_keccak_constants_are_attached_to_the_permutation_not_a_variant() -> None:
    """SHA3-224/256/384/512, SHAKE128 and SHAKE256 share these bytes exactly, so
    attributing a match to any one of them would claim an output length the
    constant cannot prove. The variants carry OIDs and API symbols instead."""
    owners = [
        p.registry_ref
        for p in ALL_PROFILES
        for m in p.fixed_byte_markers
        if m.name == "round_constants"
    ]

    # Every round-constant table lives on a shared primitive, never a variant:
    # the SHA-2 tables likewise sit on their compression functions.
    assert sorted(owners) == ["keccak-f1600", "sha256-compression", "sha512-compression"]
    for ref in ("sha3-256", "sha3-512", "shake-128", "shake-256"):
        profile = next(p for p in ALL_PROFILES if p.registry_ref == ref)
        assert profile.fixed_byte_markers == ()
        assert profile.oids


def test_the_aes_sbox_is_attached_to_the_family_not_to_a_key_size() -> None:
    """Same principle, applied to a constant that was previously
    over-attributed: AES-128, AES-192 and AES-256 share one S-box, so a match
    proves AES and nothing about the key size or mode."""
    # Matched on the S-box *bytes*, not on the marker name: "sbox" is a
    # perfectly good name for any substitution table, and Camellia's profile
    # now uses it too. Keying the check on the name made this test assert
    # something about naming conventions rather than about attribution.
    sbox = compute_aes_sbox()
    owners = [p.registry_ref for p in ALL_PROFILES for m in p.fixed_byte_markers if m.value == sbox]

    assert owners == ["aes"]
    for ref in ("aes-128-gcm", "aes-192-gcm", "aes-256-gcm"):
        profile = next(p for p in ALL_PROFILES if p.registry_ref == ref)
        assert profile.fixed_byte_markers == ()
        assert profile.oids


@pytest.mark.parametrize(
    "registry_ref", ["md5", "rc4", "des-ede3-cbc", "blowfish", "aes-128-gcm", "sha3-256"]
)
def test_every_new_profile_states_its_sources(registry_ref: str) -> None:
    profile = next(p for p in ALL_PROFILES if p.registry_ref == registry_ref)

    assert profile.sources
    assert all(source.strip() for source in profile.sources)


@pytest.mark.parametrize("registry_ref", ["rc4", "des-ede3-cbc"])
def test_profiles_without_constants_say_why_in_their_sources(registry_ref: str) -> None:
    """An empty marker set must read as a decision, not an oversight.

    The two reasons differ, and each is stated in the profile: RC4 has no
    constants to match at all, and 3DES's published tables were *measured
    absent* from every corpus artifact, so a marker built from them could
    never fire.

    Blowfish was the third case here — "present, merely unscheduled" — until
    Phase D imported the table from capa and confirmed it in the corpus. It
    is deliberately not replaced with another profile: the point of this test
    is the explanations, and inventing a new gap to keep the count would
    invert it.

    A measurement is the strongest form this explanation can take, which is
    why `measured` counts here — the assertion is that the absence is
    explained, not that it is phrased a particular way.
    """
    profile = next(p for p in ALL_PROFILES if p.registry_ref == registry_ref)
    joined = " ".join(profile.sources).lower()

    assert profile.fixed_byte_markers == ()
    assert any(
        marker in joined
        for marker in ("no fixed constants", "deferred", "measured", "could never fire")
    )
