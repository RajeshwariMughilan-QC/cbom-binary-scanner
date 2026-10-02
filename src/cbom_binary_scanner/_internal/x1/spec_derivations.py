"""Derivations for the W5 constant tables (docs/research/0007).

Everything here is a pure function of a *specification* input: a table the
generator parsed out of a vendored RFC, or a closed-form definition. No byte
string in this module is typed from memory; the two 16-entry Whirlpool
mini-boxes are the one place a published table is carried as source, and they
are printed in Barreto and Rijmen's paper (Tables 1 and 2) and proven by the
Whirlpool known-answer test.

Word tables are returned as tuples of integers. `pack` turns one into the byte
string an implementation's data section would hold, in either byte order.
"""

from __future__ import annotations

from collections.abc import Sequence

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def pack(words: Sequence[int], width: int, byteorder: str) -> bytes:
    """`words` as `width`-byte integers in `byteorder` ('big' or 'little')."""
    return b"".join(w.to_bytes(width, byteorder=byteorder) for w in words)  # type: ignore[arg-type]


def integer_root_fraction(n: int, root: int, scale_bits: int) -> int:
    """floor(2**scale_bits * n**(1/root)), exact, by integer root extraction."""
    target = n << (scale_bits * root)
    lo, hi = 0, 1 << (scale_bits + n.bit_length())
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid**root <= target:
            lo = mid
        else:
            hi = mid - 1
    return lo


def rotl(value: int, count: int, bits: int) -> int:
    count %= bits
    mask = (1 << bits) - 1
    return ((value << count) | (value >> (bits - count))) & mask


def invert_permutation(table: Sequence[int]) -> bytes:
    inverse = [0] * len(table)
    for index, value in enumerate(table):
        inverse[value] = index
    return bytes(inverse)


def is_permutation(table: Sequence[int]) -> bool:
    return sorted(table) == list(range(len(table)))


# ---------------------------------------------------------------------------
# SEED (RFC 4269 §2.2 and Appendix A)
# ---------------------------------------------------------------------------

# m0..m3 from RFC 4269 §2.2 (mask bytes of the G function).
_SEED_MASKS = (0xFC, 0xF3, 0xCF, 0x3F)


def seed_ss_tables(s0: bytes, s1: bytes) -> tuple[tuple[int, ...], ...]:
    """SS0..SS3 from S0 and S1 by the RFC's own formula:
    SS0(x) = {S0(x)&m3}||{S0(x)&m2}||{S0(x)&m1}||{S0(x)&m0}, SS1 uses S1 with
    m0 m3 m2 m1, SS2 uses S0 with m1 m0 m3 m2, SS3 uses S1 with m2 m1 m0 m3."""
    m = _SEED_MASKS
    layout = ((s0, (3, 2, 1, 0)), (s1, (0, 3, 2, 1)), (s0, (1, 0, 3, 2)), (s1, (2, 1, 0, 3)))
    tables = []
    for sbox, order in layout:
        tables.append(
            tuple(int.from_bytes(bytes(sbox[x] & m[i] for i in order), "big") for x in range(256))
        )
    return tuple(tables)


def seed_key_constants() -> tuple[int, ...]:
    """KC0..KC15: KC0 = 0x9E3779B9 (the golden-ratio word), KC_i = KC_{i-1}
    rotated left by one (RFC 4269 §2.3 lists the sixteen values)."""
    value = 0x9E3779B9
    out = []
    for _ in range(16):
        out.append(value)
        value = rotl(value, 1, 32)
    return tuple(out)


# ---------------------------------------------------------------------------
# ARIA (RFC 5794 §2.4.2) — OpenSSL-style combined tables
# ---------------------------------------------------------------------------


def aria_lane_tables(sb1: bytes, sb2: bytes, sb3: bytes, sb4: bytes) -> tuple[tuple[int, ...], ...]:
    """S1, S2, X1, X2 as 32-bit words with the substituted byte on three lanes
    and zero on the fourth (the diffusion layer's first row folded into the
    S-box lookup): S1 = (0,s,s,s), S2 = (s,0,s,s), X1 = (s,s,0,s), X2 = (s,s,s,0)
    with s = SB1(x), SB2(x), SB3(x), SB4(x). Shape confirmed by the KAT-checked
    spec tables and by presence in OpenSSL's `aria.c` build."""

    def lanes(sbox: bytes, zero_lane: int) -> tuple[int, ...]:
        out = []
        for x in range(256):
            s = sbox[x]
            word = 0
            for lane in range(4):  # lane 3 is the most significant byte
                if lane != zero_lane:
                    word |= s << (8 * lane)
            out.append(word)
        return tuple(out)

    return (lanes(sb1, 3), lanes(sb2, 2), lanes(sb3, 1), lanes(sb4, 0))


# ---------------------------------------------------------------------------
# Camellia (RFC 3713 §2.4.1)
# ---------------------------------------------------------------------------


def camellia_sboxes(sbox1: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """SBOX2[x] = SBOX1[x] <<< 1, SBOX3[x] = SBOX1[x] <<< 7,
    SBOX4[x] = SBOX1[x <<< 1] (8-bit rotations; RFC 3713 §2.4.1)."""
    s2 = bytes(rotl(sbox1[x], 1, 8) for x in range(256))
    s3 = bytes(rotl(sbox1[x], 7, 8) for x in range(256))
    s4 = bytes(sbox1[rotl(x, 1, 8)] for x in range(256))
    return sbox1, s2, s3, s4


def camellia_lane_tables(s1: bytes, s2: bytes, s3: bytes, s4: bytes) -> tuple[tuple[int, ...], ...]:
    """The four 32-bit tables of a table-driven F-function, named after the
    lane pattern the P-function gives each: 1110, 4404, 0222, 3033 (digit n =
    SBOXn on that lane, 0 = zero byte; leftmost digit is the top lane)."""
    patterns = ((s1, (1, 1, 1, 0)), (s4, (4, 4, 0, 4)), (s2, (0, 2, 2, 2)), (s3, (3, 0, 3, 3)))
    out = []
    for sbox, pattern in patterns:
        out.append(
            tuple(
                int.from_bytes(bytes(0 if p == 0 else sbox[x] for p in pattern), "big")
                for x in range(256)
            )
        )
    return tuple(out)


# ---------------------------------------------------------------------------
# Whirlpool (Barreto and Rijmen, 2003 tweak; ISO/IEC 10118-3)
# ---------------------------------------------------------------------------

# Tables 1 and 2 of "The Whirlpool Hashing Function": the E and R mini-boxes.
_WP_E = (0x1, 0xB, 0x9, 0xC, 0xD, 0x6, 0xF, 0x3, 0xE, 0x8, 0x7, 0x4, 0xA, 0x2, 0x5, 0x0)
_WP_R = (0x7, 0xC, 0xB, 0xD, 0xE, 0x4, 0x9, 0xF, 0x6, 0x3, 0x8, 0xA, 0x2, 0x5, 0x1, 0x0)
_WP_POLY = 0x11D  # x^8 + x^4 + x^3 + x^2 + 1
_WP_CIRCULANT = (1, 1, 4, 1, 8, 5, 2, 9)  # cir(1, 1, 4, 1, 8, 5, 2, 9)


def whirlpool_sbox() -> bytes:
    """The 8x8 S-box from the mini-box chain of the paper's pseudo-code:
    x = E[u>>4], y = E^-1[u&15], r = R[x^y], x ^= r, y ^= r,
    S[u] = (E[x] << 4) | E^-1[y]."""
    e_inv = tuple(_WP_E.index(v) for v in range(16))
    out = bytearray(256)
    for u in range(256):
        x = _WP_E[u >> 4]
        y = e_inv[u & 0xF]
        r = _WP_R[x ^ y]
        x ^= r
        y ^= r
        out[u] = (_WP_E[x] << 4) | e_inv[y]
    return bytes(out)


def gf256_multiply(a: int, b: int, poly: int) -> int:
    product = 0
    while b:
        if b & 1:
            product ^= a
        a <<= 1
        if a & 0x100:
            a ^= poly
        b >>= 1
    return product


def whirlpool_c_tables(sbox: bytes) -> tuple[tuple[int, ...], ...]:
    """C0..C7 as 64-bit integers: C0[x] holds S[x] * (1,1,4,1,8,5,2,9) over
    GF(2^8) mod 0x11D with the first multiplier in the most significant byte;
    C_i is C0 rotated right by 8*i bits."""
    c0 = []
    for x in range(256):
        word = 0
        for multiplier in _WP_CIRCULANT:
            word = (word << 8) | gf256_multiply(sbox[x], multiplier, _WP_POLY)
        c0.append(word)
    tables = [tuple(c0)]
    for i in range(1, 8):
        tables.append(tuple(rotl(w, 64 - 8 * i, 64) for w in c0))
    return tuple(tables)


def whirlpool_round_constants(sbox: bytes) -> tuple[int, ...]:
    """rc[r], r = 1..10: the first state row is S[8(r-1)..8(r-1)+7]."""
    return tuple(int.from_bytes(sbox[8 * (r - 1) : 8 * r], "big") for r in range(1, 11))


# ---------------------------------------------------------------------------
# Implementation-shaped forms of the tables above
#
# A specification prints a table once; implementations store it in the shape
# their inner loop wants. Each function here is the algebra from the spec table
# to one such shape; the shape is only shipped as a scanner marker after it was
# observed in a real build (tests/_internal/x1/test_spec_markers.py).
# ---------------------------------------------------------------------------


def camellia_interleaved_tables(
    lane: Sequence[Sequence[int]],
) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """OpenSSL's assembly keeps the four lane tables as two interleaved arrays:
    (1110[x], 4404[x]) and (0222[x], 3033[x]) per index x. `lane` is the output
    of `camellia_lane_tables`."""
    first = tuple(w for x in range(256) for w in (lane[0][x], lane[1][x]))
    second = tuple(w for x in range(256) for w in (lane[2][x], lane[3][x]))
    return first, second


def whirlpool_doubled_c0(c0: Sequence[int]) -> bytes:
    """OpenSSL stores each C0 entry as its eight big-endian bytes written twice
    (so any rotation is an unaligned load): 16 bytes per entry."""
    return b"".join(w.to_bytes(8, "big") * 2 for w in c0)


def gost_u32_tables(sbox: bytes) -> tuple[int, ...]:
    """Four 256-entry tables folding two 4-bit S-boxes into one byte lookup,
    pre-shifted into position and pre-rotated left by 11 (the cipher's fixed
    rotation): entry x of table k is ROL11(((S[2k+1][x>>4] << 4) | S[2k][x&15]) << 8k).
    `sbox` is 128 bytes, box k then entry x, one nibble per byte."""
    words = []
    for k in range(4):
        low, high = sbox[2 * k * 16 : 2 * k * 16 + 16], sbox[(2 * k + 1) * 16 : (2 * k + 2) * 16]
        for x in range(256):
            value = ((high[x >> 4] << 4) | low[x & 15]) << (8 * k)
            words.append(rotl(value, 11, 32))
    return tuple(words)


def streebog_l(chunk: int, a_rows: Sequence[int]) -> int:
    """The linear map l on one 64-bit chunk: XOR of the matrix rows selected by
    the set bits of the chunk, row 63-i for bit i (RFC 6986 §6.4)."""
    acc = 0
    for bit in range(64):
        if (chunk >> bit) & 1:
            acc ^= a_rows[63 - bit]
    return acc


def streebog_lookup_table(pi: bytes, a_rows: Sequence[int], position: int) -> tuple[int, ...]:
    """The combined S-layer + linear table implementations precompute:
    entry x is l(pi[x] placed at byte `position` of the chunk)."""
    return tuple(streebog_l(pi[x] << (8 * position), a_rows) for x in range(256))


# ---------------------------------------------------------------------------
# Constants compilers emit as instruction immediates (exported for the
# instruction tier; byte scans cannot see them)
# ---------------------------------------------------------------------------


def ripemd160_round_constants() -> tuple[tuple[int, ...], tuple[int, ...]]:
    """(K left, K right): left 0 then floor(2^30*sqrt(n)), right
    floor(2^30*cbrt(n)) then 0, for n = 2, 3, 5, 7 (Dobbertin, Bosselaers and
    Preneel 1996, section 3)."""
    left = (0, *(integer_root_fraction(n, 2, 30) for n in (2, 3, 5, 7)))
    right = (*(integer_root_fraction(n, 3, 30) for n in (2, 3, 5, 7)), 0)
    return left, right


# ---------------------------------------------------------------------------
# Salsa20 / ChaCha (Bernstein; RFC 8439 §2.3)
# ---------------------------------------------------------------------------

# The four-word constants are ASCII text, not tables: "expand 32-byte k" for a
# 256-bit key (sigma) and "expand 16-byte k" for a 128-bit key (tau). Salsa20
# and ChaCha share them, so a match proves the family, never one member. The
# known-answer tests run both ciphers with these bytes.
SALSA_CHACHA_SIGMA = b"expand 32-byte k"
SALSA_CHACHA_TAU = b"expand 16-byte k"
