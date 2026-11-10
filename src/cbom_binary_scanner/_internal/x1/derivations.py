"""Derivations of the fixed-byte constants used by detection profiles.

Profiles are the single source for what N3 scans; `native/constants.py`
generates its YARA rules from them.

Constants are computed or cited, never transcribed:
- AES S-box: GF(2^8) inverse + FIPS 197 affine transform.
- SHA-2 IVs: fractional parts of square roots of primes (FIPS 180-4 §5.3.3-5.3.5).
- SHA-1 IV: five fixed words, cited (FIPS 180-4 §5.3.1).
"""

from __future__ import annotations

import math
from decimal import Decimal, getcontext

_AES_REDUCTION_POLY = 0x1B  # x^8 + x^4 + x^3 + x + 1, reduced mod x^8 (FIPS 197 §4.2)


def _gf256_multiply(a: int, b: int) -> int:
    product = 0
    for _ in range(8):
        if b & 1:
            product ^= a
        carry = a & 0x80
        a = (a << 1) & 0xFF
        if carry:
            a ^= _AES_REDUCTION_POLY
        b >>= 1
    return product


def _gf256_multiplicative_inverse(a: int) -> int:
    if a == 0:
        return 0  # FIPS 197 defines the inverse of 0 as 0
    return next(b for b in range(1, 256) if _gf256_multiply(a, b) == 1)


def _aes_affine_transform(byte: int) -> int:
    # FIPS 197 §5.1.1: s'_i = b_i XOR b_(i+4) XOR b_(i+5) XOR b_(i+6) XOR
    # b_(i+7) XOR c_i (indices mod 8), c = 0x63.
    c = 0x63
    result = 0
    for i in range(8):
        bit = (
            (byte >> i)
            ^ (byte >> ((i + 4) % 8))
            ^ (byte >> ((i + 5) % 8))
            ^ (byte >> ((i + 6) % 8))
            ^ (byte >> ((i + 7) % 8))
            ^ (c >> i)
        ) & 1
        result |= bit << i
    return result


def compute_aes_sbox() -> bytes:
    return bytes(_aes_affine_transform(_gf256_multiplicative_inverse(x)) for x in range(256))


def compute_sha256_initial_hash() -> bytes:
    # FIPS 180-4 §5.3.3: the first 32 bits of the fractional part of the
    # square root of the first eight prime numbers.
    getcontext().prec = 50
    first_eight_primes = (2, 3, 5, 7, 11, 13, 17, 19)
    words = []
    for prime in first_eight_primes:
        root = Decimal(prime).sqrt()
        fractional_part = root - int(root)
        words.append(int(fractional_part * (2**32)))
    # Stored little-endian, matching how a compiler lays out a uint32_t[8]
    # array on the little-endian architectures this project's corpus targets.
    return b"".join(word.to_bytes(4, "little") for word in words)


def _sha2_family_initial_hash(primes: tuple[int, ...], word_bits: int) -> bytes:
    """SHA-2 IV: first `word_bits` bits of frac(sqrt(prime)) (FIPS 180-4 §5.3.3-5.3.5).

    Used by SHA-384 and SHA-512; SHA-256 has its own older function."""
    getcontext().prec = 60
    words = []
    for prime in primes:
        root = Decimal(prime).sqrt()
        fractional_part = root - int(root)
        words.append(int(fractional_part * (2**word_bits)))
    return b"".join(word.to_bytes(word_bits // 8, "little") for word in words)


# FIPS 180-4 §5.3.5: SHA-512 uses the *same* first eight primes as SHA-256
# (verified: the resulting words' upper 32 bits match SHA-256's IV exactly —
# see tests/_internal/x1/test_derivations.py), just 64 bits of fraction
# instead of 32.
_SHA512_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19)

# FIPS 180-4 §5.3.4: SHA-384 uses the ninth through sixteenth primes
# (a deliberately *different* IV from SHA-512, by design — this is what
# makes SHA-384 not just "truncated SHA-512", preventing a length-extension
# cross-attack between the two).
_SHA384_PRIMES = (23, 29, 31, 37, 41, 43, 47, 53)


def compute_sha512_initial_hash() -> bytes:
    return _sha2_family_initial_hash(_SHA512_PRIMES, 64)


def compute_sha384_initial_hash() -> bytes:
    return _sha2_family_initial_hash(_SHA384_PRIMES, 64)


def _first_primes(count: int) -> tuple[int, ...]:
    primes: list[int] = []
    candidate = 2
    while len(primes) < count:
        if all(candidate % p for p in primes if p * p <= candidate):
            primes.append(candidate)
        candidate += 1
    return tuple(primes)


def _sha2_round_constants(count: int, word_bits: int) -> bytes:
    # FIPS 180-4 §4.2.2 / §4.2.3: the first `word_bits` bits of the
    # fractional part of the cube root of the first `count` primes.
    #
    # Why these and not only the IVs: an optimising compiler emits the eight
    # IV words as instruction immediates, so the IV marker finds nothing in
    # -O2 code, while K is a real data table the compression loop indexes —
    # present, little-endian, in the stripped mbedTLS and wolfSSL builds
    # whose SHA-2 the IV marker missed.
    getcontext().prec = 80
    third = Decimal(1) / Decimal(3)
    words = []
    for prime in _first_primes(count):
        root = Decimal(prime) ** third
        words.append(int((root - int(root)) * (2**word_bits)))
    return b"".join(word.to_bytes(word_bits // 8, "little") for word in words)


def compute_sha256_round_constants() -> bytes:
    """SHA-256 round constants K (64 words), shared with SHA-224."""
    return _sha2_round_constants(64, 32)


def compute_sha512_round_constants() -> bytes:
    """SHA-512 round constants K (80 words), shared with SHA-384 and SHA-512/t."""
    return _sha2_round_constants(80, 64)


def rows_doubled(table: bytes, row: int = 16) -> bytes:
    """`table` with each `row`-byte row written twice: the layout CRYPTOGAMS x86-64 assembly
    (OpenSSL, LibreSSL, BoringSSL, ring) gives K256 and K512 so one 32-byte AVX2 load fills
    both lanes. Measured in ring 0.17 (dossier 0028): K256 rows 0,1,2,3,0,1,2,3,4,...; K512
    rows 0,1,0,1,2,3,... The plain-table marker cannot match it."""
    return b"".join(table[i : i + row] * 2 for i in range(0, len(table), row))


# FIPS 180-4 §5.3.1: SHA-1's initial hash values are five *fixed* 32-bit
# words, not derived from a mathematical formula the way SHA-2's are — a
# fixed protocol constant cited directly to its defining standard, the same
# "fixed byte sequence, not an algebraic derivation" shape RSA's DigestInfo
# prefix (profiles.py) already uses. Cross-checked against RFC 3174 §6.1,
# which defines the identical algorithm in different words.
SHA1_INITIAL_HASH = b"".join(
    word.to_bytes(4, "little")
    for word in (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
)


def compute_md5_t_table() -> bytes:
    """MD5's 64 additive constants, little-endian as stored in binaries.

    T[i] = floor(2^32 * abs(sin(i))), i = 1..64 in radians (RFC 1321 §3.4).
    Double precision is enough (~21 spare bits); tests check a full MD5 against `hashlib.md5`.
    """
    words = []
    for i in range(1, 65):
        words.append(math.floor(abs(math.sin(i)) * (1 << 32)))
    return b"".join(word.to_bytes(4, "little") for word in words)


def _keccak_rc_bit(t: int) -> int:
    """FIPS 202 `rc(t)`: LFSR over GF(2) with x^8 + x^6 + x^5 + x^4 + 1, at t mod 255."""
    if t % 255 == 0:
        return 1
    register = 0x01
    for _ in range(t % 255):
        register <<= 1
        if register & 0x100:
            register ^= 0x171  # x^8 + x^6 + x^5 + x^4 + 1
    return register & 1


def compute_keccak_round_constants() -> bytes:
    """The 24 Keccak-f[1600] round constants, derived from the FIPS 202 LFSR.

    Shared by all SHA-3 and SHAKE variants, so a match proves Keccak-f[1600]
    and nothing finer. Emitted as little-endian 64-bit words (FIPS 202 §B.1).
    """
    constants = []
    for round_index in range(24):
        value = 0
        for j in range(7):  # bit positions 2^j - 1, j = 0..6 (FIPS 202 §3.2.5)
            if _keccak_rc_bit(j + 7 * round_index):
                value ^= 1 << ((1 << j) - 1)
        constants.append(value)
    return b"".join(value.to_bytes(8, "little") for value in constants)


# --- Module-lattice NTT tables (FIPS 203 / FIPS 204) -------------------------
#
# ML-KEM and ML-DSA both multiply polynomials with a number-theoretic
# transform, and both precompute a table of powers of a root of unity — the
# "zetas" table — in bit-reversed order. The table is large (256 and 1,024
# bytes), fully determined by the standard, and therefore an exceptionally
# strong marker: nothing else produces those exact bytes.
#
# **The storage conventions were established by measurement, not by reading
# reference source, and the two schemes disagree.** Searched across the
# corpus plus the OpenSSL 3.5.8 fixture:
#
#   ML-KEM   plain powers, bit-reversed 7, unsigned 16-bit LE   -> 17 hits
#   ML-KEM   Montgomery form, signed 16-bit LE (what pqcrystals
#            reference source literally declares)               ->  0 hits
#   ML-DSA   Montgomery form, bit-reversed 8, UNSIGNED 32-bit LE -> 17 hits
#   ML-DSA   Montgomery form, SIGNED 32-bit LE                  ->  0 hits
#   ML-DSA   plain powers, either signedness                    ->  0 hits
#
# So ML-KEM stores plain residues and ML-DSA stores Montgomery residues, and
# the signed C declaration (`int16_t`/`int32_t`) is not how the bytes land
# for the values that actually occur. A single convention applied to both —
# the obvious assumption — would have matched nothing in either case. This
# is exactly the "check whether real binaries contain it before shipping a
# constant" rule that `docs/x1-knowledge-base.md` records for DES and MD5.


def _bit_reverse(value: int, bits: int) -> int:
    return int(format(value, f"0{bits}b")[::-1], 2)


ML_KEM_Q = 3329  # FIPS 203 §2.3 — one ring modulus for every parameter set
ML_KEM_ZETA = 17  # primitive 256th root of unity mod q
ML_DSA_Q = 8380417  # FIPS 204 §2.3 — likewise shared across 44/65/87
ML_DSA_ZETA = 1753  # primitive 512th root of unity mod q


def compute_ml_kem_ntt_zetas() -> bytes:
    """FIPS 203 NTT table: zeta^brv7(i) mod q, i in [0,128), u16 LE.

    Plain residues, not Montgomery form (measured). Shared by all ML-KEM sizes,
    so it claims the family only.
    """
    return b"".join(
        pow(ML_KEM_ZETA, _bit_reverse(i, 7), ML_KEM_Q).to_bytes(2, "little") for i in range(128)
    )


def compute_ml_dsa_ntt_zetas() -> bytes:
    """FIPS 204 NTT table: zeta^brv8(i) * 2^32 mod q, i in [0,256), u32 LE.

    Montgomery form, unlike ML-KEM (measured). Shared by ML-DSA-44/65/87.
    """
    montgomery = (1 << 32) % ML_DSA_Q
    return b"".join(
        (pow(ML_DSA_ZETA, _bit_reverse(i, 8), ML_DSA_Q) * montgomery % ML_DSA_Q).to_bytes(
            4, "little"
        )
        for i in range(256)
    )


# --- Instruction-operand constants (N3c, docs/research/0006) ------------------
#
# Words a compiler emits as immediates or displacements rather than as a table.
# Returned as integers, not bytes: N3c compares operand *values*, so byte order
# is a property of the instruction encoding, not of the constant.


def _integer_root_fraction(n: int, root: int, scale_bits: int) -> int:
    """floor(2**scale_bits * n**(1/root)), exactly, by integer root."""
    target = n << (scale_bits * root)
    lo, hi = 0, 1 << (scale_bits + n.bit_length())
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid**root <= target:
            lo = mid
        else:
            hi = mid - 1
    return lo


def compute_sha1_round_constants() -> tuple[int, ...]:
    """SHA-1 K values: floor(2^30 * sqrt(n)) for n = 2, 3, 5, 10 (FIPS 180-4 §4.2.1).

    Tests check a full SHA-1 against `hashlib.sha1`."""
    return tuple(_integer_root_fraction(n, 2, 30) for n in (2, 3, 5, 10))


def compute_ripemd160_round_constants() -> tuple[tuple[int, ...], tuple[int, ...]]:
    """RIPEMD-160 `(left, right)` K values (RIPEMD-160 paper §3), n = 2, 3, 5, 7.

    Left: 0 and floor(2^30 * sqrt(n)); right: floor(2^30 * cbrt(n)) and 0.
    The right line is unique to RIPEMD-160. Tests check against `hashlib`."""
    left = (0, *(_integer_root_fraction(n, 2, 30) for n in (2, 3, 5, 7)))
    right = (*(_integer_root_fraction(n, 3, 30) for n in (2, 3, 5, 7)), 0)
    return left, right


def compute_md_family_initial_words() -> tuple[int, ...]:
    """The MD4/MD5/SHA-1/RIPEMD initial words (A-D, plus E), little-endian.

    Bytes `01 23 45 67 89 ab cd ef fe dc ba 98 76 54 32 10 f0 e1 d2 c3`
    (RFC 1321 §3.3, FIPS 180-4 §5.3.1). Shared by five algorithms, so evidence for none."""
    raw = bytes.fromhex("0123456789abcdeffedcba9876543210f0e1d2c3")
    return tuple(int.from_bytes(raw[i : i + 4], "little") for i in range(0, 20, 4))


def compute_sha224_initial_words() -> tuple[int, ...]:
    """SHA-224 IV: second 32 bits of frac(sqrt) of primes 9-16 (FIPS 180-4 §5.3.2).

    These are the low halves of SHA-384's IV."""
    sha384 = compute_sha384_initial_hash()
    return tuple(int.from_bytes(sha384[i : i + 8], "little") & 0xFFFFFFFF for i in range(0, 64, 8))


def _sha512_compress(state: list[int], block: bytes) -> list[int]:
    mask = (1 << 64) - 1
    k = compute_sha512_round_constants()
    rounds = [int.from_bytes(k[i : i + 8], "little") for i in range(0, 640, 8)]

    def rotr(x: int, n: int) -> int:
        return ((x >> n) | (x << (64 - n))) & mask

    w = [int.from_bytes(block[i : i + 8], "big") for i in range(0, 128, 8)]
    for t in range(16, 80):
        s0 = rotr(w[t - 15], 1) ^ rotr(w[t - 15], 8) ^ (w[t - 15] >> 7)
        s1 = rotr(w[t - 2], 19) ^ rotr(w[t - 2], 61) ^ (w[t - 2] >> 6)
        w.append((w[t - 16] + s0 + w[t - 7] + s1) & mask)
    a, b, c, d, e, f, g, h = state
    for t in range(80):
        choose = (e & f) ^ (~e & g)
        t1 = h + (rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41)) + choose + rounds[t] + w[t]
        t2 = (rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39)) + ((a & b) ^ (a & c) ^ (b & c))
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & mask, c, b, a, (t1 + t2) & mask
    return [(x + y) & mask for x, y in zip(state, (a, b, c, d, e, f, g, h), strict=True)]


def compute_sha512t_initial_words(t: int) -> tuple[int, ...]:
    """SHA-512/t IV (FIPS 180-4 §5.3.6).

    SHA-512 of "SHA-512/t", starting from SHA-512's IV XOR 0xa5a5a5a5a5a5a5a5.
    Tests check against `hashlib` sha512_224 / sha512_256."""
    iv = compute_sha512_initial_hash()
    state = [int.from_bytes(iv[i : i + 8], "little") ^ 0xA5A5A5A5A5A5A5A5 for i in range(0, 64, 8)]
    message = f"SHA-512/{t}".encode("ascii")
    padded = (
        message + b"\x80" + b"\x00" * (111 - len(message)) + (len(message) * 8).to_bytes(16, "big")
    )
    return tuple(_sha512_compress(state, padded))


def compute_siphash_initial_words() -> tuple[int, ...]:
    """SipHash v0..v3: "somepseudorandomlygeneratedbytes" as big-endian 64-bit words (paper §2.1).

    Tests check SipHash-2-4 against the paper's Appendix A vector."""
    raw = b"somepseudorandomlygeneratedbytes"
    return tuple(int.from_bytes(raw[i : i + 8], "big") for i in range(0, 32, 8))


# The Salsa20/ChaCha block constants — fixed ASCII, cited rather than derived:
# D. J. Bernstein, "Salsa20 specification" (2005) section 10 defines sigma for a
# 32-byte key and tau for a 16-byte one; "ChaCha, a variant of Salsa20" (2008)
# keeps both; RFC 8439 section 2.3 writes sigma as the words 0x61707865
# 0x3320646e 0x79622d32 0x6b206574, which these bytes decode to.
SALSA20_SIGMA = b"expand 32-byte k"
SALSA20_TAU = b"expand 16-byte k"


def compute_salsa20_constant_words(constant: bytes) -> tuple[int, ...]:
    """A Salsa20/ChaCha block constant as four little-endian 32-bit words."""
    return tuple(int.from_bytes(constant[i : i + 4], "little") for i in range(0, 16, 4))


def compute_poly1305_clamp_words() -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Poly1305 clamp masks for r (RFC 8439 §2.5.1): `(64-bit halves, 26-bit limbs)`.

    Clears the top 4 bits of bytes 3, 7, 11, 15 and the low 2 bits of bytes 4, 8, 12.
    The 26-bit limb masks are used by 32-bit code (poly1305-donna-32).
    Tests check against `cryptography`'s Poly1305."""
    clamp = bytearray(b"\xff" * 16)
    for i in (3, 7, 11, 15):
        clamp[i] &= 0x0F
    for i in (4, 8, 12):
        clamp[i] &= 0xFC
    value = int.from_bytes(clamp, "little")
    halves = (value & ((1 << 64) - 1), value >> 64)
    limbs = tuple((value >> (26 * i)) & ((1 << 26) - 1) for i in range(5))
    return halves, limbs
