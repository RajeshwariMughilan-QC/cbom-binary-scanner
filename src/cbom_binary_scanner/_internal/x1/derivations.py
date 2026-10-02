"""Algebraic derivations for fixed-byte constants attached to detection
profiles (``profiles.py``'s ``AES_256``/``SHA_256``/``SHA_1``/``SHA_384``/
``SHA_512``).

Moved here from ``native/constants.py`` during the gap-closure pass (see
``docs/decisions/``) so profiles are the single source of truth for what a
compiled binary should be scanned for — N3 (``native/constants.py``) now
*generates* its YARA rules from profile data instead of hardcoding them.

**Every constant here is derived algebraically or cited to a fixed protocol
value, never hand-transcribed from memory** — the same principle applied to
every big-integer constant in ``profiles.py``. The AES S-box is computed
from its actual mathematical definition (multiplicative inverse in
GF(2^8), then the FIPS 197 affine transformation); the SHA-2-family initial
hash words are computed as "the first N bits of the fractional parts of the
square roots" of specific primes (FIPS 180-4 §5.3.3/§5.3.4/§5.3.5, a
different word width and prime set per variant — see
``_sha2_family_initial_hash``); SHA-1's initial hash is the one exception —
FIPS 180-4 §5.3.1 defines it as five *fixed* words, not derived from a
formula, so it is cited directly rather than computed.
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
    """Shared derivation for every SHA-2-family variant that follows FIPS
    180-4's "first `word_bits` bits of the fractional part of sqrt(prime)"
    construction (§5.3.3/§5.3.4/§5.3.5) — SHA-256 keeps its own standalone
    function above (predates this one, and moving it would just be churn),
    but SHA-384/SHA-512 share this one directly rather than duplicating the
    fractional-square-root logic a second and third time."""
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
    """K{256}: 64 words. Shared with SHA-224, which every surveyed library
    implements on the same compression function."""
    return _sha2_round_constants(64, 32)


def compute_sha512_round_constants() -> bytes:
    """K{512}: 80 words. Shared with SHA-384 and SHA-512/t, likewise
    implemented on SHA-512's compression function."""
    return _sha2_round_constants(80, 64)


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
    """MD5's 64 additive constants, as they sit in a compiled binary.

    RFC 1321 §3.4 defines T[i] = floor(2^32 * abs(sin(i))) for i = 1..64,
    with i in radians — so the table is *computed*, never transcribed. The
    64 words are emitted little-endian, which is how every real
    implementation stores them (MD5 is little-endian by definition, RFC 1321
    §2), and is therefore the byte order a scanner will actually meet.

    Double precision is sufficient here and is not a silent assumption: a
    53-bit mantissa leaves ~21 bits of headroom over the 32 bits extracted,
    and the whole table is verified end-to-end by running a full MD5 built
    from it against `hashlib.md5` in the tests — a wrong constant anywhere
    changes the digest.
    """
    words = []
    for i in range(1, 65):
        words.append(math.floor(abs(math.sin(i)) * (1 << 32)))
    return b"".join(word.to_bytes(4, "little") for word in words)


def _keccak_rc_bit(t: int) -> int:
    """FIPS 202 §3.2.5's `rc(t)`: an LFSR over GF(2) with the polynomial
    x^8 + x^6 + x^5 + x^4 + 1, evaluated at step t mod 255."""
    if t % 255 == 0:
        return 1
    register = 0x01
    for _ in range(t % 255):
        register <<= 1
        if register & 0x100:
            register ^= 0x171  # x^8 + x^6 + x^5 + x^4 + 1
    return register & 1


def compute_keccak_round_constants() -> bytes:
    """The 24 round constants of Keccak-f[1600], derived from the FIPS 202
    LFSR rather than copied from the standard's printed table.

    These belong to the *permutation*, not to any one SHA-3 variant: SHA3-224
    through SHA3-512, SHAKE128 and SHAKE256 all share them, and so do
    non-NIST Keccak users. That is why they hang off a permutation-level
    profile instead of being duplicated onto each hash — a constant match
    proves Keccak-f[1600] is present and nothing finer.

    Emitted as 24 little-endian 64-bit words: Keccak's state is defined as
    little-endian lanes (FIPS 202 §B.1), so this is the storage order in
    real implementations.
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
    """FIPS 203's NTT table: zeta^brv7(i) mod q, i in [0,128), u16 LE.

    Plain residues, *not* Montgomery form — measured, see the module note
    above. Shared by ML-KEM-512/768/1024, which is why the marker hangs off
    a family-level profile and may not claim a parameter set.
    """
    return b"".join(
        pow(ML_KEM_ZETA, _bit_reverse(i, 7), ML_KEM_Q).to_bytes(2, "little") for i in range(128)
    )


def compute_ml_dsa_ntt_zetas() -> bytes:
    """FIPS 204's NTT table: zeta^brv8(i) * 2^32 mod q, i in [0,256), u32 LE.

    Montgomery form here, unlike ML-KEM — the two schemes genuinely differ,
    and the difference was measured rather than assumed. Shared by
    ML-DSA-44/65/87.
    """
    montgomery = (1 << 32) % ML_DSA_Q
    return b"".join(
        (pow(ML_DSA_ZETA, _bit_reverse(i, 8), ML_DSA_Q) * montgomery % ML_DSA_Q).to_bytes(
            4, "little"
        )
        for i in range(256)
    )
