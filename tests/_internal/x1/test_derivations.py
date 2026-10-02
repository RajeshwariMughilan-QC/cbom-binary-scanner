"""Every derived constant is checked against an independently-published
reference value, not just that the derivation runs — the same discipline
`test_profiles.py`/`test_materializer.py` already apply. FIPS 180-4's own
published SHA-256/384/512 initial hash values (RFC 3174 §6.1 for SHA-1)
are the independent source these tests compare against.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.x1.derivations import (
    SHA1_INITIAL_HASH,
    compute_sha256_initial_hash,
    compute_sha384_initial_hash,
    compute_sha512_initial_hash,
)

# Published FIPS 180-4 initial hash values, as independent reference vectors
# (not derived from this project's own code) — words in big-endian display
# order, since that's how the standard and every implementation's source
# comments present them.
_SHA256_IV_WORDS_BE = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
_SHA384_IV_WORDS_BE = (
    0xCBBB9D5DC1059ED8,
    0x629A292A367CD507,
    0x9159015A3070DD17,
    0x152FECD8F70E5939,
    0x67332667FFC00B31,
    0x8EB44A8768581511,
    0xDB0C2E0D64F98FA7,
    0x47B5481DBEFA4FA4,
)
_SHA512_IV_WORDS_BE = (
    0x6A09E667F3BCC908,
    0xBB67AE8584CAA73B,
    0x3C6EF372FE94F82B,
    0xA54FF53A5F1D36F1,
    0x510E527FADE682D1,
    0x9B05688C2B3E6C1F,
    0x1F83D9ABFB41BD6B,
    0x5BE0CD19137E2179,
)
_SHA1_IV_WORDS_BE = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)


def _words_be(data: bytes, word_bytes: int) -> tuple[int, ...]:
    """Recombines the little-endian-stored word bytes back into big-endian
    integers, independently of how `derivations.py` produced them — proves
    the *value* is right, not just that decoding your own encoding is a
    no-op."""
    return tuple(
        int.from_bytes(data[i : i + word_bytes], "little") for i in range(0, len(data), word_bytes)
    )


def test_sha256_initial_hash_matches_published_fips_180_4_values() -> None:
    assert _words_be(compute_sha256_initial_hash(), 4) == _SHA256_IV_WORDS_BE


def test_sha384_initial_hash_matches_published_fips_180_4_values() -> None:
    assert _words_be(compute_sha384_initial_hash(), 8) == _SHA384_IV_WORDS_BE


def test_sha512_initial_hash_matches_published_fips_180_4_values() -> None:
    assert _words_be(compute_sha512_initial_hash(), 8) == _SHA512_IV_WORDS_BE


def test_sha1_initial_hash_matches_published_fips_180_4_values() -> None:
    assert _words_be(SHA1_INITIAL_HASH, 4) == _SHA1_IV_WORDS_BE


def test_sha512_and_sha384_use_genuinely_different_initial_hashes() -> None:
    """SHA-384 is not just truncated SHA-512 — they use different IVs by
    design (anti length-extension cross-attack), so this must never
    accidentally collapse to the same bytes."""
    assert compute_sha384_initial_hash() != compute_sha512_initial_hash()[:48]


def test_sha512_shares_sha256s_primes_visible_in_the_upper_32_bits() -> None:
    """SHA-512 uses the *same* first-eight-primes fractional square roots as
    SHA-256, just 64 bits of fraction instead of 32 — so the upper 32 bits
    of each SHA-512 IV word must equal the corresponding SHA-256 IV word
    exactly. A real, citable cross-check, not a coincidence to assume."""
    sha256_words = _words_be(compute_sha256_initial_hash(), 4)
    sha512_words = _words_be(compute_sha512_initial_hash(), 8)
    for w256, w512 in zip(sha256_words, sha512_words, strict=True):
        assert (w512 >> 32) == w256


def test_sha2_round_constants_match_fips_180_4_published_values() -> None:
    # Known answers transcribed from FIPS 180-4 §4.2.2 and §4.2.3 (first and
    # last words of each table); the tables themselves are derived.
    from cbom_binary_scanner._internal.x1.derivations import (
        compute_sha256_round_constants,
        compute_sha512_round_constants,
    )

    k256 = compute_sha256_round_constants()
    k512 = compute_sha512_round_constants()

    def word(table: bytes, i: int, n: int) -> int:
        return int.from_bytes(table[i * n : (i + 1) * n], "little")

    assert (len(k256), word(k256, 0, 4), word(k256, 63, 4)) == (256, 0x428A2F98, 0xC67178F2)
    assert (len(k512), word(k512, 0, 8), word(k512, 79, 8)) == (
        640,
        0x428A2F98D728AE22,
        0x6C44198C4A475817,
    )
    # SHA-512's K words extend SHA-256's: same primes, 64 bits of fraction.
    assert all(word(k512, i, 8) >> 32 == word(k256, i, 4) for i in range(64))


# --- N3c instruction-operand constants: each verified by running the whole
# algorithm built from the derived words against an independent implementation.
# A wrong word anywhere changes the digest/tag, so this is a known-answer test
# of every constant at once, not a spot check of one.

import hashlib  # noqa: E402
import struct  # noqa: E402

from cbom_binary_scanner._internal.x1 import derivations as _d  # noqa: E402

_M32 = 0xFFFFFFFF


def _rol32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & _M32


def _md_pad(message: bytes, big_endian: bool) -> bytes:
    length = (len(message) * 8).to_bytes(8, "big" if big_endian else "little")
    return message + b"\x80" + b"\x00" * ((55 - len(message)) % 64) + length


def _sha1(message: bytes) -> bytes:
    k = _d.compute_sha1_round_constants()
    h = list(_d.compute_md_family_initial_words())
    data = _md_pad(message, big_endian=True)
    for off in range(0, len(data), 64):
        w = list(struct.unpack(">16I", data[off : off + 64]))
        for t in range(16, 80):
            w.append(_rol32(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1))
        a, b, c, d, e = h
        for t in range(80):
            if t < 20:
                f, kt = (b & c) | (~b & d), k[0]
            elif t < 40:
                f, kt = b ^ c ^ d, k[1]
            elif t < 60:
                f, kt = (b & c) | (b & d) | (c & d), k[2]
            else:
                f, kt = b ^ c ^ d, k[3]
            a, b, c, d, e = (_rol32(a, 5) + f + e + kt + w[t]) & _M32, a, _rol32(b, 30), c, d
        h = [(x + y) & _M32 for x, y in zip(h, (a, b, c, d, e), strict=True)]
    return struct.pack(">5I", *h)


def test_sha1_round_constants_and_initial_words_reproduce_hashlib() -> None:
    for message in (b"", b"abc", bytes(range(200))):
        assert _sha1(message) == hashlib.sha1(message).digest()  # noqa: S324 — a KAT, not a use


# RIPEMD-160's message-word order and rotation schedule (Dobbertin, Bosselaers,
# Preneel, Appendix A) — structure, not the constants under test.
_RMD_R = [
    *range(16),
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
]  # fmt: skip
_RMD_RP = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
]  # fmt: skip
_RMD_S = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
]  # fmt: skip
_RMD_SP = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
]  # fmt: skip


def _rmd_f(j: int, x: int, y: int, z: int) -> int:
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | (~x & z)
    if j < 48:
        return (x | ~y) ^ z
    if j < 64:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def _ripemd160(message: bytes) -> bytes:
    left, right = _d.compute_ripemd160_round_constants()
    h = list(_d.compute_md_family_initial_words())
    data = _md_pad(message, big_endian=False)
    for off in range(0, len(data), 64):
        x = struct.unpack("<16I", data[off : off + 64])
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            sl = (al + _rmd_f(j, bl, cl, dl) + x[_RMD_R[j]] + left[j // 16]) & _M32
            t = (_rol32(sl, _RMD_S[j]) + el) & _M32
            al, el, dl, cl, bl = el, dl, _rol32(cl, 10), bl, t
            sr = (ar + _rmd_f(79 - j, br, cr, dr) + x[_RMD_RP[j]] + right[j // 16]) & _M32
            t = (_rol32(sr, _RMD_SP[j]) + er) & _M32
            ar, er, dr, cr, br = er, dr, _rol32(cr, 10), br, t
        t = (h[1] + cl + dr) & _M32
        h = [
            t,
            (h[2] + dl + er) & _M32,
            (h[3] + el + ar) & _M32,
            (h[4] + al + br) & _M32,
            (h[0] + bl + cr) & _M32,
        ]
    return struct.pack("<5I", *h)


def test_ripemd160_round_constants_reproduce_hashlib() -> None:
    for message in (b"", b"abc", bytes(range(200))):
        assert _ripemd160(message) == hashlib.new("ripemd160", message).digest()


def _sha256(message: bytes, iv: tuple[int, ...]) -> bytes:
    raw = _d.compute_sha256_round_constants()
    k = [int.from_bytes(raw[i : i + 4], "little") for i in range(0, 256, 4)]

    def rotr(v: int, n: int) -> int:
        return ((v >> n) | (v << (32 - n))) & _M32

    h = list(iv)
    data = _md_pad(message, big_endian=True)
    for off in range(0, len(data), 64):
        w = list(struct.unpack(">16I", data[off : off + 64]))
        for t in range(16, 64):
            s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >> 3)
            s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >> 10)
            w.append((w[t - 16] + s0 + w[t - 7] + s1) & _M32)
        a, b, c, d, e, f, g, hh = h
        for t in range(64):
            choose = (e & f) ^ (~e & g)
            t1 = hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + choose + k[t] + w[t]
            t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))
            hh, g, f, e, d, c, b, a = g, f, e, (d + t1) & _M32, c, b, a, (t1 + t2) & _M32
        h = [(x + y) & _M32 for x, y in zip(h, (a, b, c, d, e, f, g, hh), strict=True)]
    return struct.pack(">8I", *h)


def test_sha224_initial_words_reproduce_hashlib() -> None:
    iv = _d.compute_sha224_initial_words()
    for message in (b"", b"abc", bytes(range(200))):
        assert _sha256(message, iv)[:28] == hashlib.sha224(message).digest()


def test_sha512t_initial_words_reproduce_hashlib() -> None:
    for t, name in ((224, "sha512_224"), (256, "sha512_256")):
        iv = _d.compute_sha512t_initial_words(t)
        message = b"abc"
        block = message + b"\x80" + b"\x00" * (111 - len(message)) + (24).to_bytes(16, "big")
        state = _d._sha512_compress(list(iv), block)
        digest = b"".join(w.to_bytes(8, "big") for w in state)[: t // 8]
        assert digest == hashlib.new(name, message).digest()


def _siphash24(key: bytes, message: bytes) -> int:
    m64 = (1 << 64) - 1

    def rotl(v: int, n: int) -> int:
        return ((v << n) | (v >> (64 - n))) & m64

    k0, k1 = struct.unpack("<2Q", key)
    c0, c1, c2, c3 = _d.compute_siphash_initial_words()
    v: list[int] = [k0 ^ c0, k1 ^ c1, k0 ^ c2, k1 ^ c3]

    def rounds(n: int) -> None:
        for _ in range(n):
            v[0] = (v[0] + v[1]) & m64
            v[1] = rotl(v[1], 13) ^ v[0]
            v[0] = rotl(v[0], 32)
            v[2] = (v[2] + v[3]) & m64
            v[3] = rotl(v[3], 16) ^ v[2]
            v[0] = (v[0] + v[3]) & m64
            v[3] = rotl(v[3], 21) ^ v[0]
            v[2] = (v[2] + v[1]) & m64
            v[1] = rotl(v[1], 17) ^ v[2]
            v[2] = rotl(v[2], 32)

    tail = len(message) % 8
    for i in range(0, len(message) - tail, 8):
        (m,) = struct.unpack("<Q", message[i : i + 8])
        v[3] ^= m
        rounds(2)
        v[0] ^= m
    last = int.from_bytes(message[len(message) - tail :], "little") | ((len(message) & 0xFF) << 56)
    v[3] ^= last
    rounds(2)
    v[0] ^= last
    v[2] ^= 0xFF
    rounds(4)
    return v[0] ^ v[1] ^ v[2] ^ v[3]


def test_siphash_initial_words_reproduce_the_papers_test_vector() -> None:
    """SipHash paper, Appendix A: key 00..0f, message 00..0e."""
    assert _siphash24(bytes(range(16)), bytes(range(15))) == 0xA129CA6149BE45E5


def test_poly1305_clamp_words_reproduce_cryptography() -> None:
    from cryptography.hazmat.primitives.poly1305 import Poly1305

    (lo, hi), limbs = _d.compute_poly1305_clamp_words()
    clamp = lo | (hi << 64)
    assert sum(limb << (26 * i) for i, limb in enumerate(limbs)) == clamp
    key = bytes(range(32, 64))
    message = b"Cryptographic Forum Research Group"
    r = int.from_bytes(key[:16], "little") & clamp
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(message), 16):
        acc = (acc + int.from_bytes(message[i : i + 16] + b"\x01", "little")) * r % p
    tag = ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")
    assert tag == Poly1305.generate_tag(key, message)
