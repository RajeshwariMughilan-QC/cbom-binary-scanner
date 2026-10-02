"""Straightforward reference implementations used only to prove constant tables.

A table in `spec_tables_generated` is claimed to be a *real algorithm's*
constant. The only convincing proof is to run the algorithm with it and match
an independent answer: a library (`hashlib`, `cryptography`, Cryptodome) where
one exists, otherwise the specification's own test vectors. These
implementations are written from the specifications, optimise nothing, and are
deliberately not part of the shipped package.
"""

from __future__ import annotations

import struct
from collections.abc import Sequence

# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------


def _rol(x: int, n: int, bits: int) -> int:
    n %= bits
    mask = (1 << bits) - 1
    return ((x << n) | (x >> (bits - n))) & mask


def _ror(x: int, n: int, bits: int) -> int:
    return _rol(x, bits - (n % bits), bits)


def words_from_be(data: bytes, width: int) -> tuple[int, ...]:
    return tuple(int.from_bytes(data[i : i + width], "big") for i in range(0, len(data), width))


# ---------------------------------------------------------------------------
# RC2 (RFC 2268)
# ---------------------------------------------------------------------------


def rc2_encrypt(key: bytes, block: bytes, pitable: bytes, effective_bits: int = 1024) -> bytes:
    t = len(key)
    t8 = (effective_bits + 7) // 8
    tm = 0xFF >> (8 * t8 - effective_bits)
    lbytes = list(key) + [0] * (128 - t)
    for i in range(t, 128):
        lbytes[i] = pitable[(lbytes[i - 1] + lbytes[i - t]) & 0xFF]
    lbytes[128 - t8] = pitable[lbytes[128 - t8] & tm]
    for i in range(127 - t8, -1, -1):
        lbytes[i] = pitable[lbytes[i + 1] ^ lbytes[i + t8]]
    k = [lbytes[2 * i] | (lbytes[2 * i + 1] << 8) for i in range(64)]
    r = list(struct.unpack("<4H", block))
    j = 0

    def mix() -> None:
        nonlocal j
        shifts = (1, 2, 3, 5)
        for i in range(4):
            r[i] = (
                r[i]
                + k[j]
                + (r[(i - 1) % 4] & r[(i - 2) % 4])
                + ((~r[(i - 1) % 4]) & r[(i - 3) % 4])
            ) & 0xFFFF
            j += 1
            r[i] = _rol(r[i], shifts[i], 16)

    def mash() -> None:
        for i in range(4):
            r[i] = (r[i] + k[r[(i - 1) % 4] & 63]) & 0xFFFF

    for _ in range(5):
        mix()
    mash()
    for _ in range(6):
        mix()
    mash()
    for _ in range(5):
        mix()
    return struct.pack("<4H", *r)


# ---------------------------------------------------------------------------
# SEED (RFC 4269)
# ---------------------------------------------------------------------------


def seed_encrypt(key: bytes, block: bytes, ss: Sequence[Sequence[int]], kc: Sequence[int]) -> bytes:
    mask = 0xFFFFFFFF

    def g(x: int) -> int:
        return (
            ss[0][x & 0xFF]
            ^ ss[1][(x >> 8) & 0xFF]
            ^ ss[2][(x >> 16) & 0xFF]
            ^ ss[3][(x >> 24) & 0xFF]
        )

    k0, k1, k2, k3 = struct.unpack(">4I", key)
    round_keys = []
    for i in range(16):
        round_keys.append((g((k0 + k2 - kc[i]) & mask), g((k1 - k3 + kc[i]) & mask)))
        if i % 2 == 0:
            pair = _ror((k0 << 32) | k1, 8, 64)
            k0, k1 = pair >> 32, pair & mask
        else:
            pair = _rol((k2 << 32) | k3, 8, 64)
            k2, k3 = pair >> 32, pair & mask

    def f(ki: tuple[int, int], r: int) -> int:
        r0, r1 = r >> 32, r & mask
        a = r0 ^ ki[0]
        x = a ^ r1 ^ ki[1]
        y1 = g(x)
        y2 = g((y1 + a) & mask)
        y3 = g((y2 + y1) & mask)
        return (((y3 + y2) & mask) << 32) | y3

    left, right = struct.unpack(">2Q", block)
    for i in range(15):
        left, right = right, left ^ f(round_keys[i], right)
    left ^= f(round_keys[15], right)
    return struct.pack(">2Q", left, right)


# ---------------------------------------------------------------------------
# ARIA-128 (RFC 5794)
# ---------------------------------------------------------------------------

# y_i as the set of x_j XORed, parsed by the test from the RFC's own equations.


def aria128_encrypt(
    key: bytes,
    block: bytes,
    sb: tuple[bytes, bytes, bytes, bytes],
    diffusion: Sequence[Sequence[int]],
    constants: Sequence[int],
) -> bytes:
    sb1, sb2, sb3, sb4 = sb

    def sl1(x: bytes) -> bytes:
        boxes = (sb1, sb2, sb3, sb4)
        return bytes(boxes[i % 4][x[i]] for i in range(16))

    def sl2(x: bytes) -> bytes:
        boxes = (sb3, sb4, sb1, sb2)
        return bytes(boxes[i % 4][x[i]] for i in range(16))

    def diff(x: bytes) -> bytes:
        out = bytearray(16)
        for i, row in enumerate(diffusion):
            value = 0
            for j in row:
                value ^= x[j]
            out[i] = value
        return bytes(out)

    def xor(a: bytes, b: bytes) -> bytes:
        return bytes(p ^ q for p, q in zip(a, b, strict=True))

    def fo(d: bytes, rk: bytes) -> bytes:
        return diff(sl1(xor(d, rk)))

    def fe(d: bytes, rk: bytes) -> bytes:
        return diff(sl2(xor(d, rk)))

    def rot(x: bytes, n: int) -> bytes:  # rotate the 128-bit string right by n (left if n < 0)
        value = int.from_bytes(x, "big")
        return (_ror(value, n, 128) if n >= 0 else _rol(value, -n, 128)).to_bytes(16, "big")

    ck = [c.to_bytes(16, "big") for c in constants]
    kl, kr = key[:16], bytes(16)
    w0 = kl
    w1 = xor(fo(w0, ck[0]), kr)
    w2 = xor(fe(w1, ck[1]), w0)
    w3 = xor(fo(w2, ck[2]), w1)
    ek = [
        xor(w0, rot(w1, 19)),
        xor(w1, rot(w2, 19)),
        xor(w2, rot(w3, 19)),
        xor(rot(w0, 19), w3),
        xor(w0, rot(w1, 31)),
        xor(w1, rot(w2, 31)),
        xor(w2, rot(w3, 31)),
        xor(rot(w0, 31), w3),
        xor(w0, rot(w1, -61)),
        xor(w1, rot(w2, -61)),
        xor(w2, rot(w3, -61)),
        xor(rot(w0, -61), w3),
        xor(w0, rot(w1, -31)),
    ]
    state = block
    for rnd in range(11):
        state = fo(state, ek[rnd]) if rnd % 2 == 0 else fe(state, ek[rnd])
    return xor(sl2(xor(state, ek[11])), ek[12])


# ---------------------------------------------------------------------------
# Camellia-128 (RFC 3713)
# ---------------------------------------------------------------------------


def camellia128_encrypt(
    key: bytes,
    block: bytes,
    sboxes: tuple[bytes, bytes, bytes, bytes],
    sigma: Sequence[int],
) -> bytes:
    s1, s2, s3, s4 = sboxes
    m64 = (1 << 64) - 1
    m128 = (1 << 128) - 1

    def f(f_in: int, ke: int) -> int:
        x = f_in ^ ke
        t = [(x >> (56 - 8 * i)) & 0xFF for i in range(8)]
        t[0], t[1], t[2], t[3] = s1[t[0]], s2[t[1]], s3[t[2]], s4[t[3]]
        t[4], t[5], t[6], t[7] = s2[t[4]], s3[t[5]], s4[t[6]], s1[t[7]]
        t1, t2, t3, t4, t5, t6, t7, t8 = t
        y = (
            t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8,
            t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8,
            t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8,
            t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7,
            t1 ^ t2 ^ t6 ^ t7 ^ t8,
            t2 ^ t3 ^ t5 ^ t7 ^ t8,
            t3 ^ t4 ^ t5 ^ t6 ^ t8,
            t1 ^ t4 ^ t5 ^ t6 ^ t7,
        )
        out = 0
        for v in y:
            out = (out << 8) | v
        return out

    def fl(fl_in: int, ke: int) -> int:
        x1, x2 = fl_in >> 32, fl_in & 0xFFFFFFFF
        k1, k2 = ke >> 32, ke & 0xFFFFFFFF
        x2 ^= _rol(x1 & k1, 1, 32)
        x1 ^= x2 | k2
        return (x1 << 32) | x2

    def flinv(fl_in: int, ke: int) -> int:
        y1, y2 = fl_in >> 32, fl_in & 0xFFFFFFFF
        k1, k2 = ke >> 32, ke & 0xFFFFFFFF
        y1 ^= y2 | k2
        y2 ^= _rol(y1 & k1, 1, 32)
        return (y1 << 32) | y2

    kl = int.from_bytes(key, "big")
    kr = 0
    d1 = (kl ^ kr) >> 64
    d2 = (kl ^ kr) & m64
    d2 ^= f(d1, sigma[0])
    d1 ^= f(d2, sigma[1])
    d1 ^= kl >> 64
    d2 ^= kl & m64
    d2 ^= f(d1, sigma[2])
    d1 ^= f(d2, sigma[3])
    ka = (d1 << 64) | d2

    def hi(x: int, n: int) -> int:
        return _rol(x, n, 128) >> 64

    def lo(x: int, n: int) -> int:
        return _rol(x, n, 128) & m64

    kw = (hi(kl, 0), lo(kl, 0), hi(ka, 111), lo(ka, 111))
    k = (
        hi(ka, 0), lo(ka, 0), hi(kl, 15), lo(kl, 15), hi(ka, 15), lo(ka, 15),
        hi(kl, 45), lo(kl, 45), hi(ka, 45), lo(kl, 60), hi(ka, 60), lo(ka, 60),
        hi(kl, 94), lo(kl, 94), hi(ka, 94), lo(ka, 94), hi(kl, 111), lo(kl, 111),
    )  # fmt: skip
    ke = (hi(ka, 30), lo(ka, 30), hi(kl, 77), lo(kl, 77))
    assert kl <= m128
    m = int.from_bytes(block, "big")
    d1, d2 = m >> 64, m & m64
    d1 ^= kw[0]
    d2 ^= kw[1]
    for i in range(18):
        if i % 2 == 0:
            d2 ^= f(d1, k[i])
        else:
            d1 ^= f(d2, k[i])
        if i in (5, 11):
            d1 = fl(d1, ke[(i // 6) * 2])
            d2 = flinv(d2, ke[(i // 6) * 2 + 1])
    d2 ^= kw[2]
    d1 ^= kw[3]
    return ((d2 << 64) | d1).to_bytes(16, "big")


# ---------------------------------------------------------------------------
# SM3 (draft-sca-cfrg-sm3)
# ---------------------------------------------------------------------------


def sm3_digest(data: bytes, iv: Sequence[int], t: Sequence[int]) -> bytes:
    m32 = 0xFFFFFFFF

    def p0(x: int) -> int:
        return x ^ _rol(x, 9, 32) ^ _rol(x, 17, 32)

    def p1(x: int) -> int:
        return x ^ _rol(x, 15, 32) ^ _rol(x, 23, 32)

    length = len(data) * 8
    padded = data + b"\x80" + bytes((55 - len(data)) % 64) + length.to_bytes(8, "big")
    v = list(iv)
    for off in range(0, len(padded), 64):
        w = list(struct.unpack(">16I", padded[off : off + 64]))
        for j in range(16, 68):
            w.append(
                p1(w[j - 16] ^ w[j - 9] ^ _rol(w[j - 3], 15, 32))
                ^ _rol(w[j - 13], 7, 32)
                ^ w[j - 6]
            )
        w1 = [w[j] ^ w[j + 4] for j in range(64)]
        a, b, c, d, e, f, g, h = v
        for j in range(64):
            tj = t[0] if j < 16 else t[1]
            ss1 = _rol((_rol(a, 12, 32) + e + _rol(tj, j % 32, 32)) & m32, 7, 32)
            ss2 = ss1 ^ _rol(a, 12, 32)
            if j < 16:
                ff, gg = a ^ b ^ c, e ^ f ^ g
            else:
                ff, gg = (a & b) | (a & c) | (b & c), (e & f) | (~e & m32 & g)
            tt1 = (ff + d + ss2 + w1[j]) & m32
            tt2 = (gg + h + ss1 + w[j]) & m32
            d, c, b, a = c, _rol(b, 9, 32), a, tt1
            h, g, f, e = g, _rol(f, 19, 32), e, p0(tt2)
        v = [x ^ y for x, y in zip(v, (a, b, c, d, e, f, g, h), strict=True)]
    return struct.pack(">8I", *v)


# ---------------------------------------------------------------------------
# RIPEMD-160 (Dobbertin, Bosselaers, Preneel 1996)
# ---------------------------------------------------------------------------

# Shift amounts s and s' of the paper (page "amount for rotate left").
RIPEMD_S = (
    (11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8),
    (7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12),
    (11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5),
    (11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12),
    (9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6),
)
RIPEMD_S_PRIME = (
    (8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6),
    (9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11),
    (9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5),
    (15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8),
    (8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11),
)
_RHO = (7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8)


def ripemd160_digest(data: bytes, k_left: Sequence[int], k_right: Sequence[int]) -> bytes:
    m32 = 0xFFFFFFFF
    # Message-word order: left line rho^n, right line rho^n o pi, with pi(i) = 9i + 5 mod 16.
    r_left: list[int] = []
    r_right: list[int] = []
    left_perm = list(range(16))
    right_perm = [(9 * i + 5) % 16 for i in range(16)]
    for _ in range(5):
        r_left += left_perm
        r_right += right_perm
        left_perm = [_RHO[v] for v in left_perm]
        right_perm = [_RHO[v] for v in right_perm]

    def f(j: int, x: int, y: int, z: int) -> int:
        stage = j // 16
        if stage == 0:
            return x ^ y ^ z
        if stage == 1:
            return (x & y) | (~x & m32 & z)
        if stage == 2:
            return (x | (~y & m32)) ^ z
        if stage == 3:
            return (x & z) | (y & (~z & m32))
        return x ^ (y | (~z & m32))

    padded = data + b"\x80" + bytes((55 - len(data)) % 64) + (len(data) * 8).to_bytes(8, "little")
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    for off in range(0, len(padded), 64):
        x = struct.unpack("<16I", padded[off : off + 64])
        a, b, c, d, e = h
        a2, b2, c2, d2, e2 = h
        for j in range(80):
            t = (a + f(j, b, c, d) + x[r_left[j]] + k_left[j // 16]) & m32
            t = (_rol(t, RIPEMD_S[j // 16][j % 16], 32) + e) & m32
            a, e, d, c, b = e, d, _rol(c, 10, 32), b, t
            t = (a2 + f(79 - j, b2, c2, d2) + x[r_right[j]] + k_right[j // 16]) & m32
            t = (_rol(t, RIPEMD_S_PRIME[j // 16][j % 16], 32) + e2) & m32
            a2, e2, d2, c2, b2 = e2, d2, _rol(c2, 10, 32), b2, t
        t = (h[1] + c + d2) & m32
        h = [
            t,
            (h[2] + d + e2) & m32,
            (h[3] + e + a2) & m32,
            (h[4] + a + b2) & m32,
            (h[0] + b + c2) & m32,
        ]
    return struct.pack("<5I", *h)


# ---------------------------------------------------------------------------
# BLAKE2b (RFC 7693) with SIGMA from the table under test
# ---------------------------------------------------------------------------


_BLAKE2_G_ORDER = (
    (0, 4, 8, 12),
    (1, 5, 9, 13),
    (2, 6, 10, 14),
    (3, 7, 11, 15),
    (0, 5, 10, 15),
    (1, 6, 11, 12),
    (2, 7, 8, 13),
    (3, 4, 9, 14),
)


def _blake2b_g(v: list[int], a: int, b: int, c: int, d: int, x: int, y: int) -> None:
    m64 = (1 << 64) - 1
    v[a] = (v[a] + v[b] + x) & m64
    v[d] = _ror(v[d] ^ v[a], 32, 64)
    v[c] = (v[c] + v[d]) & m64
    v[b] = _ror(v[b] ^ v[c], 24, 64)
    v[a] = (v[a] + v[b] + y) & m64
    v[d] = _ror(v[d] ^ v[a], 16, 64)
    v[c] = (v[c] + v[d]) & m64
    v[b] = _ror(v[b] ^ v[c], 63, 64)


def blake2b_digest(data: bytes, sigma: bytes, iv: Sequence[int], digest_size: int = 64) -> bytes:
    m64 = (1 << 64) - 1
    h = list(iv)
    h[0] ^= 0x01010000 ^ digest_size
    blocks = [data[i : i + 128] for i in range(0, len(data), 128)] or [b""]
    t = 0
    for index, chunk in enumerate(blocks):
        t += len(chunk)
        m = struct.unpack("<16Q", chunk.ljust(128, b"\0"))
        v = h + list(iv)
        v[12] ^= t & m64
        if index == len(blocks) - 1:
            v[14] ^= m64
        for rnd in range(12):
            s = sigma[(rnd % 10) * 16 : (rnd % 10) * 16 + 16]
            for k, (a, b, c, d) in enumerate(_BLAKE2_G_ORDER):
                _blake2b_g(v, a, b, c, d, m[s[2 * k]], m[s[2 * k + 1]])
        h = [h[i] ^ v[i] ^ v[i + 8] for i in range(8)]
    return struct.pack("<8Q", *h)[:digest_size]


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Whirlpool (2003 tweak) using the C0 table and round constants under test
# ---------------------------------------------------------------------------


def whirlpool_digest(data: bytes, c0: Sequence[int], rc: Sequence[int]) -> bytes:
    m64 = (1 << 64) - 1
    tables = [[_ror(w, 8 * i, 64) for w in c0] for i in range(8)]

    def round_fn(src: list[int], key: int) -> list[int]:
        out = []
        for i in range(8):
            word = 0
            for t in range(8):
                word ^= tables[t][(src[(i - t) % 8] >> (56 - 8 * t)) & 0xFF]
            out.append(word ^ (key if i == 0 else 0))
        return out

    length = len(data) * 8
    padded = data + b"\x80"
    padded += bytes((32 - len(padded)) % 64)
    padded += length.to_bytes(32, "big")
    h = [0] * 8
    for off in range(0, len(padded), 64):
        block = [int.from_bytes(padded[off + 8 * i : off + 8 * i + 8], "big") for i in range(8)]
        k = list(h)
        state = [block[i] ^ k[i] for i in range(8)]
        for r in range(10):
            k = round_fn(k, rc[r])
            state = round_fn(state, 0)
            state = [(state[i] ^ k[i]) & m64 for i in range(8)]
        h = [h[i] ^ state[i] ^ block[i] for i in range(8)]
    return b"".join(w.to_bytes(8, "big") for w in h)


# ---------------------------------------------------------------------------
# GOST R 34.11-2012 "Streebog" (RFC 6986)
# ---------------------------------------------------------------------------


def streebog_digest(
    data: bytes,
    pi: bytes,
    tau: bytes,
    a_rows: Sequence[int],
    c_consts: Sequence[int],
    digest_bits: int = 512,
) -> bytes:
    mask512 = (1 << 512) - 1

    def lps(value: int) -> int:
        raw = value.to_bytes(64, "little")
        s = bytes(pi[b] for b in raw)
        p = bytes(s[tau[i]] for i in range(64))
        out = 0
        for j in range(8):
            chunk = int.from_bytes(p[8 * j : 8 * j + 8], "little")
            acc = 0
            for bit in range(64):
                if (chunk >> bit) & 1:
                    acc ^= a_rows[63 - bit]
            out |= acc << (64 * j)
        return out

    def e(k: int, m: int) -> int:
        state = m ^ k
        for i in range(12):
            state = lps(state)
            k = lps(k ^ c_consts[i])
            state ^= k
        return state

    def g(n: int, h: int, m: int) -> int:
        return e(lps(h ^ n), m) ^ h ^ m

    h = 0 if digest_bits == 512 else int.from_bytes(b"\x01" * 64, "little")
    n = 0
    sigma = 0
    message = int.from_bytes(data, "little")
    remaining = len(data) * 8
    while remaining >= 512:
        m = message & mask512
        h = g(n, h, m)
        n = (n + 512) & mask512
        sigma = (sigma + m) & mask512
        message >>= 512
        remaining -= 512
    m = (1 << remaining) | message
    h = g(n, h, m)
    n = (n + remaining) & mask512
    sigma = (sigma + m) & mask512
    h = g(0, h, n)
    h = g(0, h, sigma)
    out = h.to_bytes(64, "big")
    return out if digest_bits == 512 else out[:32]


# ---------------------------------------------------------------------------
# Kuznyechik, GOST R 34.12-2015 (RFC 7801)
# ---------------------------------------------------------------------------


def _kuz_mul(a: int, b: int) -> int:
    product = 0
    while b:
        if b & 1:
            product ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x1C3  # x^8 + x^7 + x^6 + x + 1
        b >>= 1
    return product


def kuznyechik_encrypt(key: bytes, block: bytes, pi: bytes, linear: bytes) -> bytes:
    """`linear` lists the l-function coefficients for a_15 .. a_0."""

    def r_step(a: list[int]) -> list[int]:  # a[0] is a_0
        acc = 0
        for i in range(16):
            acc ^= _kuz_mul(a[i], linear[15 - i])
        return [*a[1:], acc]  # (l || a_15 .. a_1) with a_15 the first element listed last here

    def l_fn(a: list[int]) -> list[int]:
        for _ in range(16):
            a = r_step(a)
        return a

    def s_fn(a: list[int]) -> list[int]:
        return [pi[x] for x in a]

    def to_list(b: bytes) -> list[int]:  # b is most-significant byte first
        return list(reversed(b))

    def to_bytes(a: list[int]) -> bytes:
        return bytes(reversed(a))

    def lsx(k: list[int], a: list[int]) -> list[int]:
        return l_fn(s_fn([x ^ y for x, y in zip(a, k, strict=True)]))

    constants = []
    for i in range(1, 33):
        vec = [0] * 16
        vec[0] = i
        constants.append(l_fn(vec))
    k1, k2 = to_list(key[:16]), to_list(key[16:])
    round_keys = [k1, k2]
    for i in range(4):
        for j in range(8):
            c = constants[8 * i + j]
            k1, k2 = [x ^ y for x, y in zip(lsx(c, k1), k2, strict=True)], k1
        round_keys += [k1, k2]
    state = to_list(block)
    for i in range(9):
        state = lsx(round_keys[i], state)
    state = [x ^ y for x, y in zip(state, round_keys[9], strict=True)]
    return to_bytes(state)


# ---------------------------------------------------------------------------
# GOST 28147-89 / Magma, S-box set under test
# ---------------------------------------------------------------------------


def gost_feistel(keys: Sequence[int], n1: int, n2: int, sbox: bytes) -> tuple[int, int]:
    """32 rounds of GOST 28147-89 / Magma with `keys` in the order the first
    eight rounds use them. `sbox` is 128 bytes: box k (0 = least significant
    nibble), entry x, one nibble per byte. Returns the final (N1, N2)."""

    def step(n: int, subkey: int) -> int:
        t = (n + subkey) & 0xFFFFFFFF
        out = 0
        for k in range(8):
            out |= sbox[k * 16 + ((t >> (4 * k)) & 0xF)] << (4 * k)
        return _rol(out, 11, 32)

    order = [*range(8), *range(8), *range(8), *range(7, -1, -1)]
    for i in order[:31]:
        n1, n2 = n2 ^ step(n1, keys[i]), n1
    n2 ^= step(n1, keys[order[31]])
    return n1, n2


# ---------------------------------------------------------------------------
# Salsa20 and ChaCha20 cores (Bernstein; RFC 8439 §2.3) with the constants under test
# ---------------------------------------------------------------------------


def salsa20_block(key: bytes, nonce: bytes, counter: int, sigma_or_tau: bytes) -> bytes:
    c = struct.unpack("<4I", sigma_or_tau)
    k = struct.unpack(f"<{len(key) // 4}I", key)
    k2 = k[4:] if len(key) == 32 else k
    n = struct.unpack("<2I", nonce)
    x = [
        c[0], *k[:4], c[1], *n, counter & 0xFFFFFFFF, counter >> 32, c[2], *k2[:4], c[3],
    ]  # fmt: skip
    z = list(x)

    def qr(a: int, b: int, c_: int, d: int) -> None:
        z[b] ^= _rol((z[a] + z[d]) & 0xFFFFFFFF, 7, 32)
        z[c_] ^= _rol((z[b] + z[a]) & 0xFFFFFFFF, 9, 32)
        z[d] ^= _rol((z[c_] + z[b]) & 0xFFFFFFFF, 13, 32)
        z[a] ^= _rol((z[d] + z[c_]) & 0xFFFFFFFF, 18, 32)

    for _ in range(10):
        qr(0, 4, 8, 12)
        qr(5, 9, 13, 1)
        qr(10, 14, 2, 6)
        qr(15, 3, 7, 11)
        qr(0, 1, 2, 3)
        qr(5, 6, 7, 4)
        qr(10, 11, 8, 9)
        qr(15, 12, 13, 14)
    return struct.pack("<16I", *((a + b) & 0xFFFFFFFF for a, b in zip(z, x, strict=True)))


def chacha20_block(key: bytes, counter: int, nonce: bytes, sigma: bytes) -> bytes:
    x = [
        *struct.unpack("<4I", sigma),
        *struct.unpack("<8I", key),
        counter,
        *struct.unpack("<3I", nonce),
    ]
    z = list(x)

    def qr(a: int, b: int, c: int, d: int) -> None:
        z[a] = (z[a] + z[b]) & 0xFFFFFFFF
        z[d] = _rol(z[d] ^ z[a], 16, 32)
        z[c] = (z[c] + z[d]) & 0xFFFFFFFF
        z[b] = _rol(z[b] ^ z[c], 12, 32)
        z[a] = (z[a] + z[b]) & 0xFFFFFFFF
        z[d] = _rol(z[d] ^ z[a], 8, 32)
        z[c] = (z[c] + z[d]) & 0xFFFFFFFF
        z[b] = _rol(z[b] ^ z[c], 7, 32)

    for _ in range(10):
        qr(0, 4, 8, 12)
        qr(1, 5, 9, 13)
        qr(2, 6, 10, 14)
        qr(3, 7, 11, 15)
        qr(0, 5, 10, 15)
        qr(1, 6, 11, 12)
        qr(2, 7, 8, 13)
        qr(3, 4, 9, 14)
    return struct.pack("<16I", *((a + b) & 0xFFFFFFFF for a, b in zip(z, x, strict=True)))
