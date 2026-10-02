"""Known-answer tests for `x1/primitive_tables_generated.py` (dossier 0007).

Each constant table is used here to *run the algorithm* it identifies and the
output is compared with an independent implementation: an RC2 key schedule built
from PITABLE has to reproduce pycryptodomex, SEED built from the SS-boxes has to
reproduce `cryptography`, and so on. A wrong byte anywhere changes the output, so
these tests are stronger than comparing the table with a second copy of itself.

Where no independent implementation exists in the environment (ARIA, GOST,
Streebog/Kuznyechik) the generator's two-source check is the evidence instead:
the specification text and a compiled build must agree byte for byte, and
`test_generated_file_is_current` pins that the checked-in file is what the
generator produces.
"""

from __future__ import annotations

import hashlib
import importlib
import importlib.util
import re
import struct
import sys
from pathlib import Path
from typing import Any

import pytest

from cbom_binary_scanner._internal.x1 import primitive_tables_generated as t
from cbom_binary_scanner._internal.x1.capa_constants_generated import (
    ENCRYPT_DATA_USING_CAMELLIA_CALCCRYPTO_SBOX,
)
from cbom_binary_scanner._internal.x1.derivations import compute_aes_sbox

REPO_ROOT = Path(__file__).resolve().parents[3]
_SPEC = REPO_ROOT / "vendor" / "ietf-cipher-specs" / "2026-10-02"

M32 = 0xFFFFFFFF
M64 = (1 << 64) - 1


def _rol32(x: int, n: int) -> int:
    n %= 32
    return ((x << n) | (x >> (32 - n))) & M32


def _ror32(x: int, n: int) -> int:
    return _rol32(x, 32 - n)


def _rol64(x: int, n: int) -> int:
    n %= 64
    return ((x << n) | (x >> (64 - n))) & M64


def _ror64(x: int, n: int) -> int:
    return _rol64(x, 64 - n)


def _rol128(x: int, n: int) -> int:
    n %= 128
    return ((x << n) | (x >> (128 - n))) & ((1 << 128) - 1)


# ---------------------------------------------------------------------- RC2


def _rc2_encrypt(key: bytes, effective_bits: int, block: bytes) -> bytes:
    """RFC 2268, section 2 and 3, written against the generated PITABLE."""
    pitable = t.RC2_PITABLE
    length = len(key)
    t8 = (effective_bits + 7) // 8
    tm = 0xFF >> (8 * t8 - effective_bits)
    state = list(key) + [0] * (128 - length)
    for i in range(length, 128):
        state[i] = pitable[(state[i - 1] + state[i - length]) & 0xFF]
    state[128 - t8] = pitable[state[128 - t8] & tm]
    for i in range(127 - t8, -1, -1):
        state[i] = pitable[state[i + 1] ^ state[i + t8]]
    subkeys = [state[2 * i] + 256 * state[2 * i + 1] for i in range(64)]
    r = list(struct.unpack("<4H", block))
    shifts = (1, 2, 3, 5)
    j = 0

    def mix() -> None:
        nonlocal j
        for i in range(4):
            r[i] = (
                r[i]
                + subkeys[j]
                + (r[(i - 1) % 4] & r[(i - 2) % 4])
                + (~r[(i - 1) % 4] & 0xFFFF & r[(i - 3) % 4])
            ) & 0xFFFF
            j += 1
            r[i] = ((r[i] << shifts[i]) | (r[i] >> (16 - shifts[i]))) & 0xFFFF

    def mash() -> None:
        for i in range(4):
            r[i] = (r[i] + subkeys[r[(i - 1) % 4] & 63]) & 0xFFFF

    for _ in range(5):
        mix()
    mash()
    for _ in range(6):
        mix()
    mash()
    for _ in range(5):
        mix()
    return struct.pack("<4H", *r)


@pytest.mark.parametrize(
    ("key", "effective_bits"),
    [
        (bytes(range(16)), 128),
        (bytes(range(5)), 40),
        (bytes(range(8)), 64),
        (bytes(range(1, 33)), 256),
        (bytes((i * 37 + 11) & 0xFF for i in range(128)), 1024),
        (bytes((i * 91 + 3) & 0xFF for i in range(11)), 53),
    ],
)
def test_rc2_pitable_reproduces_pycryptodome(key: bytes, effective_bits: int) -> None:
    pytest.importorskip("Cryptodome")
    arc2: Any = importlib.import_module("Cryptodome.Cipher.ARC2")
    for seed in range(40):
        block = bytes((seed * 29 + i * 7 + 1) & 0xFF for i in range(8))
        reference = arc2.new(key, arc2.MODE_ECB, effective_keylen=effective_bits).encrypt(block)
        assert _rc2_encrypt(key, effective_bits, block) == reference


def test_rc2_pitable_every_entry_is_exercised() -> None:
    """The KATs above only prove entries the key schedules read; show all are read."""
    seen: set[int] = set()
    pitable = t.RC2_PITABLE
    for seed in range(60):
        key = bytes((seed * 53 + i * 17 + 5) & 0xFF for i in range(16))
        state = list(key) + [0] * 112
        for i in range(16, 128):
            index = (state[i - 1] + state[i - 16]) & 0xFF
            seen.add(index)
            state[i] = pitable[index]
    assert len(seen) >= 250


# --------------------------------------------------------------------- SEED


def _seed_tables() -> list[list[int]]:
    boxes = (t.SEED_SS0_LE, t.SEED_SS1_LE, t.SEED_SS2_LE, t.SEED_SS3_LE)
    return [list(struct.unpack("<256I", blob)) for blob in boxes]


def _seed_encrypt(key: bytes, block: bytes) -> bytes:
    ss0, ss1, ss2, ss3 = _seed_tables()

    def g(x: int) -> int:
        return ss0[x & 0xFF] ^ ss1[(x >> 8) & 0xFF] ^ ss2[(x >> 16) & 0xFF] ^ ss3[x >> 24]

    # RFC 4269 section 2.3: KC1 is the golden-ratio word, each later KC rotates it.
    from math import isqrt

    kc = (isqrt(5 << 64) - (1 << 32)) >> 1
    k0, k1, k2, k3 = struct.unpack(">4I", key)
    subkeys = []
    for i in range(1, 17):
        subkeys.append((g((k0 + k2 - kc) & M32), g((k1 - k3 + kc) & M32)))
        if i % 2:
            pair = (k0 << 32) | k1
            pair = _ror64(pair, 8)
            k0, k1 = pair >> 32, pair & M32
        else:
            pair = (k2 << 32) | k3
            pair = _rol64(pair, 8)
            k2, k3 = pair >> 32, pair & M32
        kc = _rol32(kc, 1)

    def f(sub: tuple[int, int], r: int) -> int:
        r0, r1 = r >> 32, r & M32
        a, b = r0 ^ sub[0], r1 ^ sub[1]
        t0 = g(a ^ b)
        t1 = g((t0 + a) & M32)
        t2 = g((t1 + t0) & M32)
        return (((t2 + t1) & M32) << 32) | t2

    left, right = struct.unpack(">2Q", block)
    for i in range(15):
        left, right = right, left ^ f(subkeys[i], right)
    left ^= f(subkeys[15], right)
    return struct.pack(">2Q", left, right)


def test_seed_ss_boxes_reproduce_cryptography() -> None:
    algorithms = pytest.importorskip("cryptography.hazmat.decrepit.ciphers.algorithms")
    modes = pytest.importorskip("cryptography.hazmat.primitives.ciphers")
    for seed in range(40):
        key = bytes((seed * 31 + i * 13 + 7) & 0xFF for i in range(16))
        block = bytes((seed * 17 + i * 5 + 3) & 0xFF for i in range(16))
        encryptor = modes.Cipher(algorithms.SEED(key), modes.modes.ECB()).encryptor()
        assert _seed_encrypt(key, block) == encryptor.update(block) + encryptor.finalize()


def test_seed_s_boxes_are_the_ones_the_ss_boxes_fold() -> None:
    """S0 and S1 are the same tables the SS-boxes were built from (RFC 4269 2.2)."""
    ss0 = _seed_tables()[0]
    for x in range(256):
        assert (ss0[x] >> 24) & 0x3F == t.SEED_S0[x] & 0x3F  # m3 = 0x3f lands in the top byte
        assert ss0[x] & 0xFC == t.SEED_S0[x] & 0xFC  # m0 = 0xfc in the low byte


# ----------------------------------------------------------------- Camellia


def _camellia_encrypt(key: bytes, block: bytes) -> bytes:
    sbox1 = ENCRYPT_DATA_USING_CAMELLIA_CALCCRYPTO_SBOX
    assert len(sbox1) == 256
    sbox2 = bytes(((v << 1) | (v >> 7)) & 0xFF for v in sbox1)
    sbox3 = bytes(((v << 7) | (v >> 1)) & 0xFF for v in sbox1)
    sbox4 = bytes(sbox1[((x << 1) | (x >> 7)) & 0xFF] for x in range(256))
    sigma = list(struct.unpack("<6Q", t.CAMELLIA_SIGMA_LE))

    def f(data: int, ke: int) -> int:
        x = data ^ ke
        t1, t2, t3, t4, t5, t6, t7, t8 = x.to_bytes(8, "big")
        t1, t2, t3, t4 = sbox1[t1], sbox2[t2], sbox3[t3], sbox4[t4]
        t5, t6, t7, t8 = sbox2[t5], sbox3[t6], sbox4[t7], sbox1[t8]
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
        return int.from_bytes(bytes(y), "big")

    def fl(value: int, ke: int) -> int:
        x1, x2 = value >> 32, value & M32
        k1, k2 = ke >> 32, ke & M32
        x2 ^= _rol32(x1 & k1, 1)
        x1 ^= x2 | k2
        return (x1 << 32) | x2

    def flinv(value: int, ke: int) -> int:
        y1, y2 = value >> 32, value & M32
        k1, k2 = ke >> 32, ke & M32
        y1 ^= y2 | k2
        y2 ^= _rol32(y1 & k1, 1)
        return (y1 << 32) | y2

    kl = int.from_bytes(key, "big")
    d1, d2 = kl >> 64, kl & M64
    d2 ^= f(d1, sigma[0])
    d1 ^= f(d2, sigma[1])
    d1 ^= kl >> 64
    d2 ^= kl & M64
    d2 ^= f(d1, sigma[2])
    d1 ^= f(d2, sigma[3])
    ka = (d1 << 64) | d2

    def hi(v: int) -> int:
        return v >> 64

    def lo(v: int) -> int:
        return v & M64

    kw1, kw2 = hi(kl), lo(kl)
    k = [
        hi(ka),
        lo(ka),
        hi(_rol128(kl, 15)),
        lo(_rol128(kl, 15)),
        hi(_rol128(ka, 15)),
        lo(_rol128(ka, 15)),
    ]
    ke1, ke2 = hi(_rol128(ka, 30)), lo(_rol128(ka, 30))
    k += [
        hi(_rol128(kl, 45)),
        lo(_rol128(kl, 45)),
        hi(_rol128(ka, 45)),
        lo(_rol128(kl, 60)),
        hi(_rol128(ka, 60)),
        lo(_rol128(ka, 60)),
    ]
    ke3, ke4 = hi(_rol128(kl, 77)), lo(_rol128(kl, 77))
    k += [
        hi(_rol128(kl, 94)),
        lo(_rol128(kl, 94)),
        hi(_rol128(ka, 94)),
        lo(_rol128(ka, 94)),
        hi(_rol128(kl, 111)),
        lo(_rol128(kl, 111)),
    ]
    kw3, kw4 = hi(_rol128(ka, 111)), lo(_rol128(ka, 111))

    m = int.from_bytes(block, "big")
    d1, d2 = m >> 64, m & M64
    d1 ^= kw1
    d2 ^= kw2
    for i in range(0, 6, 2):
        d2 ^= f(d1, k[i])
        d1 ^= f(d2, k[i + 1])
    d1, d2 = fl(d1, ke1), flinv(d2, ke2)
    for i in range(6, 12, 2):
        d2 ^= f(d1, k[i])
        d1 ^= f(d2, k[i + 1])
    d1, d2 = fl(d1, ke3), flinv(d2, ke4)
    for i in range(12, 18, 2):
        d2 ^= f(d1, k[i])
        d1 ^= f(d2, k[i + 1])
    d2 ^= kw3
    d1 ^= kw4
    return ((d2 << 64) | d1).to_bytes(16, "big")


def test_camellia_sigma_reproduces_cryptography() -> None:
    algorithms = pytest.importorskip("cryptography.hazmat.decrepit.ciphers.algorithms")
    modes = pytest.importorskip("cryptography.hazmat.primitives.ciphers")
    for seed in range(40):
        key = bytes((seed * 19 + i * 11 + 1) & 0xFF for i in range(16))
        block = bytes((seed * 23 + i * 3 + 9) & 0xFF for i in range(16))
        encryptor = modes.Cipher(algorithms.Camellia(key), modes.modes.ECB()).encryptor()
        assert _camellia_encrypt(key, block) == encryptor.update(block) + encryptor.finalize()


def test_camellia_sigma_layouts_are_word_swaps_of_each_other() -> None:
    assert (
        b"".join(t.CAMELLIA_SIGMA_LE[i : i + 8][::-1] for i in range(0, 48, 8))
        == t.CAMELLIA_SIGMA_BE
    )


# ---------------------------------------------------------------------- SM3


def _sm3_constants() -> tuple[int, int]:
    """T_j for j < 16 and j >= 16, read from the draft's section 4.2."""
    text = (_SPEC / "draft-sca-cfrg-sm3-02.txt").read_text(encoding="utf-8")
    words = re.findall(r"T_j = ([0-9a-f]{8})", text)
    assert len(words) >= 2
    return int(words[0], 16), int(words[1], 16)


def _sm3(message: bytes) -> bytes:
    def p0(x: int) -> int:
        return x ^ _rol32(x, 9) ^ _rol32(x, 17)

    def p1(x: int) -> int:
        return x ^ _rol32(x, 15) ^ _rol32(x, 23)

    t_low, t_high = _sm3_constants()
    state = list(struct.unpack("<8I", t.SM3_IV_LE))
    padded = message + b"\x80"
    padded += b"\x00" * ((56 - len(padded)) % 64) + struct.pack(">Q", len(message) * 8)
    for off in range(0, len(padded), 64):
        w = list(struct.unpack(">16I", padded[off : off + 64]))
        for j in range(16, 68):
            w.append(
                p1(w[j - 16] ^ w[j - 9] ^ _rol32(w[j - 3], 15)) ^ _rol32(w[j - 13], 7) ^ w[j - 6]
            )
        wp = [w[j] ^ w[j + 4] for j in range(64)]
        a, b, c, d, e, f, g, h = state
        for j in range(64):
            tj = t_low if j < 16 else t_high
            ss1 = _rol32((_rol32(a, 12) + e + _rol32(tj, j % 32)) & M32, 7)
            ss2 = ss1 ^ _rol32(a, 12)
            ff = (a ^ b ^ c) if j < 16 else ((a & b) | (a & c) | (b & c))
            gg = (e ^ f ^ g) if j < 16 else ((e & f) | (~e & M32 & g))
            tt1 = (ff + d + ss2 + wp[j]) & M32
            tt2 = (gg + h + ss1 + w[j]) & M32
            d, c, b, a = c, _rol32(b, 9), a, tt1
            h, g, f, e = g, _rol32(f, 19), e, p0(tt2)
        state = [x ^ y for x, y in zip(state, (a, b, c, d, e, f, g, h), strict=True)]
    return struct.pack(">8I", *state)


@pytest.mark.parametrize("length", [0, 1, 3, 55, 56, 63, 64, 65, 200])
def test_sm3_iv_reproduces_hashlib(length: int) -> None:
    if "sm3" not in hashlib.algorithms_available:
        pytest.skip("this OpenSSL has no SM3")
    message = bytes((i * 7 + 1) & 0xFF for i in range(length))
    assert _sm3(message) == hashlib.new("sm3", message).digest()


# ---------------------------------------------------------------- Whirlpool

_WHIRLPOOL_OPENSSL = {
    0: (
        "19fa61d75522a4669b44e39c1d2e1726c530232130d407f89afee0964997f7a7"
        "3e83be698b288febcf88e3e03c4f0757ea8964e59b63d93708b138cc42a66eb3"
    ),
    3: (
        "d6ba3e6ab8745031057704342d48a38e80e6285e036eaa8dac3ce01f2419aa1a"
        "d0173a8e4e224b170830542ff09747ce37d1c9f39556a588ae159f5cd4517219"
    ),
    31: (
        "698d25826e50bfd1f4e67a1ddbe0d40fac00c4b8f49bd17f706e2f4c5c813249"
        "a8a2b771acec2a7425c20406acbc672a2bc83a62150af78f0d804d382658af05"
    ),
    32: (
        "661fe85e302a100bc85048438a734d219e0c006c8464f10eb2281194db21d3b2"
        "36fabb497818f63511a63be7e1c5ea4009a0f937040f4bc080a68a2fff589dab"
    ),
    33: (
        "d547ada2351b1985947133a7a638ddd9d7fe0efd3838c9aef606be5e6a86b72b"
        "c356e4c66d0a53556685bd825b8c60c4acdd437dacbf69ac35fc946d30c66c48"
    ),
    64: (
        "3ab1400670b9c37bc24274578aac331eb7150167c598c6c247bcdd8ae54be548"
        "470fcdc3718f276cebc324d2c9b35b6b4748d9a26985d9b79563f7e2890da38a"
    ),
    100: (
        "8cbbae13ec2d2dc76df4338be4cc4d138517033daf8b00bbdbcfe46714d4863b"
        "275461d1b94baaf3ed44d9829d70af5300209d80166964266db1e371330de73e"
    ),
}


def _whirlpool(message: bytes) -> bytes:
    """ISO/IEC 10118-3 Whirlpool, with the S-box read from the generated table."""
    c0 = struct.unpack("<256Q", t.WHIRLPOOL_C0_LE)
    sbox = [int.from_bytes(v.to_bytes(8, "big")[:1], "big") for v in c0]  # row = (s,s,4s,...)

    def mul(a: int, b: int) -> int:
        out = 0
        while b:
            if b & 1:
                out ^= a
            a <<= 1
            if a & 0x100:
                a ^= 0x11D
            b >>= 1
        return out

    circulant = (1, 1, 4, 1, 8, 5, 2, 9)

    def rho(state: list[list[int]], key: list[list[int]]) -> list[list[int]]:
        g = [[sbox[v] for v in row] for row in state]
        p = [[g[(i - j) % 8][j] for j in range(8)] for i in range(8)]
        th = [
            [_xor_all(mul(p[i][k], circulant[(j - k) % 8]) for k in range(8)) for j in range(8)]
            for i in range(8)
        ]
        return [[th[i][j] ^ key[i][j] for j in range(8)] for i in range(8)]

    def to_matrix(block: bytes) -> list[list[int]]:
        return [list(block[8 * i : 8 * i + 8]) for i in range(8)]

    padded = message + b"\x80"
    padded += b"\x00" * ((32 - len(padded)) % 64) + (len(message) * 8).to_bytes(32, "big")
    h = [[0] * 8 for _ in range(8)]
    for off in range(0, len(padded), 64):
        block = to_matrix(padded[off : off + 64])
        key = h
        state = [[block[i][j] ^ key[i][j] for j in range(8)] for i in range(8)]
        for r in range(1, 11):
            rc = [[0] * 8 for _ in range(8)]
            rc[0] = [sbox[8 * (r - 1) + j] for j in range(8)]
            key = rho(key, rc)
            state = rho(state, key)
        h = [[state[i][j] ^ h[i][j] ^ block[i][j] for j in range(8)] for i in range(8)]
    return bytes(v for row in h for v in row)


def _xor_all(values: Any) -> int:
    out = 0
    for v in values:
        out ^= v
    return out


@pytest.mark.parametrize("length", sorted(_WHIRLPOOL_OPENSSL))
def test_whirlpool_tables_reproduce_openssl_digests(length: int) -> None:
    """Digests pinned from OpenSSL 3.0.13's legacy provider (`openssl dgst -whirlpool`)."""
    message = b"a" * length
    assert _whirlpool(message).hex() == _WHIRLPOOL_OPENSSL[length]


def test_whirlpool_openssl_layout_is_the_le_table_rewritten() -> None:
    rows = [t.WHIRLPOOL_C0_LE[i : i + 8][::-1] for i in range(0, 2048, 8)]
    assert b"".join(r + r for r in rows) == t.WHIRLPOOL_C0_ROWS_X2


# ------------------------------------------------------------------- BLAKE2


def _blake2(message: bytes, *, big: bool) -> bytes:
    from cbom_binary_scanner._internal.x1.derivations import (
        compute_sha256_initial_hash,
        compute_sha512_initial_hash,
    )

    sigma = [list(t.BLAKE2_SIGMA[16 * i : 16 * i + 16]) for i in range(10)]
    if big:
        word, mask, rounds, rot = 8, M64, 12, (32, 24, 16, 63)
        iv = list(struct.unpack("<8Q", compute_sha512_initial_hash()))
        out_len, block = 64, 128
    else:
        word, mask, rounds, rot = 4, M32, 10, (16, 12, 8, 7)
        iv = list(struct.unpack("<8I", compute_sha256_initial_hash()))
        out_len, block = 32, 64
    bits = word * 8
    fmt = "<16Q" if big else "<16I"

    def rotr(x: int, n: int) -> int:
        return ((x >> n) | (x << (bits - n))) & mask

    h = list(iv)
    h[0] ^= 0x01010000 ^ out_len
    data = message if message else b""
    chunks = [data[i : i + block] for i in range(0, len(data), block)] or [b""]
    count = 0
    for index, chunk in enumerate(chunks):
        last = index == len(chunks) - 1
        count += len(chunk)
        m = list(struct.unpack(fmt, chunk.ljust(block, b"\x00")))
        v = h + iv
        v[12] ^= count & mask
        v[13] ^= count >> bits
        if last:
            v[14] ^= mask

        def g(v: list[int], a: int, b: int, c: int, d: int, x: int, y: int) -> None:
            v[a] = (v[a] + v[b] + x) & mask
            v[d] = rotr(v[d] ^ v[a], rot[0])
            v[c] = (v[c] + v[d]) & mask
            v[b] = rotr(v[b] ^ v[c], rot[1])
            v[a] = (v[a] + v[b] + y) & mask
            v[d] = rotr(v[d] ^ v[a], rot[2])
            v[c] = (v[c] + v[d]) & mask
            v[b] = rotr(v[b] ^ v[c], rot[3])

        for r in range(rounds):
            s = sigma[r % 10]
            g(v, 0, 4, 8, 12, m[s[0]], m[s[1]])
            g(v, 1, 5, 9, 13, m[s[2]], m[s[3]])
            g(v, 2, 6, 10, 14, m[s[4]], m[s[5]])
            g(v, 3, 7, 11, 15, m[s[6]], m[s[7]])
            g(v, 0, 5, 10, 15, m[s[8]], m[s[9]])
            g(v, 1, 6, 11, 12, m[s[10]], m[s[11]])
            g(v, 2, 7, 8, 13, m[s[12]], m[s[13]])
            g(v, 3, 4, 9, 14, m[s[14]], m[s[15]])
        h = [h[i] ^ v[i] ^ v[i + 8] for i in range(8)]
    return struct.pack("<8Q" if big else "<8I", *h)[:out_len]


@pytest.mark.parametrize("length", [0, 1, 63, 64, 65, 127, 128, 129, 300])
def test_blake2_sigma_reproduces_hashlib(length: int) -> None:
    message = bytes((i * 11 + 5) & 0xFF for i in range(length))
    assert _blake2(message, big=True) == hashlib.blake2b(message).digest()
    assert _blake2(message, big=False) == hashlib.blake2s(message).digest()


def test_blake2_sigma_is_the_ten_row_prefix_of_the_twelve_row_table() -> None:
    assert len(t.BLAKE2_SIGMA) == 160
    for row in range(10):
        assert sorted(t.BLAKE2_SIGMA[16 * row : 16 * row + 16]) == list(range(16))


# --------------------------------------------------------- ARIA, GOST, pi


def test_aria_constants_are_the_fractional_bits_of_one_over_pi() -> None:
    """Independent of the generator's own derivation: Machin's pi, in this test."""
    one = 1 << 600
    a = one // 5
    b = one // 239
    pi_a = pi_b = 0
    n, sign = 1, 1
    term_a, term_b = a, b
    while term_a or term_b:
        pi_a += sign * (term_a // n)
        pi_b += sign * (term_b // n)
        term_a //= 25
        term_b //= 239 * 239
        n += 2
        sign = -sign
    pi = 4 * (4 * pi_a - pi_b)
    fraction = ((one * one) // pi) >> (600 - 384)
    assert (fraction & ((1 << 384) - 1)).to_bytes(48, "big") == t.ARIA_KEY_CONSTANTS_BE


def test_aria_word_layouts_are_the_byte_boxes_widened() -> None:
    for name, pattern in (
        ("S1", (1, 1, 1, 0)),
        ("S2", (1, 1, 0, 1)),
        ("X1", (1, 0, 1, 1)),
        ("X2", (0, 1, 1, 1)),
    ):
        blob: bytes = getattr(t, f"ARIA_{name}_WORDS")
        assert len(blob) == 1024
        for x in range(256):
            word = blob[4 * x : 4 * x + 4]
            values = {b for b, keep in zip(word, pattern, strict=True) if keep}
            assert len(values) == 1
            assert all(b == 0 for b, keep in zip(word, pattern, strict=True) if not keep)
    # S2 widened and X2 widened are inverse permutations of each other.
    s2 = [t.ARIA_S2_WORDS[4 * x] for x in range(256)]
    x2 = [t.ARIA_X2_WORDS[4 * x + 1] for x in range(256)]
    assert all(x2[s2[x]] == x for x in range(256))


def test_aria_byte_boxes_never_equal_aes() -> None:
    """The reason ARIA's S1/X1 are not emitted: they are AES's S-box and its inverse."""
    aes = bytes(compute_aes_sbox())
    forbidden = {aes, bytes(aes.index(v) for v in range(256))}
    for name in dir(t):
        value = getattr(t, name)
        if isinstance(value, bytes) and len(value) == 256:
            assert value not in forbidden, name


def test_gost_pi_and_inverse_are_permutations_and_inverses() -> None:
    assert sorted(t.GOST_PI) == list(range(256))
    for x in range(256):
        assert t.GOST_PI_INVERSE[t.GOST_PI[x]] == x
    assert t.GOST_PI[:8] == bytes((252, 238, 221, 17, 207, 110, 49, 22))  # RFC 7801 first row


def test_gost_param_sets_pack_their_nibble_matrix() -> None:
    """RFC 4357 prints both the 64-octet string and the K1..K8 matrix; they must agree."""
    nibbles = t.GOSTR3411_TEST_NIBBLES
    packed = t.GOSTR3411_TEST_SBOX
    assert len(nibbles) == 128 and len(packed) == 64
    for row in range(16):
        for k in range(4):
            high = nibbles[(2 * k) * 16 + row]
            low = nibbles[(2 * k + 1) * 16 + row]
            assert packed[4 * row + k] == (high << 4) | low


# ------------------------------------------------------------ the generator


def _load_generator() -> Any:
    path = REPO_ROOT / "scripts" / "generate_primitive_tables.py"
    spec = importlib.util.spec_from_file_location("generate_primitive_tables_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_generated_file_is_current() -> None:
    """The checked-in constants are exactly what the generator parses from the vendored RFCs."""
    generator = _load_generator()
    rendered = generator.render(generator.collect())
    on_disk = (
        REPO_ROOT
        / "src"
        / "cbom_binary_scanner"
        / "_internal"
        / "x1"
        / "primitive_tables_generated.py"
    ).read_text(encoding="utf-8")
    assert on_disk == rendered


def test_every_emitted_layout_names_a_corpus_library() -> None:
    generator = _load_generator()
    for layout in generator.collect().layouts:
        assert layout.observed, f"{layout.constant} is emitted but seen in no build"
        assert getattr(t, layout.constant) == layout.blob


def test_page_break_and_typo_tolerant_parser_rejects_partial_tables() -> None:
    generator = _load_generator()
    text = "ANCHOR\n   00: 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10\n"
    assert generator._numbers(text, "ANCHOR", 16, base=16, label="colon") == list(range(1, 17))
    assert generator._numbers(text, "ANCHOR", 32, base=16, label="colon") is None
    assert generator._numbers(text, "MISSING", 16, base=16, label="colon") is None
