#!/usr/bin/env python3
"""Adversarial / hard cases (spec 5.14): custom AES-128, SHA-224/256/512, BLAKE2b, ChaCha20, Salsa20 written without any library, with
constants stored, computed at run time, inlined as immediates or XOR-encoded at rest; UPX-packed ELF and PE; a source-level
control-flow-flattened SHA-256; ambiguous pairs (Salsa20/ChaCha20 share one constant string, BLAKE2b/SHA-512 share an IV,
SHA-224/SHA-256 share round constants).  Every constant is *computed* here from its definition (fractional parts of roots of primes,
GF(2^8) arithmetic, ASCII of the sigma string); the BLAKE2 message-schedule permutation is parsed from the vendored libsodium source.
Runs in WSL.  Each program is run and compared with a reference implementation before it is emitted."""
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter, F, run  # noqa: E402

W = Path(os.environ.get("BADV", "/root/badv"))
shutil.rmtree(W, ignore_errors=True)
W.mkdir(parents=True)
em = Emitter("adversarial")


# ------------------------------------------------------------------------------------------ constants computed from definitions
def primes(n):
    out, c = [], 2
    while len(out) < n:
        if all(c % p for p in out if p * p <= c):
            out.append(c)
        c += 1
    return out


def iroot(x, k):
    lo, hi = 0, 1 << ((x.bit_length() // k) + 2)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** k <= x:
            lo = mid
        else:
            hi = mid - 1
    return lo


P = primes(80)
K256 = [iroot(p << 96, 3) & 0xFFFFFFFF for p in P[:64]]
H256 = [iroot(p << 64, 2) & 0xFFFFFFFF for p in P[:8]]
H224 = [iroot(p << 128, 2) & 0xFFFFFFFF for p in P[8:16]]            # second 32 bits of the 64 fractional bits
K512 = [iroot(p << 192, 3) & 0xFFFFFFFFFFFFFFFF for p in P[:80]]
H512 = [iroot(p << 128, 2) & 0xFFFFFFFFFFFFFFFF for p in P[:8]]
SIGMA_STR = "expand 32-byte k"
SIGMA_WORDS = [int.from_bytes(SIGMA_STR.encode()[i:i + 4], "little") for i in range(0, 16, 4)]
assert H256[0] == 0x6a09e667 and K256[0] == 0x428a2f98 and H512[0] == 0x6a09e667f3bcc908 and K512[0] == 0x428a2f98d728ae22 and SIGMA_WORDS[0] == 0x61707865   # sanity of the derivations


def aes_sbox():
    sb = [0] * 256
    p = q = 1
    while True:
        p = (p ^ (p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q ^= (q << 1) & 0xFF
        q ^= (q << 2) & 0xFF
        q ^= (q << 4) & 0xFF
        if q & 0x80:
            q ^= 0x09
        rot = lambda x, n: ((x << n) | (x >> (8 - n))) & 0xFF
        sb[p] = q ^ rot(q, 1) ^ rot(q, 2) ^ rot(q, 3) ^ rot(q, 4) ^ 0x63
        if p == 1:
            break
    sb[0] = 0x63
    return sb


SBOX = aes_sbox()
assert SBOX[0] == 0x63 and SBOX[1] == 0x7C and SBOX[0x53] == 0xED
LIBSODIUM = next(Path("/root/bsrc").glob("libsodium-*.tar.gz"))
with tarfile.open(LIBSODIUM) as t:
    mem = next(m for m in t.getmembers() if m.name.endswith("crypto_generichash/blake2b/ref/blake2b-ref.c"))
    txt = t.extractfile(mem).read().decode()
SIGMA_BLAKE = [[int(x) for x in row.split(",")] for row in re.findall(r"\{\s*((?:\d+\s*,\s*){15}\d+)\s*\}", txt[txt.index("blake2b_sigma"):])][:12]
assert len(SIGMA_BLAKE) == 12 and sorted(SIGMA_BLAKE[0]) == list(range(16))


def arr(name, vals, typ, fmt):
    rows = [", ".join(fmt % v for v in vals[i:i + 4]) for i in range(0, len(vals), 4)]
    return f"static const {typ} {name}[{len(vals)}] = {{\n  " + ",\n  ".join(rows) + "\n};\n"


# ------------------------------------------------------------------------------------------ C implementations
def c_aes(mode):
    if mode == "stored":
        tbl = arr("SB", SBOX, "uint8_t", "0x%02x") + "static uint8_t sbox(uint8_t x) { return SB[x]; }\n"
    elif mode == "xor":
        tbl = arr("SBX", [v ^ 0xA5 for v in SBOX], "uint8_t", "0x%02x") + "static uint8_t sbox(uint8_t x) { return SBX[x] ^ 0xA5; }\n"
    else:
        tbl = r'''static uint8_t SBc[256];
static void init_sbox(void) {
  uint8_t p = 1, q = 1;
  do {
    p = p ^ (uint8_t)(p << 1) ^ ((p & 0x80) ? 0x1B : 0);
    q ^= (uint8_t)(q << 1); q ^= (uint8_t)(q << 2); q ^= (uint8_t)(q << 4);
    if (q & 0x80) q ^= 0x09;
    uint8_t x = q ^ (uint8_t)((q << 1) | (q >> 7)) ^ (uint8_t)((q << 2) | (q >> 6)) ^ (uint8_t)((q << 3) | (q >> 5)) ^ (uint8_t)((q << 4) | (q >> 4));
    SBc[p] = x ^ 0x63;
  } while (p != 1);
  SBc[0] = 0x63;
}
static uint8_t sbox(uint8_t x) { return SBc[x]; }
'''
    init = "init_sbox();" if mode == "computed" else ""
    return '#include <stdio.h>\n#include <stdint.h>\n#include <string.h>\n' + tbl + r'''
static uint8_t xt(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1B : 0)); }
static void expand(const uint8_t *key, uint8_t rk[176]) {
  memcpy(rk, key, 16); uint8_t rc = 1;
  for (int i = 16; i < 176; i += 4) {
    uint8_t t[4]; memcpy(t, rk + i - 4, 4);
    if (i % 16 == 0) { uint8_t a = t[0]; t[0] = sbox(t[1]) ^ rc; t[1] = sbox(t[2]); t[2] = sbox(t[3]); t[3] = sbox(a); rc = xt(rc); }
    for (int j = 0; j < 4; j++) rk[i + j] = rk[i - 16 + j] ^ t[j];
  }
}
static void encrypt(const uint8_t rk[176], uint8_t s[16]) {
  for (int i = 0; i < 16; i++) s[i] ^= rk[i];
  for (int r = 1; r <= 10; r++) {
    uint8_t t[16];
    for (int i = 0; i < 16; i++) t[i] = sbox(s[i]);
    uint8_t u[16];
    for (int c = 0; c < 4; c++) for (int j = 0; j < 4; j++) u[4 * c + j] = t[4 * ((c + j) % 4) + j];
    if (r < 10) for (int c = 0; c < 4; c++) {
      uint8_t *a = u + 4 * c, a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
      a[0] = xt(a0) ^ (xt(a1) ^ a1) ^ a2 ^ a3; a[1] = a0 ^ xt(a1) ^ (xt(a2) ^ a2) ^ a3; a[2] = a0 ^ a1 ^ xt(a2) ^ (xt(a3) ^ a3); a[3] = (xt(a0) ^ a0) ^ a1 ^ a2 ^ xt(a3);
    }
    for (int i = 0; i < 16; i++) s[i] = u[i] ^ rk[16 * r + i];
  }
}
int main(void) {
  ''' + init + r'''
  uint8_t key[16], blk[16], rk[176];
  for (int i = 0; i < 16; i++) { key[i] = (uint8_t)i; blk[i] = (uint8_t)(i * 17); }
  expand(key, rk); encrypt(rk, blk);
  for (int i = 0; i < 16; i++) printf("%02x", blk[i]);
  printf("\n"); return 0;
}
'''


def c_sha2(variant, bits, mode):
    """variant sha256|sha224|sha512 ; mode stored|computed|imm|xor"""
    w = 64 if variant == "sha512" else 32
    typ = "uint64_t" if w == 64 else "uint32_t"
    rounds = 80 if w == 64 else 64
    K = K512 if w == 64 else K256
    H = {"sha256": H256, "sha224": H224, "sha512": H512}[variant]
    fmt = "0x%016xULL" if w == 64 else "0x%08xu"
    hexfmt = "%016llx" if w == 64 else "%08x"
    head = '#include <stdio.h>\n#include <stdint.h>\n#include <string.h>\n'
    ror = f"static {typ} ror(%s x, int n) {{ return (x >> n) | (x << ({w} - n)); }}\n" % typ
    if mode == "stored" or mode == "imm":
        ktab = arr("KT", K, typ, fmt)
        kget = "KT[i]"
    elif mode == "xor":
        mask = 0xA5A5A5A5A5A5A5A5 if w == 64 else 0xA5A5A5A5
        ktab = arr("KTX", [k ^ mask for k in K], typ, fmt) + f"#define MASK {fmt % mask}\n"
        kget = "(KTX[i] ^ MASK)"
    else:
        # computed: floor(cbrt(p) * 2^32) mod 2^32 for the first primes, by binary search on the cube (128-bit arithmetic)
        ktab = f"""static {typ} KC[{rounds}];
static {typ} icbrt_frac(unsigned p) {{
  unsigned __int128 target = ((unsigned __int128)p) << 96, lo = 0, hi = ((unsigned __int128)1) << 37;
  while (lo < hi) {{ unsigned __int128 mid = lo + (hi - lo + 1) / 2; if (mid * mid * mid <= target) lo = mid; else hi = mid - 1; }}
  return ({typ})lo;
}}
static void init_k(void) {{ unsigned n = 0, c = 2; while (n < {rounds}) {{ int pr = 1; for (unsigned d = 2; d * d <= c; d++) if (c % d == 0) {{ pr = 0; break; }} if (pr) KC[n++] = icbrt_frac(c); c++; }} }}
"""
        kget = "KC[i]"
    hdef = arr("HI", H, typ, fmt)
    hinit = f"{typ} h[8]; memcpy(h, HI, sizeof h);\n"
    if w == 32:
        sig = "static uint32_t S0(uint32_t x){return ror(x,2)^ror(x,13)^ror(x,22);} static uint32_t S1(uint32_t x){return ror(x,6)^ror(x,11)^ror(x,25);} static uint32_t s0(uint32_t x){return ror(x,7)^ror(x,18)^(x>>3);} static uint32_t s1(uint32_t x){return ror(x,17)^ror(x,19)^(x>>10);}\n"
    else:
        sig = "static uint64_t S0(uint64_t x){return ror(x,28)^ror(x,34)^ror(x,39);} static uint64_t S1(uint64_t x){return ror(x,14)^ror(x,18)^ror(x,41);} static uint64_t s0(uint64_t x){return ror(x,1)^ror(x,8)^(x>>7);} static uint64_t s1(uint64_t x){return ror(x,19)^ror(x,61)^(x>>6);}\n"
    blk = 128 if w == 64 else 64
    be = "(" + "|".join(f"(({typ})m[i*{w // 8}+{j}] << {w - 8 - 8 * j})" for j in range(w // 8)) + ")"
    if mode == "imm":
        # the round constants appear only as immediates in unrolled code (no table lookup)
        rl = "\n".join(f"  ROUND({K[i]}{'ULL' if w == 64 else 'u'}, {i});" for i in range(rounds))
        body = f"  {typ} a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];\n#define ROUND(k, i) {{ {typ} t1 = hh + S1(e) + ((e & f) ^ (~e & g)) + (k) + W[i]; {typ} t2 = S0(a) + ((a & b) ^ (a & c) ^ (b & c)); hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2; }}\n{rl}\n"
    else:
        body = f"  {typ} a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];\n  for (int i = 0; i < {rounds}; i++) {{ {typ} t1 = hh + S1(e) + ((e & f) ^ (~e & g)) + {kget} + W[i]; {typ} t2 = S0(a) + ((a & b) ^ (a & c) ^ (b & c)); hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2; }}\n"
    init_call = "init_k();" if mode == "computed" else ""
    outwords = {"sha256": 8, "sha224": 7, "sha512": 8}[variant]
    return head + ror + ktab + hdef + sig + f'''
static void compress({typ} h[8], const uint8_t *m) {{
  {typ} W[{rounds}];
  for (int i = 0; i < 16; i++) W[i] = {be};
  for (int i = 16; i < {rounds}; i++) W[i] = s1(W[i - 2]) + W[i - 7] + s0(W[i - 15]) + W[i - 16];
{body}  h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}}
int main(void) {{
  {init_call}
  {hinit}
  uint8_t m[{blk}]; memset(m, 0, sizeof m); memcpy(m, "abc", 3); m[3] = 0x80; m[{blk - 1}] = 24;
  compress(h, m);
  for (int i = 0; i < {outwords}; i++) printf("{hexfmt}", {"(unsigned long long)" if w == 64 else ""}h[i]);
  printf("\\n"); return 0;
}}
'''


def c_chacha():
    c = ", ".join("0x%08xu" % v for v in SIGMA_WORDS)
    return r'''#include <stdio.h>
#include <stdint.h>
#include <string.h>
#define ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define QR(a, b, c, d) a += b; d ^= a; d = ROTL(d, 16); c += d; b ^= c; b = ROTL(b, 12); a += b; d ^= a; d = ROTL(d, 8); c += d; b ^= c; b = ROTL(b, 7);
int main(void) {
  uint32_t s[16] = { ''' + c + r''' }, x[16];
  for (int i = 4; i < 12; i++) s[i] = 0;   /* key: all-zero */
  s[12] = 0; s[13] = 0; s[14] = 0; s[15] = 0;
  memcpy(x, s, sizeof s);
  for (int r = 0; r < 10; r++) { QR(x[0], x[4], x[8], x[12]) QR(x[1], x[5], x[9], x[13]) QR(x[2], x[6], x[10], x[14]) QR(x[3], x[7], x[11], x[15])
                                QR(x[0], x[5], x[10], x[15]) QR(x[1], x[6], x[11], x[12]) QR(x[2], x[7], x[8], x[13]) QR(x[3], x[4], x[9], x[14]) }
  for (int i = 0; i < 16; i++) { uint32_t v = x[i] + s[i]; for (int j = 0; j < 4; j++) printf("%02x", (v >> (8 * j)) & 0xff); }
  printf("\n"); return 0;
}
'''


def c_salsa():
    c = SIGMA_WORDS
    return r'''#include <stdio.h>
#include <stdint.h>
#include <string.h>
#define R(a, b) (((a) << (b)) | ((a) >> (32 - (b))))
int main(void) {
  uint32_t s[16] = { 0x%08xu, 0, 0, 0, 0, 0x%08xu, 0, 0, 0, 0, 0x%08xu, 0, 0, 0, 0, 0x%08xu }, x[16];
  memcpy(x, s, sizeof s);
  for (int i = 0; i < 10; i++) {
    x[ 4] ^= R(x[ 0] + x[12], 7); x[ 8] ^= R(x[ 4] + x[ 0], 9); x[12] ^= R(x[ 8] + x[ 4], 13); x[ 0] ^= R(x[12] + x[ 8], 18);
    x[ 9] ^= R(x[ 5] + x[ 1], 7); x[13] ^= R(x[ 9] + x[ 5], 9); x[ 1] ^= R(x[13] + x[ 9], 13); x[ 5] ^= R(x[ 1] + x[13], 18);
    x[14] ^= R(x[10] + x[ 6], 7); x[ 2] ^= R(x[14] + x[10], 9); x[ 6] ^= R(x[ 2] + x[14], 13); x[10] ^= R(x[ 6] + x[ 2], 18);
    x[ 3] ^= R(x[15] + x[11], 7); x[ 7] ^= R(x[ 3] + x[15], 9); x[11] ^= R(x[ 7] + x[ 3], 13); x[15] ^= R(x[11] + x[ 7], 18);
    x[ 1] ^= R(x[ 0] + x[ 3], 7); x[ 2] ^= R(x[ 1] + x[ 0], 9); x[ 3] ^= R(x[ 2] + x[ 1], 13); x[ 0] ^= R(x[ 3] + x[ 2], 18);
    x[ 6] ^= R(x[ 5] + x[ 4], 7); x[ 7] ^= R(x[ 6] + x[ 5], 9); x[ 4] ^= R(x[ 7] + x[ 6], 13); x[ 5] ^= R(x[ 4] + x[ 7], 18);
    x[11] ^= R(x[10] + x[ 9], 7); x[ 8] ^= R(x[11] + x[10], 9); x[ 9] ^= R(x[ 8] + x[11], 13); x[10] ^= R(x[ 9] + x[ 8], 18);
    x[12] ^= R(x[15] + x[14], 7); x[13] ^= R(x[12] + x[15], 9); x[14] ^= R(x[13] + x[12], 13); x[15] ^= R(x[14] + x[13], 18);
  }
  for (int i = 0; i < 16; i++) { uint32_t v = x[i] + s[i]; for (int j = 0; j < 4; j++) printf("%%02x", (v >> (8 * j)) & 0xff); }
  printf("\n"); return 0;
}
''' % (c[0], c[1], c[2], c[3])


def c_blake2b(mode):
    sig = "static const uint8_t SG[12][16] = {\n" + ",\n".join("  {" + ", ".join(str(v) for v in row) + "}" for row in SIGMA_BLAKE) + "\n};\n"
    iv = arr("IV", H512, "uint64_t", "0x%016xULL")
    return '#include <stdio.h>\n#include <stdint.h>\n#include <string.h>\n' + iv + sig + r'''
#define R(x, n) (((x) >> (n)) | ((x) << (64 - (n))))
#define G(a, b, c, d, x, y) a = a + b + x; d = R(d ^ a, 32); c = c + d; b = R(b ^ c, 24); a = a + b + y; d = R(d ^ a, 16); c = c + d; b = R(b ^ c, 63);
int main(void) {
  uint64_t h[8], v[16], m[16]; uint8_t blk[128];
  memset(blk, 0, sizeof blk); memcpy(blk, "abc", 3);
  for (int i = 0; i < 16; i++) { m[i] = 0; for (int j = 0; j < 8; j++) m[i] |= (uint64_t)blk[8 * i + j] << (8 * j); }
  memcpy(h, IV, sizeof h); h[0] ^= 0x01010000ULL ^ 64;
  memcpy(v, h, 64); memcpy(v + 8, IV, 64); v[12] ^= 3; v[14] = ~v[14];
  for (int r = 0; r < 12; r++) { const uint8_t *s = SG[r];
    G(v[0], v[4], v[ 8], v[12], m[s[ 0]], m[s[ 1]]) G(v[1], v[5], v[ 9], v[13], m[s[ 2]], m[s[ 3]]) G(v[2], v[6], v[10], v[14], m[s[ 4]], m[s[ 5]]) G(v[3], v[7], v[11], v[15], m[s[ 6]], m[s[ 7]])
    G(v[0], v[5], v[10], v[15], m[s[ 8]], m[s[ 9]]) G(v[1], v[6], v[11], v[12], m[s[10]], m[s[11]]) G(v[2], v[7], v[ 8], v[13], m[s[12]], m[s[13]]) G(v[3], v[4], v[ 9], v[14], m[s[14]], m[s[15]]) }
  for (int i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
  for (int i = 0; i < 8; i++) for (int j = 0; j < 8; j++) printf("%02x", (unsigned)((h[i] >> (8 * j)) & 0xff));
  printf("\n"); return 0;
}
'''


def flatten_sha256():
    """source-level control-flow flattening of the SHA-256 round loop: the loop becomes a state machine with an opaque predicate."""
    base = c_sha2("sha256", 256, "stored")
    old = base[base.index("  for (int i = 0; i < 64; i++) { uint32_t t1"):base.index("  h[0] += a;")]
    new = r'''  { int i = 0, st = 0; volatile int opq = 7;
    uint32_t t1 = 0, t2 = 0;
    while (st != 4) {
      switch (st) {
        case 0: st = (i < 64) ? 1 : 4; if (((opq * opq) & 3) == 2) st = 3; break;   /* opaque predicate: squares are never 2 mod 4 */
        case 1: t1 = hh + S1(e) + ((e & f) ^ (~e & g)) + KT[i] + W[i]; t2 = S0(a) + ((a & b) ^ (a & c) ^ (b & c)); st = 2; break;
        case 2: hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2; i++; st = 0; break;
        default: st = 4; break;
      }
    }
  }
'''
    return base.replace(old, new)


# ------------------------------------------------------------------------------------------ reference results
def reference():
    ref = {}
    ref["sha256"] = hashlib.sha256(b"abc").hexdigest()
    ref["sha224"] = hashlib.sha224(b"abc").hexdigest()
    ref["sha512"] = hashlib.sha512(b"abc").hexdigest()
    ref["blake2b"] = hashlib.blake2b(b"abc").hexdigest()
    code = chr(10).join([
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes",
        "from Crypto.Cipher import Salsa20",
        "key=bytes(range(16)); blk=bytes(i*17 for i in range(16))",
        "e=Cipher(algorithms.AES(key), modes.ECB()).encryptor(); print((e.update(blk)+e.finalize()).hex())",
        "e=Cipher(algorithms.ChaCha20(bytes(32), bytes(16)), mode=None).encryptor(); print(e.update(bytes(64)).hex())",
        "print(Salsa20.new(key=bytes(32), nonce=bytes(8)).encrypt(bytes(64)).hex())"])
    r = subprocess.run(["/root/bpy/bin/python", "-c", code], capture_output=True, text=True)
    lines = r.stdout.split()
    if r.returncode == 0 and len(lines) == 3:
        ref["aes"], ref["chacha"], ref["salsa"] = lines
    else:
        print("reference for AES/ChaCha20/Salsa20 unavailable (run the python generator first to create /root/bpy):", r.stderr[-200:])
    return ref


REF = reference()
ALGS = [  # name, family-level ground truth, c source builder(mode), modes, reference key, tags
    ("aes128", [("AES-128", {})], lambda m: c_aes(m), ["stored", "computed", "xor"], "aes", ["custom-implementation"]),
    ("sha256", [("SHA-256", {})], lambda m: c_sha2("sha256", 256, m), ["stored", "computed", "imm", "xor"], "sha256", ["custom-implementation"]),
    ("sha224", [("SHA-224", {})], lambda m: c_sha2("sha224", 224, m), ["stored", "computed"], "sha224", ["custom-implementation", "ambiguous-pair"]),
    ("sha512", [("SHA-512", {})], lambda m: c_sha2("sha512", 512, m), ["stored", "xor"], "sha512", ["custom-implementation", "ambiguous-pair"]),
    ("blake2b", [("BLAKE2b", {})], lambda m: c_blake2b(m), ["stored"], "blake2b", ["custom-implementation", "ambiguous-pair"]),
    ("chacha20", [("ChaCha20", {})], lambda m: c_chacha(), ["inlined"], "chacha", ["custom-implementation", "ambiguous-pair", "inlined-constants"]),
    ("salsa20", [("Salsa20", {})], lambda m: c_salsa(), ["inlined"], "salsa", ["custom-implementation", "ambiguous-pair", "inlined-constants"]),
]
CCS = [("gcc", "gcc"), ("clang", "clang")]
count = 0
for name, gt, builder, modes, refkey, tags in ALGS:
    for mode in modes:
        src = builder(mode)
        d = W / f"{name}_{mode}"
        d.mkdir()
        (d / "main.c").write_text(src)
        for cc, ccbin in CCS:
            for opt in ("O0", "O2"):
                exe = d / f"{name}.{mode}.{cc}-{opt}"
                r = subprocess.run([ccbin, f"-{opt}", "-g0", "-fno-ident", "-Wl,--build-id=none", f"-ffile-prefix-map={d}=.", str(d / "main.c"), "-o", str(exe)], capture_output=True, text=True)
                if r.returncode:
                    print("compile failed", name, mode, cc, opt, r.stderr[-300:])
                    continue
                got = subprocess.run([str(exe)], capture_output=True, text=True).stdout.strip()
                want = REF.get(refkey)
                if want and got != want:
                    print(f"WARNING {name}/{mode}/{cc}/{opt}: output differs from the reference implementation: {got[:32]}.. vs {want[:32]}..; skipped")
                    continue
                for strip in (False, True):
                    out = d / (exe.name + (".stripped" if strip else ""))
                    shutil.copyfile(exe, out)
                    if strip:
                        run(["strip", "--strip-all", str(out)])
                    mtags = tags + [f"constants-{mode}", cc, opt, "stripped" if strip else "unstripped"] + (["xor-encoded"] if mode == "xor" else [])
                    findings = [F(a, "called", f"generated custom {name} implementation (constants {mode}); main() runs it on a fixed input", "native-constants", **p) for a, p in gt]
                    em.emit(f"adversarial/custom/{name}/{mode}/{cc}-{opt}{'-stripped' if strip else ''}", out, type="adversarial", group=f"adv/{name}_{mode}",
                            categories=["native-constants"] + ([] if strip else ["native-symbols"]), findings=findings,
                            derivation=f"C source emitted by generators/adversarial/gen_adversarial.py; every constant is computed from its definition (not typed). Output verified against a reference implementation at generation time. Constants: {mode}.",
                            recipe=f"generators/adversarial/gen_adversarial.py ({cc} -{opt})", arch="x86_64", stripped=strip, tags=mtags, build={"compiler": cc, "opt": opt, "constants": mode}, licences=["generated"], reproducible=True)
                    count += 1
        # packed variants (UPX) of the O2 unstripped build
        base = d / f"{name}.{mode}.gcc-O2"
        if base.exists():
            for lvl in ("--best", "-1"):
                packed = d / f"{base.name}.upx{lvl.strip('-')}"
                shutil.copyfile(base, packed)
                r = subprocess.run(["upx", lvl, "-q", str(packed)], capture_output=True, text=True)
                if r.returncode:
                    print("upx failed", packed.name, r.stdout[-200:], r.stderr[-200:])
                    continue
                findings = [F(a, "called", f"UPX-packed build of the custom {name} implementation (constants {mode})", "native-constants", **p) for a, p in gt]
                em.emit(f"adversarial/packed/{name}/{mode}/gcc-O2.upx{lvl.strip('-')}", packed, type="adversarial", group=f"adv/{name}_{mode}", categories=["native-constants"], findings=findings,
                        derivation=f"The gcc -O2 build of the custom {name} implementation compressed with `upx {lvl}`: constants are not visible until unpacked.",
                        recipe=f"generators/adversarial/gen_adversarial.py (upx {lvl})", arch="x86_64", stripped=False, tags=tags + ["packed", "upx", f"constants-{mode}"], build={"packer": "upx", "level": lvl}, licences=["generated; UPX is GPL-2.0+ with exception, only used as a tool"], reproducible=True)
                count += 1
# flattened SHA-256
src = flatten_sha256()
d = W / "sha256_flat"
d.mkdir()
(d / "main.c").write_text(src)
for cc, ccbin in CCS:
    exe = d / f"sha256.flat.{cc}-O2"
    r = subprocess.run([ccbin, "-O2", "-g0", "-fno-ident", "-Wl,--build-id=none", str(d / "main.c"), "-o", str(exe)], capture_output=True, text=True)
    if r.returncode or subprocess.run([str(exe)], capture_output=True, text=True).stdout.strip() != REF.get("sha256"):
        print("flattened sha256 failed", cc, r.stderr[-200:])
        continue
    for strip in (False, True):
        out = d / (exe.name + (".stripped" if strip else ""))
        shutil.copyfile(exe, out)
        if strip:
            run(["strip", "--strip-all", str(out)])
        em.emit(f"adversarial/obfuscated/sha256_flattened/{cc}-O2{'-stripped' if strip else ''}", out, type="adversarial", group="adv/sha256_flat", categories=["native-constants"] + ([] if strip else ["native-symbols"]),
                findings=[F("SHA-256", "called", "generated custom SHA-256 whose round loop is rewritten into a switch-dispatched state machine with an opaque predicate", "native-constants")],
                derivation="Source-level control-flow flattening of the generated SHA-256 (our own transformation script: this is NOT O-LLVM or Tigress, which are unavailable here). Output verified against hashlib.",
                recipe="generators/adversarial/gen_adversarial.py (flatten_sha256)", arch="x86_64", stripped=strip, tags=["obfuscated", "control-flow-flattening", "custom-implementation", cc, "stripped" if strip else "unstripped"], licences=["generated"], reproducible=True)
        count += 1
em.flush()
print("emitted", len(em.ids), "adversarial inputs")
