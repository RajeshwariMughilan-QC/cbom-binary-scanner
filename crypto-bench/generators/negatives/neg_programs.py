"""Additional crypto-free programs and decoys.  Tables are computed here from their definitions, never typed."""
import math
import random

EXTRA = {}


def add(name, src, mnr, tags, why):
    EXTRA[name] = (src, mnr, tags, why)


def arr(name, vals, typ, fmt):
    rows = [", ".join(fmt % v for v in vals[i:i + 8]) for i in range(0, len(vals), 8)]
    return f"static const {typ} {name}[{len(vals)}] = {{\n  " + ",\n  ".join(rows) + "\n};\n"


HDR = "#include <stdio.h>\n#include <stdint.h>\n#include <string.h>\n#include <stdlib.h>\n"
# ---- non-cryptographic hash implementations (decoys: a careless detector reports them as MD5/SHA) -------------------------------------------
add("fnv1a", HDR + 'static uint32_t fnv1a(const char *s) { uint32_t h = 2166136261u; while (*s) { h ^= (uint8_t)*s++; h *= 16777619u; } return h; }\nint main(int c, char **v) { printf("%08x\\n", fnv1a(c > 1 ? v[1] : "key")); return 0; }\n', ["FNV", "MD5", "SHA-256"], ["decoy", "non-crypto-hash"], "FNV-1a 32-bit hash table hash.")
add("murmur3", HDR + 'static uint32_t rotl(uint32_t x, int r) { return (x << r) | (x >> (32 - r)); }\nstatic uint32_t murmur3(const uint8_t *d, size_t n, uint32_t seed) { uint32_t h = seed, k; size_t i = 0; for (; i + 4 <= n; i += 4) { memcpy(&k, d + i, 4); k *= 0xcc9e2d51u; k = rotl(k, 15); k *= 0x1b873593u; h ^= k; h = rotl(h, 13); h = h * 5 + 0xe6546b64u; } k = 0; for (size_t j = n & 3; j; j--) k = (k << 8) | d[i + j - 1]; k *= 0xcc9e2d51u; k = rotl(k, 15); k *= 0x1b873593u; h ^= k; h ^= (uint32_t)n; h ^= h >> 16; h *= 0x85ebca6bu; h ^= h >> 13; h *= 0xc2b2ae35u; h ^= h >> 16; return h; }\nint main(void) { printf("%08x\\n", murmur3((const uint8_t *)"benchmark", 9, 42)); return 0; }\n', ["MurmurHash", "SHA-256", "MD5"], ["decoy", "non-crypto-hash"], "MurmurHash3 32-bit (non-cryptographic).")
add("jenkins_oaat", HDR + 'static uint32_t oaat(const char *k) { uint32_t h = 0; while (*k) { h += (uint8_t)*k++; h += h << 10; h ^= h >> 6; } h += h << 3; h ^= h >> 11; h += h << 15; return h; }\nint main(void) { printf("%08x\\n", oaat("benchmark")); return 0; }\n', ["Jenkins-hash", "MD5"], ["decoy", "non-crypto-hash"], "Jenkins one-at-a-time hash.")
add("djb2", HDR + 'static unsigned long djb2(const char *s) { unsigned long h = 5381; int c; while ((c = (uint8_t)*s++)) h = ((h << 5) + h) + c; return h; }\nint main(void) { printf("%lu\\n", djb2("benchmark")); return 0; }\n', ["djb2", "MD5"], ["decoy", "non-crypto-hash"], "djb2 string hash.")


def crc_table(poly, bits=32):
    mask = (1 << bits) - 1
    t = []
    for n in range(256):
        c = n << (bits - 8) if False else n
        for _ in range(8):
            c = (c >> 1) ^ poly if c & 1 else c >> 1
        t.append(c & mask)
    return t


add("crc32c", HDR + arr("T", crc_table(0x82F63B78), "uint32_t", "0x%08xu") + 'int main(void) { uint32_t c = ~0u; const char *s = "benchmark"; while (*s) c = T[(c ^ (uint8_t)*s++) & 0xff] ^ (c >> 8); printf("%08x\\n", ~c); return 0; }\n', ["CRC32"], ["decoy", "crc-table"], "CRC-32C (Castagnoli) table computed from the reflected polynomial 0x82F63B78.")
add("crc16_ccitt", HDR + arr("T", crc_table(0x8408, 16), "uint16_t", "0x%04x") + 'int main(void) { uint16_t c = 0xffff; const char *s = "benchmark"; while (*s) c = (c >> 8) ^ T[(c ^ (uint8_t)*s++) & 0xff]; printf("%04x\\n", c); return 0; }\n', ["CRC16", "CRC32"], ["decoy", "crc-table"], "CRC-16/CCITT table computed from the reflected polynomial 0x8408.")
add("fletcher16", HDR + 'int main(void) { const char *s = "benchmark"; unsigned a = 0, b = 0; while (*s) { a = (a + (uint8_t)*s++) % 255; b = (b + a) % 255; } printf("%04x\\n", (b << 8) | a); return 0; }\n', ["Adler-32", "CRC32"], ["decoy", "non-crypto-hash"], "Fletcher-16 checksum.")
# ---- computed tables of the size and shape of S-boxes ------------------------------------------------------------------------------------
add("cos_table", HDR + arr("C", [int(round(math.cos(2 * math.pi * i / 256) * 32767)) & 0xffff for i in range(256)], "uint16_t", "0x%04x") + 'int main(void) { printf("%u\\n", C[64]); return 0; }\n', ["math-table", "AES", "SHA-256"], ["decoy", "math-table"], "256-entry cosine table computed with math.cos.")
_pr = []
_n = 2
while len(_pr) < 256:
    if all(_n % p for p in _pr if p * p <= _n):
        _pr.append(_n)
    _n += 1
add("prime_table", HDR + arr("P", _pr, "uint16_t", "%u") + 'int main(void) { printf("%u\\n", P[255]); return 0; }\n', ["math-table", "SHA-256", "AES"], ["decoy", "math-table"], "First 256 primes (computed): SHA-2 round constants are derived from primes, this table is not them.")
add("bitrev_table", HDR + arr("B", [int(format(i, "08b")[::-1], 2) for i in range(256)], "uint8_t", "0x%02x") + 'int main(void) { printf("%u\\n", B[1]); return 0; }\n', ["AES"], ["decoy", "math-table"], "Bit-reversal lookup table for bytes.")
add("popcount_table", HDR + arr("P", [bin(i).count("1") for i in range(256)], "uint8_t", "%u") + 'int main(void) { printf("%u\\n", P[255]); return 0; }\n', ["AES"], ["decoy", "math-table"], "Population-count lookup table.")
_r = random.Random(77)
add("random_words_table", HDR + arr("W", [_r.getrandbits(32) for _ in range(64)], "uint32_t", "0x%08xu") + 'int main(void) { printf("%u\\n", W[3]); return 0; }\n', ["SHA-256", "MD5", "SHA-1"], ["decoy", "random-table"], "64 random 32-bit words (looks like a round-constant table); random.Random(77).")
_gamma = [int(round(255 * (i / 255) ** 2.2)) for i in range(256)]
add("gamma_table", HDR + arr("G", _gamma, "uint8_t", "%u") + 'int main(void) { printf("%u\\n", G[128]); return 0; }\n', ["AES"], ["decoy", "math-table"], "Gamma-2.2 correction table (computed): a monotone 256-byte table.")
# ---- text / algorithm programs without tables -----------------------------------------------------------------------------------------------
add("base64_codec", HDR + 'static const char *A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";\nint main(void) { const uint8_t *s = (const uint8_t *)"benchmark!"; size_t n = 10; for (size_t i = 0; i < n; i += 3) { uint32_t v = s[i] << 16 | (i + 1 < n ? s[i + 1] << 8 : 0) | (i + 2 < n ? s[i + 2] : 0); putchar(A[v >> 18]); putchar(A[(v >> 12) & 63]); putchar(i + 1 < n ? A[(v >> 6) & 63] : \'=\'); putchar(i + 2 < n ? A[v & 63] : \'=\'); } putchar(10); return 0; }\n', [], ["no-crypto"], "Base64 encoder (an encoding, not encryption).")
add("rle_codec", HDR + 'int main(void) { const char *s = "aaabbbcccd"; for (size_t i = 0; s[i];) { size_t j = i; while (s[j] == s[i]) j++; printf("%zu%c", j - i, s[i]); i = j; } puts(""); return 0; }\n', [], ["no-crypto"], "Run-length encoder.")
add("sieve", HDR + 'int main(void) { static char c[10000]; int n = 0; for (int i = 2; i < 10000; i++) { if (!c[i]) { n++; for (int j = i * 2; j < 10000; j += i) c[j] = 1; } } printf("%d\\n", n); return 0; }\n', [], ["no-crypto"], "Sieve of Eratosthenes.")
add("game_of_life", HDR + '#define N 16\nint main(void) { static char g[N][N], h[N][N]; g[1][2] = g[2][3] = g[3][1] = g[3][2] = g[3][3] = 1; for (int t = 0; t < 8; t++) { for (int i = 0; i < N; i++) for (int j = 0; j < N; j++) { int s = 0; for (int a = -1; a <= 1; a++) for (int b = -1; b <= 1; b++) if (a || b) s += g[(i + a + N) % N][(j + b + N) % N]; h[i][j] = g[i][j] ? (s == 2 || s == 3) : (s == 3); } memcpy(g, h, sizeof g); } printf("%d\\n", g[4][3]); return 0; }\n', [], ["no-crypto"], "Conway's game of life.")
add("mandelbrot", HDR + 'int main(void) { int in = 0; for (double y = -1; y < 1; y += 0.1) for (double x = -2; x < 1; x += 0.1) { double a = 0, b = 0; int k = 0; while (k < 50 && a * a + b * b < 4) { double t = a * a - b * b + x; b = 2 * a * b + y; a = t; k++; } in += k == 50; } printf("%d\\n", in); return 0; }\n', [], ["no-crypto"], "Mandelbrot membership count.")
add("toy_modexp", HDR + 'static unsigned long mp(unsigned long b, unsigned long e, unsigned long m) { unsigned long r = 1; b %= m; while (e) { if (e & 1) r = r * b % m; b = b * b % m; e >>= 1; } return r; }\nint main(void) { printf("%lu\\n", mp(4, 13, 497)); return 0; }\n', ["RSA", "DH", "DSA"], ["decoy", "toy-math"], "Textbook square-and-multiply modular exponentiation with 3-digit numbers: the operation under RSA/DH, but no key sizes, no padding, nothing cryptographic.")
add("huffman_counts", HDR + 'int main(void) { const char *s = "this is an example of a huffman tree"; int f[256] = {0}; for (; *s; s++) f[(uint8_t)*s]++; int d = 0; for (int i = 0; i < 256; i++) d += f[i] > 0; printf("%d\\n", d); return 0; }\n', [], ["no-crypto"], "Symbol frequency count (the first step of Huffman coding).")
add("hexdump", HDR + 'int main(void) { const char *s = "benchmark data"; for (size_t i = 0; s[i]; i++) printf("%02x ", (uint8_t)s[i]); putchar(10); return 0; }\n', [], ["no-crypto"], "Hex dump of a string.")
add("tea_like_checksum", HDR + 'int main(void) { uint32_t a = 1, b = 2; for (int i = 0; i < 32; i++) { a += ((b << 4) ^ (b >> 5)) + b; b += ((a << 4) ^ (a >> 5)) + a; } printf("%08x\\n", a ^ b); return 0; }\n', ["TEA", "AES", "RC4"], ["decoy", "mixing-function"], "A shift-xor mixing loop used as a cheap scrambler (not TEA: no key schedule, no delta constant).")
add("lcg_random", HDR + 'int main(void) { uint32_t s = 12345; for (int i = 0; i < 5; i++) { s = s * 1664525u + 1013904223u; printf("%u ", s); } putchar(10); return 0; }\n', ["OS-RNG", "CTR-DRBG", "Mersenne-Twister"], ["decoy", "weak-prng"], "Linear congruential generator for test data: a PRNG, not a CSPRNG.")
add("mt19937_like", HDR + 'int main(void) { srand(7); printf("%d %d\\n", rand(), rand()); return 0; }\n', ["OS-RNG", "CTR-DRBG"], ["decoy", "weak-prng"], "libc rand()/srand() for simulation.")
add("password_strings", HDR + 'static const char *words[] = {"password", "123456", "qwerty", "letmein", "admin"};\nint main(void) { for (unsigned i = 0; i < sizeof words / sizeof *words; i++) puts(words[i]); return 0; }\n', ["MD5", "SHA-1", "bcrypt"], ["decoy", "strings-only"], "A weak-password list (strings only): no hashing code.")
add("tls_docs_strings", HDR + 'static const char *doc = "Supported: TLSv1.2, TLSv1.3. Disabled: SSLv3, RC4, 3DES, RSA-1024. See RFC 8446. ECDSA P-256, AES-256-GCM, ChaCha20-Poly1305.";\nint main(void) { puts(doc); return 0; }\n', ["TLS-1.2", "TLS-1.3", "SSLv3", "RC4", "3DES", "RSA", "ECDSA", "AES", "ChaCha20-Poly1305"], ["decoy", "documentation-strings"], "Release-note text naming many algorithms; no cryptographic code.")
add("function_names_only", HDR + 'static void sha256_update(void) {} static void aes_set_key(void) {} static void rsa_public_encrypt(void) {} static void md5_final(void) {}\nint main(void) { sha256_update(); aes_set_key(); rsa_public_encrypt(); md5_final(); puts("noop"); return 0; }\n', ["SHA-256", "AES", "RSA", "MD5"], ["decoy", "misleading-names"], "Empty functions named after crypto primitives.")
