# 0011 — Export manifests for the harvest, and sources for every verdict

**Date:** 2026-10-03. **Gates:** W1 (export manifests, regenerated harvest) and W2
(classifier completion) of [coverage-leadership-roadmap.md](../plans/coverage-leadership-roadmap.md).
Builds on [0004](0004-attribution-rule-validation.md) and [0005](0005-generalizable-symbol-attribution.md).

## W1 — where it stands, measured

On the frozen benchmark ([0010](0010-benchmark-and-precision.md)) native unstripped recall is
already 487/497 = **98.0%** and the leave-one-library-out harvest check
(`scripts/validate_harvest.py`) holds out at **98.6%**: the W1 gate (≥ 80%) was met by W1/W1b.
What is left is the roadmap's export-manifest view and a harvest table regenerated from a
corpus that now includes Nettle, libgcrypt, Crypto++, LibreSSL and AWS-LC.

### Export manifests (licences read from the fetched files, 2026-10-03)

| Library | File | Licence (as read) | Decision |
|---|---|---|---|
| OpenSSL | `util/libcrypto.num`, `libssl.num` | Apache-2.0 (`LICENSE.txt`) | already vendored |
| LibreSSL | `src/lib/libcrypto/Symbols.list` (openbsd mirror, commit `f77c42a`) | `COPYING` of portable v4.3.2: ISC for LibreSSL additions, original OpenSSL + SSLeay licences for inherited code — permissive, notice-preserving | **vendor** with `COPYING` |
| libsodium | `dist-build/emscripten-symbols.def` @ 1.0.20-RELEASE | ISC (`LICENSE`) | **vendor** with `LICENSE` |
| GnuTLS | `lib/libgnutls.map` | LGPL-2.1-or-later | **not vendored** |
| NSS | `lib/nss/nss.def` | MPL-2.0 | **not vendored** |

The roadmap's open question 1 (copyleft symbol lists) has no owner answer, and 0005 already
decided "reject vendoring any copyleft symbol list"; that stands. GnuTLS and NSS exports come
from the corpus `.so` files' own `.dynsym`, which the harvest already reads. The roadmap's
"ISC" for LibreSSL was wrong for inherited code; corrected here from the actual file.

### Naming rules

The roadmap lists per-library prefixes (`nettle_`, `*_desc`, `botan_`, `gcry_`, `mbedtls_`,
`wc_`, `PK11_`/`CKM_`). Since W1b the rules are token-based over structured symbol tables
and already handle each convention (measured: 98.6% held out). The remaining held-out misses
were read one by one: two are reference errors (BoringSSL `EVP_aead_aes_128_gcm_siv` is
AES-GCM-SIV, not AES-SIV; mbedTLS `aes_crypt_cbc_wrap` is a CBC wrapper, not AES-KW), one is
ambiguous evidence (Salsa20 from the `"expand 32-byte k"` constant, which ChaCha20 shares),
one is a camel-case split (`SECKEY_CreateDHPrivateKey`) that a general splitter cannot take
without breaking `DESede`, and one is a real rule gap: NIST SP 800-108 names KBKDF
(`Botan::SP800_108_Counter`). Only the last is adopted.

## W2 — what a verdict may cite

| Source | What it gives | Licence | Use |
|---|---|---|---|
| NIST IR 8547 ipd (Nov 2024) | Tables 2/4: quantum-vulnerable signature and key-establishment families (RSA, ECDSA, EdDSA, DH, ECDH, MQV) deprecated after 2030 at 112 bits, disallowed after 2035; Table 1 PQC categories; Tables 6/7 block-cipher and hash/XOF categories; §4.1.3: approved symmetric primitives ≥ 128-bit classical security are believed Category 1 | US-government work, public domain | vendored PDF |
| NIST SP 800-131A Rev. 2 | Table 1: two-key TDEA disallowed, three-key TDEA deprecated through 2023; SKIPJACK disallowed | public domain | vendored PDF |
| NIST SP 800-57 Pt 1 Rev. 5 | Table 2: ECC strength by field size f (160-223 → 80, 224-255 → 112, 256-383 → 128, 384-511 → 192, 512+ → 256) | public domain | vendored PDF |
| CycloneDX `cryptography-defs` | family and primitive for every name the vocabulary resolves | Apache-2.0 | already vendored |
| std-curves | field size of every scanned curve | MIT | already vendored |
| CNSA 2.0 | NSA algorithm suite | public | **not used**: no name in the benchmark needs it for a verdict; recorded rather than cited for decoration |

**Adopt:** a verdict is either (a) an existing registry entry, (b) a decomposition to one
(key size and mode stripped, `X-with-Y`/`XwithY` split to the scheme that carries the risk,
JCA spellings), (c) a curve classified by its std-curves field size through SP 800-57 Table 2
and IR 8547 Table 4, or (d) a base entry whose every number comes from the tables above.
Algorithms NIST never assessed (Twofish, Serpent, GOST, SM2/SM3, …) get a *categorical*
verdict — Shor-vulnerable or Grover-only — citing IR 8547's principle and the CycloneDX family,
with no invented strength or category. Names that are not algorithms (`tls`, `x.509`, `JKS`,
`PKIX`) get a verdict saying so: their risk is that of what they carry.
**Reject:** any strength or category number not in one of the vendored tables.
