# 0007 — Stripped-binary constant tables (W5)

**Status:** written before any code, 2026-10-02. **Gate it serves:** roadmap W5 and the
stripped worklist of `scripts/reference_recall.py --misses` (stripped 75/99 = 75.8% at the
start of this work: OpenSSL missed aria, camellia, rc2, seed, sm3, whirlpool; mbedTLS and
wolfSSL missed hashes whose constants a compiler turns into immediates).

## 1. Question

Which constants of RC2, SEED, ARIA, Camellia, RIPEMD-160, Whirlpool, SM3, GOST 28147-89,
GOST R 34.11 (Streebog), Kuznyechik, Salsa20/ChaCha and BLAKE2 can identify the algorithm in
a binary with no symbols, how do we obtain them without typing them from memory, and how do
we prove each one is right?

## 2. Prior art (read, not recalled)

| Tool | What it does here | Licence (read from the file) | Verdict |
|---|---|---|---|
| polymorf/findcrypt-yara `findcrypt3.rules` | 126 YARA rules (counted). Of this work's twelve algorithms only three have a rule: `RIPEMD160_Constants`, `WHIRLPOOL_Constants`, `salsa20`. None for RC2, SEED, ARIA, Camellia, SM3, GOST, Streebog, Kuznyechik, BLAKE2. | BSD-3-Clause, `Copyright (c) 2019, BERARD David` | Cross-check list only (roadmap §5); not imported. |
| ghidra-findcrypt | Same idea as a Ghidra plugin | GPL-3.0 (roadmap §5) | Excluded; never read. |
| mandiant/capa-rules | `bytes:` features for some tables | Apache-2.0 (`vendor/capa-rules/*/LICENSE.txt`) | Already used for the Camellia S-box (`capa_constants_generated.py`). Its coverage of this list is Camellia only. |

This repository's own prior result is the relevant measurement: `generate_cipher_tables.py`
found that **ARIA's S1 is byte-identical to the AES S-box** and refused it, and that only
tables appearing in a real build are worth shipping. Both rules are kept here. No published
detection-rate figure for these specific tables is claimed; the only numbers in this note are
ours, from `scripts/reference_recall.py`.

## 3. Sources and how every table is obtained

All specifications are vendored unmodified in `vendor/ietf-cipher-specs/<date>/` with SHA-256s
in the manifest. Licence texts were read in the files: RFC 2268, 3713, 4269 and 4357 carry
the Internet Society Full Copyright Statement ("derivative works ... may be prepared, copied,
published and distributed, in whole or in part, without restriction of any kind" provided the
notice is kept); RFC 5794, 5831, 6986, 7693, 7801, 7836 and `draft-sca-cfrg-sm3-02` carry the
IETF Trust BCP 78 notice. Commercial use is permitted by both.

| Algorithm | Normative text parsed by the generator | Independent corroboration | Full-algorithm KAT |
|---|---|---|---|
| RC2 | RFC 2268 PITABLE | permutation check | Cryptodome `ARC2` (every key length / effective bits) |
| SEED | RFC 4269 S0, SS0-SS3 | SS tables recomputed from S0/S1 by the RFC's own formula | `cryptography` SEED if the provider has it, else the RFC 4269 App. B vectors |
| ARIA | RFC 5794 SB1-SB4 | SB3/SB4 must be the inverses of SB1/SB2; SB1 must equal AES (documented collision) | RFC 5794 vectors |
| Camellia | RFC 3713 SBOX1, SIGMA1-6 | SBOX2-4 via the RFC's rotation rules; implementation-shaped 32-bit tables derived from them | `cryptography` Camellia |
| SM3 | `draft-sca-cfrg-sm3-02` IV, T_j | -- | `hashlib.new("sm3")` |
| RIPEMD-160 | K, K' from floor(2^30 * root) (Dobbertin-Bosselaers-Preneel) | IV equals MD4's | `hashlib.new("ripemd160")` |
| BLAKE2 | RFC 7693 SIGMA | IV = SHA-512 / SHA-256 IV, already derived here | `hashlib.blake2b/2s` |
| Whirlpool | S-box from the E and R mini-boxes (Barreto-Rijmen, Tables 1-2) and circulant cir(1,1,4,1,8,5,2,9) over GF(2^8)/0x11D | official ISO test vectors | OpenSSL 3 legacy provider in WSL, vectors generated once and checked in |
| GOST 28147-89 | RFC 4357 §11.1 S-box parameter sets, RFC 7836 tc26 set | -- | RFC 5831 GOST R 34.11-94 vectors (the hash is built on the cipher) |
| Streebog | RFC 6986 Pi', Tau, A, C[1..12] | -- | RFC 6986 examples |
| Kuznyechik | RFC 7801 pi, linear vector | pi must equal Streebog's Pi' (checked, see below) | RFC 7801 vectors |
| Salsa20/ChaCha | ASCII `expand 32-byte k` / `expand 16-byte k` | -- | RFC 8439 / Bernstein spec vector |

Rejected sources: the Whirlpool reference code (`Whirlpool.c`) ships only a warranty
disclaimer and no grant, so it is **not vendored**; only the two 16-entry mini-boxes (facts
printed in the paper) are used and the result is proven by the KAT. The RIPEMD-160 page at
KU Leuven has no licence statement and is likewise not vendored; its rotation tables appear
only in test code, where `hashlib` is the proof.

## 4. Where a table can and cannot help (measured in this corpus, not assumed)

* A table helps only if an implementation **stores** it. OpenSSL, mbedTLS and wolfSSL write
  RIPEMD-160's K words, SM3's IV and T_j and the SHA-1 words as `#define`s, so the compiler
  emits them as instruction immediates; no byte scan can see them. That is the instruction
  tier (workstream D), and the immediate-form constants this work derives are exported as
  integers for it.
* **Shared constants are attributed at primitive level.** Salsa20 and ChaCha share the sigma
  string; Streebog and Kuznyechik share pi; BLAKE2's IV is SHA-2's. A shared constant never
  names one algorithm: it gets a primitive-level profile, as `keccak-f1600` and
  `sha256-compression` already do, and the algorithm-specific tables decide the rest.
* BLAKE2's SIGMA is what stops BLAKE2 being reported as SHA-2: a binary with SIGMA and with
  SHA-2's IV but without SHA-2's K table is BLAKE2.
* IDEA has no table at all (modular arithmetic on 0x10001); stripped IDEA cannot be found by
  constants and is not claimed.

## 5. Adopt / reject

Adopt: RFC-sourced parse + algorithmic derivation + KAT for every table; a table ships as a
scanner marker **only when it is also observed in a corpus build** (the repository's existing
second gate), otherwise it stays in the generated file marked unobserved. Word tables are
matched in both byte orders; a marker is the whole table up to 512 bytes, else its first 256.
Reject: importing findcrypt rules, lifting tables from builds instead of from the standard,
hand-typed hex.
