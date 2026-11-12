# 0025 — C call-site parameters, liboqs (Open Quantum Safe): string-keyed algorithms, release families for meaning

**Written:** 2026-11-09. **Status:** done 2026-11-11 (results in section 9); plan approved 2026-11-09 (decisions in section 8). **For:** the optional
`--ghidra` pass (`params/`), workstream W3 of `docs/plans/call-site-parameters-other-languages.md`,
next library after mbedTLS / PSA (0022): which post-quantum KEM, signature scheme and parameter set
a native binary's calls into liboqs (`liboqs.so.N`) choose -- `OQS_KEM_new("ML-KEM-768")`,
`OQS_SIG_new`, `OQS_SIG_STFL_new` / `OQS_SIG_STFL_SECRET_KEY_new` (XMSS, LMS), and the
per-algorithm exports (`OQS_KEM_ml_kem_768_keypair`, `OQS_SIG_ml_dsa_65_sign`) -- plus the
OpenSSL route through oqs-provider (names given to `EVP_PKEY_CTX_new_from_name`, groups lists).
Inventory facts only. Same engine as dossiers 0020 - 0022.

## Why

liboqs is the reference C library for post-quantum algorithms and the back end of oqs-provider
(OpenSSL 3), OQS-OpenSSH, OQS-BoringSSL and the C++ / Go / Java / Python / Rust wrappers. A CBOM
that says "post-quantum: liboqs" is weak; the inventory question is *which* scheme and parameter
set (ML-KEM-512 vs -1024, ML-DSA-44 vs -87, SLH-DSA-SHAKE-256f, XMSS-SHA2_20_256), and for
ML-KEM / ML-DSA *which edition* (FIPS 203 / 204 final, or the initial public draft that liboqs
0.10 - 0.11 shipped under the same name, section 3). The static scan already finds liboqs by its
import names and the W1b vocabulary (`x1/vocabulary_generated.py`, from `vendor/liboqs`); this pass
reads the names actually passed.

## 1. Knowledge bases surveyed (checked 2026-11-09, from the sources themselves)

| Source | liboqs content | Licence | Use here |
|---|---|---|---|
| **PQCA / cbomkit sonar-cryptography** (`cbomkit/sonar-cryptography`, `main` at `bee9964`, 2026-10-23; README "Supported languages and libraries") | Java (JCA, BouncyCastle), Python (pyca), Go (stdlib), C# (in development). **No C / C++, no liboqs** | Apache-2.0 | none |
| **CodeQL** `cpp/ql/lib/experimental/quantum/` (`main`, last change still `cf88e3f`, 2025-10-08) | `Language.qll` + one library directory, `OpenSSL/`. **No liboqs** | MIT | none. Its OpenSSL model already treats `EVP_PKEY_CTX_new_from_name` / `EVP_KEM_fetch` names as algorithm values -- the oqs-provider route is covered there only as "a name", as here |
| **QuantShield KB** (the user's, commit `cd86e31`, `knowledge_base/C/`) | `crypto_api_spec/liboqs_crypto_api_spec.csv`: 17 rows, **4 decision points** (`OQS_KEM_new`, `OQS_SIG_new`, `OQS_SIG_STFL_new`, `OQS_SIG_STFL_SECRET_KEY_new`) + 13 events (keypair / encaps / decaps / sign / verify, `context_arg = 1`); `liboqs_constants.csv`: 356 `OQS_*_alg_*` macros -> name strings, built by `liboqs/extract_headers.py` from **only two releases**, 0.10.0 and 0.16.0 (`raw_headers/0.10.0`: kem.h sig.h oqs.h; `0.16.0`: + sig_stfl.h); `liboqs_{0.10.0,0.16.0}_functions.csv` (16 / 39 `OQS_API` functions). Not in the vendored `qs-knowledge-base` snapshots (those hold OpenSSL, Windows, mbedTLS) | internal; header-derived rows inherit liboqs's MIT | the 4 decision points = the **coverage denominator**; events = which calls carry no parameter. Two releases only, and no per-algorithm functions: it supplies no tables |
| **liboqs's generic headers** `src/kem/kem.h`, `src/sig/sig.h`, `src/sig_stfl/sig_stfl.h` (read at every tag 0.7.2 ... 0.16.0) | the `#define OQS_KEM_alg_ml_kem_768 "ML-KEM-768"` macros (0.16.0: 41 KEM, 221 SIG, 70 SIG_STFL; 426 distinct strings over 0.7.2 - 0.16.0), `OQS_KEM` / `OQS_SIG` structs, 40 `OQS_API` declarations at 0.16.0 | **MIT** (`SPDX-License-Identifier: MIT` in each file; top-level `LICENSE.txt`: "The MIT license ... applies to liboqs in general"; third-party code under `src/*/<alg>/` has its own licences -- not read, not vendored) | the name source, through a generator |
| **liboqs's per-algorithm headers** `src/kem/<alg>/kem_<alg>.h`, `src/sig/<alg>/sig_<alg>.h`, `src/sig_stfl/{lms,xmss}/sig_stfl_*.h` | every exported per-algorithm function and its sizes (`OQS_API OQS_STATUS OQS_KEM_ml_kem_768_keypair(...)`, `#define OQS_KEM_ml_kem_768_length_public_key 1184`). 0.16.0: 19 headers, **1647 `OQS_API` functions** | MIT (SPDX line in each, checked: `kem_ml_kem.h`, `sig_ml_dsa.h`, ...) | symbol -> algorithm rules, generated |
| **liboqs's machine-readable metadata** `docs/algorithms/{kem,sig,sig_stfl}/*.yml` (present at every tag checked, 0.7.2 - 0.16.0) | per family: `nist-round`, `spec-version` (`ML-DSA-ipd` at 0.10.0, `ML-DSA` at 0.12.0; CROSS `1.2 ...` at 0.12.0, `2.2 ...` at 0.15.0), `standardization-status`; per parameter set: `name` (= the macro's string), `claimed-nist-level`, `claimed-security`, key / ciphertext / signature lengths, upstream SPDX ids | MIT (part of liboqs, no separate licence in `docs/`) | per-release metadata: NIST level, edition (draft / final / round), sizes. Cross-check: every `parameter-sets[].name` must equal a header macro string of the same release (test-asserted, as the PSA metadata file was for 0022) |
| **oqs-provider** `oqs-template/generate.yml` (tags 0.7.0 ... 0.12.0, 2026-10-08) | provider names -> liboqs macro + TLS code point: 31 KEM groups at `main` (`name_group: 'mlkem768'`, `oqs_alg: 'OQS_KEM_alg_ml_kem_768'`, hybrid `p256_` / `x25519_` / `x448_` prefixes with their own code points), ~100+ signature names (`mldsa65`, `p256_mldsa44`, `falconpadded512`, `snova1k` ...) | **MIT** (`LICENSE.txt`: "The MIT license ... applies to oqs-provider in general") | the decoder table for the OpenSSL route (section 4.5) |
| `vendor/liboqs/2026-10-01/` (already here) | `kem.h`, `sig.h`, `LICENSE.txt` from **`main`**, not a tag (MANIFEST.toml url `.../liboqs/main/...`); used by `scripts/generate_vocabulary.py` | MIT, recorded | kept as is for W1b; this pass vendors **pinned tags** separately (section 4.1) |

No licence question this time: liboqs and oqs-provider are MIT throughout for the files we would
read (headers and `docs/algorithms/*.yml`); the per-algorithm implementation directories with
other licences (Apache-2.0, CC0, public domain upstreams) are neither read nor vendored.

## 2. Prior art

| Work | What it does | Numbers published | Relation |
|---|---|---|---|
| **Kestrel**, Junaid, *Static Detection of Post-Quantum Cryptographic Algorithms in Stripped Binaries for Digital Forensic Examination and Migration Assurance* (arXiv 2608.25122, v2 2026-08-30) | identifies ML-KEM / ML-DSA in stripped binaries from their NTT constant tables in read-only data | recall 128/128, 0 false positives over 4 implementation lineages and build transformations incl. obfuscation; 6,224 binaries of a production Linux system -> 12 uncatalogued programs with ML-KEM (incl. OpenSSH's key exchange); parameter sets not mentioned in the abstract | complementary: says *ML-KEM code is here* (also statically linked, which this pass cannot see); not which parameter set a call chooses. Closest related work for W7 |
| Näther & Hirsch, *Hidden Ciphers and Where to Find Them* (arXiv 2608.04857, ICICS 2026; dossier 0020) | static scanner over source, configs, crypto files; CBOM output | F1 0.75 (synthetic), 52 PQ migration candidates in 10 services | source; no liboqs parameters |
| **Cryptoscope** (IBM, arXiv 2503.19531) | traces crypto API calls in source back to parameter sources, constant values | not checked in full | the same question on source code |
| `@quantakrypto/core` (npm) | JS/TS source detectors incl. "pre-standard Kyber presented as ML-KEM" and size mismatches | none | the Kyber-vs-ML-KEM edition question, on source |
| CodeQL quantum, sonar-cryptography | section 1 | -- | no liboqs |
| This repo, `crypto-bench` native samples (`generators/native/snip_c_libs.py`, liboqs 0.11.0) | 13 samples, each `OQS_KEM_new` / `OQS_SIG_new` with a macro through a `static` helper `oqs_kem(n)` | identification only so far | reused, with two truth fixes (section 5) |
| This repo, dossiers 0020 - 0022 | OpenSSL, Windows, mbedTLS / PSA | 364/364, 126/128, mbedTLS per family; wrong = 0 | the engine and method reused |

No prior work maps liboqs calls in binaries to the parameter set chosen, with or without a
measured accuracy.

## 3. What the binary contains: five facts that shape the design (verified in the headers)

1. **Algorithms are chosen by string, not by number.** Every generic factory takes
   `const char *method_name`: `OQS_KEM_new`, `OQS_SIG_new`, `OQS_SIG_STFL_new`,
   `OQS_SIG_STFL_SECRET_KEY_new`, and the probes `OQS_{KEM,SIG,SIG_STFL}_alg_is_enabled`. The macro
   is a string literal, so the call's argument is a pointer to `.rodata` -- the `str` value the
   engine already reads (`openssl_name`). No enum tables, no struct offsets: the per-release
   machinery of 0022 is needed for *meaning*, not for numbers. No macro's string changed and no
   string had two macros across 0.7.2 - 0.16.0 (checked over all 426 strings).

2. **The same string meant different algorithms in different releases.** From the release notes
   and `docs/algorithms/*.yml` per tag:

   | string | meaning by release | distinguishable by soname? |
   |---|---|---|
   | `ML-KEM-512/768/1024` | 0.10.x: FIPS 203 **ipd** (`kem_ml_kem.h` 0.10.0: `#define OQS_KEM_ml_kem_512_keypair OQS_KEM_ml_kem_512_ipd_keypair`); 0.11+: FIPS 203 final | yes: `.so.5` vs `.so.6+` |
   | `ML-DSA-44/65/87` | 0.10 - 0.11: FIPS 204 **ipd**; 0.12+: FIPS 204 final | yes: `.so.5`, `.so.6` vs `.so.7+` |
   | `HQC-128/192/256` | <= 0.9: Round 3; 0.10 - 0.15: Round 4 (then renamed `HQC-1/3/5`, new version, 0.16) | yes (`.so.4` vs `.so.5+`) |
   | `FrodoKEM-640-AES` etc. | <= 0.15: the original (now "ephemeral") FrodoKEM; 0.16: the salted variant, the old one renamed `eFrodoKEM-*` | **no**: 0.15 and 0.16 are both `.so.9` |
   | `MAYO-*`, `cross-rsdp*` | 0.11 - 0.12: NIST additional signatures Round 1; 0.13+: Round 2; CROSS 2.2 from 0.15 (`spec-version`) | partly (`.so.7` holds 0.12 and 0.13) |

   Removed / renamed strings: Kyber-90s, Dilithium-AES, Saber, NTRU-Prime ntrulpr, Picnic, Rainbow,
   SPHINCS+-Haraka / SHA256 / SHAKE256 robust (0.8.0); `ML-KEM-*-ipd` (0.11), `ML-DSA-*-ipd`
   (0.12); `Dilithium2/3/5` (0.15); `SPHINCS+-SHA2/SHAKE-*-simple` and `HQC-128/192/256` (0.16);
   NTRU removed in 0.8, re-added in 0.15. Kyber (Round 3) was announced as removed after 0.12 but
   its macros and `src/kem/kyber` are still in 0.16.0.

3. **Sonames** (`SOVERSION` in `src/CMakeLists.txt`, read per tag; Ubuntu WSL's bench build of
   0.11.0 confirms `liboqs.so.6`):

   | release | 0.7.x | 0.8.0 | 0.9.x | 0.10.x | 0.11.0 | 0.12.0, 0.13.0 | 0.14.0 | 0.15.0, 0.16.0 |
   |---|---|---|---|---|---|---|---|---|
   | soname | `.so.2` | `.so.3` | `.so.4` | `.so.5` | `.so.6` | `.so.7` | `.so.8` | `.so.9` |

   One library, so a family is one soname (simpler than 0022's sets). Two sonames hold two
   releases; inside them, the values both releases agree on are reported and the rest (FrodoKEM
   salted / ephemeral, MAYO / CROSS round) stay unread -- 0022's `name:any` policy. A narrower
   family can be proven by an import only one release exports (e.g. `OQS_KEM_efrodokem_*` or
   `OQS_SIG_mqom2_*` -> 0.16; `OQS_SIG_supports_ctx_str` -> >= 0.14). Windows DLLs are
   unversioned (`oqs.dll` / `liboqs.dll`): no family, agreed values only.

4. **Per-algorithm exports carry the algorithm in the symbol.** liboqs builds with
   `CMAKE_C_VISIBILITY_PRESET hidden` (top-level `CMakeLists.txt`, every tag from 0.10) and
   `OQS_API = visibility("default")`, so exactly the `OQS_API` functions are exported. Of 0.16.0's
   1647 per-algorithm exports, 1635 map mechanically to a macro by suffix
   (`OQS_KEM_ml_kem_768_keypair` -> `OQS_KEM_alg_ml_kem_768`; `OQS_SECRET_KEY_LMS_SHA256_H10_W1_new`
   -> `OQS_SIG_STFL_alg_lms_sha256_h10_w1`); the other 12 are family-level (`OQS_SIG_STFL_alg_xmss_sign`,
   `..._lms_verify`) and give the family only. The `OQS_KEM_<alg>_new(void)` constructors are
   *not* `OQS_API` -- hidden, never imported. A call to `OQS_KEM_ml_kem_768_encaps` needs no
   argument at all: a symbol rule with `algorithm` + `implies` (parameter set), like Go's
   `crypto/mlkem.GenerateKey768`.

5. **Operations go through the object, often indirectly.** `OQS_KEM_keypair(kem, ...)` is a real
   export, but programs as often call `kem->keypair(pk, sk)` (a function pointer in `OQS_KEM`):
   an indirect call with no import. Either way the algorithm is fixed at the factory; operations
   carry no parameter (`context_arg = 1` in the KB). `OQS_SIG_sign_with_ctx_str` (0.12+) adds a
   context string -- message data, not a parameter.

## 4. Design (additive to 0020 - 0022)

### 4.1 Vendored (`scripts/vendor_fetch.py`, pinned tags, `LICENSE.txt` with them)

New source `liboqs-api-headers`, one directory per tag: the three generic headers, the
per-algorithm `kem_*.h` / `sig_*.h` / `sig_stfl_*.h`, `docs/algorithms/*/*.yml`, `src/CMakeLists.txt`
(the soname, read not typed), `LICENSE.txt`. Proposed tags -- one per soname, plus the second
release of each shared soname:

**0.7.2, 0.8.0, 0.9.2, 0.10.1, 0.11.0, 0.12.0, 0.13.0, 0.14.0, 0.15.0, 0.16.0** (10).

Where they occur: 0.7.2 Debian sid `liboqs2`; 0.8.0 Fedora 39, nixpkgs 24.05; 0.9.2 Fedora 40,
openSUSE Leap 15.6 (oss); 0.10.x Fedora 41 GA, Rosa 13; 0.11.0 the bench, CentOS Stream 10
AppStream, nixpkgs 24.11; **0.12.0 Fedora 41 - 44, CentOS Stream 10, SLE 15 SP6 updates, ALT p11**
(the distro release); 0.13.0 nixpkgs 25.05; 0.15.0 vcpkg, nixpkgs 25.11 / 26.05, pkgsrc;
**0.16.0** Homebrew, MacPorts, MSYS2, FreeBSD, openSUSE Tumbleweed, AUR (repology, 2026-11-09).
oqs-provider's `generate.yml` at its tags 0.7.0, 0.8.0 (Fedora / CentOS 10's), 0.10.0, 0.12.0.
The KB snapshot gains `liboqs_crypto_api_spec.csv` (same commit `cd86e31`).

### 4.2 Generator

`scripts/generate_c_param_rules_liboqs.py --check` -> `params/c_rules_liboqs.toml` and
`params/liboqs_tables_generated.json`; shared helpers (prototype parsing, `library_abi` family
emission) imported from the mbedTLS generator, not copied.

- Tables per family: string -> {kind KEM / SIG / SIG_STFL, family, parameter set, claimed NIST
  level, `spec-version` / `nist-round` (the edition), sizes}, from the headers' macros joined to
  the yml `parameter-sets`. A family's table holds only that release's strings.
- `any` table: strings whose metadata agree in every release that has them (`ML-KEM-768` ->
  ML-KEM-768 with edition unread; `Falcon-512` fully).
- Normalised names for the CBOM: `ML-KEM-768`, `ML-DSA-65`, `SLH-DSA-SHA2-128s` (from
  `SLH_DSA_PURE_SHA2_128S`; prehash variants keep their hash), `SPHINCS+-SHA2-128f-simple` (not
  SLH-DSA: Round 3.1, a different standard), `Kyber768` (not ML-KEM), `XMSS-SHA2_10_256`,
  `LMS_SHA256_H10_W4` and two-level HSS strings as written. No renaming across editions.

### 4.3 Rules (examples)

- **By string**, unscoped with `decode = "liboqs_kem:any"` etc., plus one `library_abi`-scoped
  rule per family where the family's table differs from `any`: `OQS_KEM_new` arg 1 ->
  `algorithm` + `parameter_set` + `nist_level` (+ `standard` where the family fixes it),
  `OQS_SIG_new`, `OQS_SIG_STFL_new`, `OQS_SIG_STFL_SECRET_KEY_new` (0.11+ only, `.so.6+`).
- **By symbol** (generated, ~1635 per release, union across releases): `OQS_KEM_<alg>_{keypair,
  keypair_derand, encaps, encaps_derand, decaps}`, `OQS_SIG_<alg>_{keypair, sign, verify,
  sign_with_ctx_str, verify_with_ctx_str}`, `OQS_SIG_STFL_alg_<alg>_*`, `OQS_SECRET_KEY_<ALG>_new`:
  `algorithm`, `implies` parameter set, `operation` from the suffix. Generated rules, not a
  pattern match, so a symbol outside the vendored releases is not guessed.
- **Probes**: `OQS_*_alg_is_enabled(name)` names an algorithm the program *asks about*; proposed
  as a separate `operation = "probe"` (question 2).
- **Events** (`OQS_KEM_keypair`, `encaps`, `decaps`, `OQS_SIG_sign`, ...): no parameter; listed
  as `NO_PARAMETER` in the coverage report, `links` to the factory rule (informational, as in
  `go_rules_pqca.toml`).

### 4.4 Schema / engine, additive only

- Decoders `liboqs_kem`, `liboqs_sig`, `liboqs_sig_stfl`, each `name:family` like
  `mbedtls_decode.decoder`; a string not in the family's table (or in `any`) is reported as
  written with `note = "not a liboqs <release> identifier"` -- at run time `OQS_KEM_new` would
  return NULL, but the program still names it (inventory).
- Family detection: `liboqs_tables.family_tags` from the `DT_NEEDED` soname, narrowed by
  release-unique imports (section 3.3). Reuses `Rule.library_abi`; no new field.
- **Nothing new in `CryptoFacts.java`**: `str` arguments, helper parameters (0020 c08 / 0022 m08
  candidates) and imports are all existing facts.

### 4.5 The OpenSSL route (oqs-provider)

What the OpenSSL rules already read (`c_rules_openssl.toml`, `decode.py`):
`EVP_PKEY_CTX_new_from_name` arg 2, `EVP_PKEY_Q_keygen` arg 3, `EVP_SIGNATURE_fetch` /
`EVP_KEM_fetch` / `EVP_KEYMGMT_fetch` arg 2 (`openssl_name`: a name with no EVP getter is reported
**upper-cased as written**, so `"mldsa65"` -> `MLDSA65`, `"p256_mldsa44"` -> `P256_MLDSA44`),
and `SSL_CTX_set1_groups_list` via `SSL_CTX_ctrl(92)` (`openssl_groups_list`: tokens the KB's
`tls_groups.csv` knows -- `X25519MLKEM768`, `SecP256r1MLKEM768`, `MLKEM768` -- are normalised;
`p256_mlkem768`, `x25519_frodo640aes`, `bikel1` are kept as written). So the oqs-provider names
already arrive in the CBOM, un-normalised. Additions proposed:

- a generated alias table from oqs-provider's `generate.yml` (provider name -> liboqs macro ->
  normalised name, hybrid partner curve), used by `openssl_name` and `_group` as a fallback
  after OpenSSL's own names (OpenSSL 3.5's native `ML-KEM-768` / `MLKEM768` / `mldsa65` win; the
  two spell ML-DSA the same, so no conflict);
- rules for `OSSL_PROVIDER_load` / `OSSL_PROVIDER_try_load` arg 2 (`"oqsprovider"`: evidence
  for the inventory that the names come from liboqs, not OpenSSL's default provider) and for
  `SSL_CTX_set1_sigalgs_list` (`SSL_CTX_ctrl(98)`, not covered today), both checked against the
  OpenSSL headers by the existing generator.

## 5. Measurement plan (the three numbers of section 7 of the plan)

1. **API coverage** (`scripts/param_api_coverage.py`, test-asserted): the KB's 4 decision points
   vs rules (expected 4/4), 13 events as `NO_PARAMETER`. Beyond the KB, counted separately: the
   per-algorithm exports (generated rules / exports in the headers, per release; expected 100% of
   the 1635 mappable at 0.16.0, the 12 family-level ones as family only) and the probes.
2. **Accuracy on ground truth** (`crypto-bench/studies/cparams`, new `q*` programs with
   `truth.toml`, `since` / `before` bound by release): q01 KEMs by macro (ML-KEM x3, Kyber,
   FrodoKEM / eFrodoKEM, HQC, BIKE, McEliece, NTRU, sntrup761), q02 signatures (ML-DSA, Falcon /
   padded, SLH-DSA pure + prehash, SPHINCS+, MAYO, CROSS, UOV, SNOVA, MQOM), q03 XMSS / XMSS^MT /
   LMS (`-DOQS_ENABLE_SIG_STFL_XMSS=ON -DOQS_ENABLE_SIG_STFL_LMS=ON
   -DOQS_HAZARDOUS_EXPERIMENTAL_ENABLE_SIG_STFL_KEY_SIG_GEN=ON`, all default OFF), q04
   per-algorithm direct calls, q05 the OpenSSL route against OpenSSL 3.5.0 + oqs-provider
   (`EVP_PKEY_CTX_new_from_name("mldsa65")`, groups `"X25519MLKEM768:p256_mlkem768"`,
   `OSSL_PROVIDER_load`), q06 run-time names (loop over `OQS_KEM_alg_identifier(i)`, `getenv`):
   must yield no value, q07 a name through a helper's parameter (the bench's `oqs_kem(n)`; two
   callers -> candidates), q08 release-dependent strings (ML-KEM-768 under `.so.5` -> ipd,
   FrodoKEM under `.so.9` -> variant unread, Dilithium2 under `.so.9` -> "not a 0.15 identifier").
   Built against the 10 releases where each API exists x x86-64 gcc -O0 / -O2 / -O2 stripped,
   aarch64 clang -O2, shared libraries, with the bench's `build_liboqs` recipe (`libs.py`;
   `-DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF`) into `/root/blibs/cparams-liboqs` in WSL
   (cmake, ninja, gcc, clang present; 0.11.0 already in `/root/blibs/liboqs-0.11.0`). About 150
   binaries. Verdicts exact / candidates / wrong / missed; **wrong = 0** is the gate; plus the
   `--no-abi` run (agreed values only) as for 0022.
   Truth fixes in the bench's liboqs samples: `sphincs_sha2_128s` / `sphincs_shake_256f` are
   labelled `SLH-DSA-*` but call SPHINCS+ Round 3.1 macros; `Kyber-512` should be `Kyber512`
   (liboqs's string) if the bench compares names.
3. **Real programs** (`real.py`, no truth). **Ubuntu ships no liboqs in any release**
   (packages.ubuntu.com: no results; Launchpad shows only 0.7.x / 0.8.0 uploads to `-proposed`,
   all deleted or superseded, never released); Debian has `liboqs2` 0.7.2 in **sid only**. So the
   set comes from RPM distributions, fetched and unpacked with `rpm2cpio` in WSL (present; nothing
   installed): Fedora 43 `liboqs` 0.12.0 + `oqsprovider` 0.8.0 (`oqsprovider.so` -> `liboqs.so.7`),
   CentOS Stream 10 `liboqs` / `oqsprovider`, openSUSE Tumbleweed `liboqs` 0.16.0 + oqs-provider
   (`.so.9`), and their reverse dependencies found with `dnf repoquery --whatrequires` /
   `zypper search --requires` in a throw-away container. Expected: few programs beyond
   oqs-provider itself (OQS-OpenSSH's and the oqs-demos' build recipes link liboqs statically --
   to be confirmed on the binaries). If the
   set is too thin, build two or three against 0.12.0 / 0.16.0 (oqs-provider, OQS-OpenSSH with a
   shared liboqs, `liboqs/tests/example_kem.c` / `example_sig.c`), marked as built by us.
   Before / after: (a) unclassified decision points, (b) rule-matched arguments left unread.

Not counted as done until all three are in this dossier with before / after, and ruff, mypy,
pytest are green with OpenSSL, Windows, mbedTLS and Go tests unchanged.

## 6. Expected gaps (to be confirmed by the numbers)

- **Static linking** -- the common case for liboqs consumers (OQS-OpenSSH, OQS-BoringSSL,
  oqs-demos, embedded): no import names, nothing to analyse (W7). Kestrel-style NTT tables
  (section 2) would at least say "ML-KEM / ML-DSA code is here".
- **Run-time choice** is the norm in liboqs's own idiom: speed / test / example programs loop over
  `OQS_KEM_alg_identifier(i)`; applications read the name from a config or command line
  (`ssh -o KexAlgorithms=...` in OQS-OpenSSH, OpenSSL's `-groups`). Unread by design.
- **oqs-provider itself**: `OQS_KEM_new(oqs_name)` in `oqsprov/oqsprov_keys.c` (0.12.0) receives the name
  through `oqsx_key_new`'s parameter from ~100 macro-generated callers
  (`MAKE_KEM_KEYMGMT_FUNCTIONS(mlkem768, OQS_KEM_alg_ml_kem_768, 192)`) or a static table: at
  best a long candidate list, which is the provider's **capability set**, not a choice (question 3).
- **Language wrappers**: liboqs-python loads `liboqs` with `ctypes` (no `DT_NEEDED`), liboqs-go via
  cgo with `C.CString(name)` (run time), liboqs-java via JNI: not this pass.
- **Indirect calls** `kem->keypair(...)`: operations not seen as calls; harmless (no parameter).
- **Shared sonames** `.so.7` (0.12 / 0.13) and `.so.9` (0.15 / 0.16): edition fields that differ
  stay unread unless a release-unique import narrows the family; unversioned Windows DLLs get
  agreed values only.
- **Build-disabled algorithms** (HQC off by default 0.13 - 0.15, XMSS / LMS off by default): the
  string is still in the caller; the library may refuse it at run time. Reported, noted.

## 7. Questions for the user

1. **Release set**: all ten tags of section 4.1 (one per soname, plus 0.13.0 and 0.15.0 for the
   shared sonames), as for mbedTLS -- or only 0.10.1 onwards (the ML-KEM era; 0.7 - 0.9 survive
   only in Debian sid and old Fedora / nixpkgs)?
2. **Edition field**: report ML-KEM / ML-DSA from liboqs 0.10 - 0.11 as a separate value
   (`standard = "FIPS 203 ipd"` vs `"FIPS 203"`), or fold the edition into the algorithm name
   (`ML-KEM-768-ipd`)? And should `OQS_*_alg_is_enabled(name)` probes be reported (as
   `operation = "probe"`) or ignored?
3. **oqs-provider's own binary**: report its constant names as the provider's capability set (one
   component per algorithm, `operation = "provides"`), or leave the library's internal calls to
   the static scan's string findings and analyse only programs that *use* it?
4. **Real programs**: Ubuntu has none; may I fetch Fedora 43, CentOS Stream 10 and openSUSE
   Tumbleweed RPMs (and run `dnf` / `zypper` queries in a throw-away container) in WSL, and build
   oqs-provider / OQS-OpenSSH against shared liboqs if that set is too thin?
5. **Vendor source**: add `liboqs-api-headers` (pinned tags) beside the existing `vendor/liboqs`
   (which tracks `main`, used by the W1b vocabulary), or repoint the vocabulary at the 0.16.0 tag
   too?

## 8. Decisions (2026-11-09)

The user agreed to all recommendations:

1. All ten releases, 0.7.2 - 0.16.0, each its own release family.
2. The edition is a field on the finding (`ML-KEM-768`, edition `FIPS 203 draft` for 0.10.x);
   `OQS_*_alg_is_enabled` probes are not reported as use.
3. oqs-provider's own binary is reported as the algorithms it provides, marked as provided, not
   as an application's use.
4. Real programs: Fedora / CentOS Stream / openSUSE packages downloaded and unpacked in WSL,
   nothing installed.
5. A new pinned vendor source per release; the existing `vendor/liboqs` is left as it is.

## 9. Results (2026-11-11)

### 9.1 What was built

- `vendor/liboqs-api-headers/2026-11-10/<release>/` (MIT): 10 tags 0.7.2 - 0.16.0, 335 files --
  generic and per-family headers, `docs/algorithms/*/*.yml`, `src/CMakeLists.txt`, LICENSE.txt;
  the families per tag read from each tag's tree. The KB snapshot `qs-knowledge-base/2026-11-10`
  adds `liboqs_crypto_api_spec.csv` (4 decision points, 13 events).
- `scripts/generate_c_param_rules_liboqs.py --check` -> `c_rules_liboqs.toml` (2,076 rules) and
  `liboqs_tables_generated.json`. Identifier -> algorithm, edition (`nist-round` /
  `spec-version`: `FIPS 203 draft`, `FIPS 203`, `NIST round 4, 2025-08-22`), parameter set
  (LMS, XMSS, XMSS^MT), prehash (`HashSLH-DSA-*`). A final name a release binds to the draft
  implementation (0.10's ML-KEM, 0.10 - 0.11's ML-DSA, `#define ..._keypair ..._ipd_keypair`)
  takes the draft's parameter set. Exports read per release: 0.16.0 1,635 + 12 family-level,
  as section 3.4 predicted.
- Families are sonames (`liboqs-so2` ... `liboqs-so9`); 0.12 / 0.13 (`.so.7`) and 0.15 / 0.16
  (`.so.9`) share one, whose table keeps what both agree on (FrodoKEM's edition under `.so.9`
  stays unread). **Not done:** narrowing a shared soname by a release-unique import (section 3.3).
- Scan time: `params/liboqs_tables.py`, `params/liboqs_decode.py` (`liboqs_algorithm`,
  `_parameter_set`, `_edition`, `_hash`, each `:family`), field `edition`; `c_api.abi` and the
  rule loader take mbedTLS's and liboqs's families. A name no release defines is reported as
  written (inventory); probes have no rule (decision 2).
- Decision 3: a shared object exporting `OSSL_provider_init` is an OpenSSL provider; every
  finding in it is `provider_internal` (usage `library-internal`).
- API coverage (`param_api_coverage.py`, test-asserted): KB decision points 4 / 4.

### 9.2 Ground truth (`crypto-bench/studies/cparams`, q01 - q08)

13 liboqs builds (`build_liboqs.sh`: every release x86-64 gcc, 0.10.1 / 0.12.0 / 0.16.0 also
aarch64 clang; shared, every algorithm, XMSS / LMS key generation on), 129 binaries (x86-64
-O0 / -O2 / -O2 stripped and aarch64 -O2 where built, else x86-64 -O2), Ghidra 12.1.4.

| | expectations | exact | wrong | missed |
|---|--:|--:|--:|--:|
| all (soname family from DT_NEEDED) | 382 | **366 (96%)** | **0** | 16 |
| of which `edition` | 83 | 83 | 0 | 0 |
| x86-64 -O0 / -O2 / -O2 stripped / aarch64 -O2 | 67 / 181 / 67 / 67 | 67 / 171 / 64 / 64 | 0 | 0 / 10 / 3 / 3 |
| q07 run-time names (no value may be reported) | 19 | 19 | 0 | 0 |

Spurious values: 0. The 16 misses are all q08 (a name through a helper's parameter) at -O2: the
helper passes its first parameter unchanged in the register to `OQS_KEM_new`, whose prototype
Ghidra does not know, so the decompiled call has no argument (at -O0 both candidates are found).
The OpenSSL / mbedTLS helpers (c08, m08) are not affected. Fix: give Ghidra the argument counts of
the ruled functions before decompiling -- the same engine step 0019 lists for Go; it changes
CryptoFacts.java for every language and needs the full corpus re-run.

`--no-abi` (the `any` tables only): no edition is claimed where releases disagree (ML-KEM-768,
ML-DSA-65: withheld). The scorer pools a program's calls per function, so q02 / q03's withheld
edition is counted "wrong" (32) beside the other call's correct value; per call it is "not
claimed". 5 values beyond the truth: Dilithium2 under 0.15 / 0.16 reported as round 3.1 -- what
the name meant in every release that defined it, though those two no longer accept it.

### 9.3 Real programs

Fedora 43 and openSUSE Tumbleweed, unpacked in WSL (nothing installed): the only package
depending on liboqs in either is oqs-provider (Fedora 43 `liboqs` 0.12.0-5 + `oqsprovider`
0.8.0-3, `.so.7`; Tumbleweed `liboqs9` 0.16.0 + `oqs-provider` 0.11.0.32, `.so.9`).

| binary | family | call sites | arguments read | value recovered | unclassified |
|---|---|--:|--:|--:|--:|
| oqsprovider 0.8.0 (Fedora 43) | liboqs-so7 | 32 | 59 (both) | 26 (44%, both) | 0 |
| oqsprovider 0.11.0 (Tumbleweed) | liboqs-so9 | 19 | | | 0 |

Its own `OQS_KEM_new` / `OQS_SIG_new` calls stay unread, as section 6 expected: the name comes
through `oqsx_key_new`'s parameter from macro-generated callers or a table. Its capability set
comes from the static scan (oqsprovider 0.8.0: 21 assets -- ML-KEM-512/768/1024,
ML-DSA-44/65/87, Falcon, BIKE, FrodoKEM, X25519MLKEM768 ...), now all `library-internal`
(decision 3). Static liboqs consumers (OQS-OpenSSH, oqs-demos) were not in the repositories.

