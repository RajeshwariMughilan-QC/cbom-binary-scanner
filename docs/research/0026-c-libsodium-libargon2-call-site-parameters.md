# 0026 — C call-site parameters, libsodium and libargon2: password-hash costs, release families for meaning

**Written:** 2026-11-09. **Status:** done 2026-11-12 (results in section 9; decisions in section 8).
**For:** the optional `--ghidra`
pass (`params/`), workstream W3 of `docs/plans/call-site-parameters-other-languages.md`, after
liboqs (0025): which algorithm and which parameters a native binary's calls into libsodium
(`libsodium.so.N`) and the Argon2 reference implementation (`libargon2.so.N`) choose. libsodium
names the algorithm in the function (`crypto_aead_xchacha20poly1305_ietf_encrypt`,
`crypto_box_curve25519xsalsa20poly1305`, `crypto_sign_ed25519`), so identification is by import
name and most sizes are fixed by the symbol. The parameters that vary are the **password-hash
costs** -- `crypto_pwhash(out, outlen, passwd, passwdlen, salt, opslimit, memlimit, alg)`,
`crypto_pwhash_str*`, `crypto_pwhash_scryptsalsa208sha256*`, libargon2's `t_cost`, `m_cost`,
`parallelism`, `type`, `version` -- plus a few variable lengths (`crypto_generichash` outlen /
keylen, `crypto_kdf_derive_from_key` subkey_len). Inventory facts only. Same engine as 0020 - 0022,
0025; uses the schema fields `memory_cost` and `parallelism` the user approved in 0024 section 8.

## Why

Password hashing is where a CBOM most needs parameters: "Argon2id" alone says nothing, Argon2id
with t=1, 8 KiB is not the same finding as t=3, 1 GiB. libsodium and libargon2 are how C programs
on Linux do it: on Ubuntu 24.04, **87 ELF files in 54 packages** link `libsodium.so.23` or
`libargon2.so.1`, and **34 files in 25 packages import a password-hash API** (section 5.3,
measured). The static scan already reports "Argon2 / scrypt / BLAKE2b present" from the import
names; this pass says which variant, how many passes, how much memory, how many lanes.

## 1. Knowledge bases surveyed (checked 2026-11-09, from the sources themselves)

| Source | libsodium / libargon2 content | Licence | Use here |
|---|---|---|---|
| **PQCA / cbomkit sonar-cryptography** (`main` at `bee9964`, 2026-10-23, README "Supported languages and libraries") | Java (JCA, BouncyCastle light-weight), Python (pyca), Go (stdlib, x/crypto hkdf / pbkdf2 / sha3), C# (in development). **No C, no libsodium, no Argon2 C API** | Apache-2.0 | none |
| **CodeQL** `cpp/ql/lib/experimental/quantum/` (`main`, last change still `cf88e3f`, 2025-10-08; listing: `Language.qll`, `OpenSSL/`) | **No libsodium, no libargon2** | MIT | none |
| **QuantShield KB** (the user's, commit `cd86e31`, 2026-10-28) `knowledge_base/C/crypto_api_spec/libsodium_crypto_api_spec.csv` | 189 rows, **28 decision points**: `crypto_pwhash`, `_str`, `_str_alg`, `_argon2i(_str)`, `_argon2id(_str)`, `crypto_kdf(_blake2b)_derive_from_key`, `crypto_kdf_hkdf_sha{256,512}_{extract,expand,extract_init}`, and the multi-part `*_init` functions (sign, generichash, HMAC, SHA-2, secretstream, aes256gcm_beforenm, onetimeauth) whose "decision" is the name; the rest events with `algorithm_hint` from the name | internal; header-derived rows inherit libsodium's ISC | the decision points = the **coverage denominator** for libsodium; the events' hints cross-check the generated symbol table |
| KB `C/crypto_api_spec/libsodium_constants.csv` | 5 rows: `crypto_pwhash_ALG_ARGON2I13` / `ARGON2ID13` (+ the per-variant aliases), `ALG_DEFAULT` ("Argon2i in 1.0.12, Argon2id in 1.0.22 -- only the family is certain") | as above | names only; section 3.2 shows the default is decidable from the soname |
| KB `C/libsodium/` | real headers of **three** tags (1.0.0, 1.0.12, 1.0.22; 52 of the ~77 headers), `libsodium_{1.0.0,1.0.12,1.0.22}_functions.csv` (174 / 336 / 412 rows), `libsodium_versioned_functions.csv` (first_seen), `NOTES.md` | ISC headers | API history cross-check; too few releases and headers to be the number source |
| KB `C/crypto_api_spec/libargon2_crypto_api_spec.csv`, `libargon2_constants.csv`, `C/libargon2/raw_headers/20190702/argon2.h` | 19 rows, **11 decision points** (`argon2{i,d,id}_hash_{raw,encoded}`, `argon2{i,d,id}_ctx`, `argon2_hash`, `argon2_ctx`), 8 `*_verify*` events; `argon2_type` names | header: CC0-1.0 OR Apache-2.0 | coverage denominator for libargon2. Its note "`*_ctx` costs are struct fields, not read" is what section 4.4 adds |
| KB `common/kdf_cost_arguments.csv` | `crypto_pwhash*` passes = arg 6 (`_str`: 4), memory **bytes** = arg 7 (`_str`: 5); `argon2*_hash_*` / `argon2_hash` passes arg 1, memory **KiB** arg 2. **Missing**: scrypt (`crypto_pwhash_scryptsalsa208sha256*`), parallelism, `argon2_hash`'s type (13) / version (14), output / salt lengths | internal (positions checked against headers by the KB) | argument positions cross-checked by the generator against the vendored prototypes (as 0020 did) |
| KB `common/kdf_cost_constants.csv` | `crypto_pwhash(_argon2id)_{OPS,MEM}LIMIT_*` values with "Argon2i's was ..." notes | header-derived | cross-check only; numbers come from the vendored headers |
| **libsodium's own headers** `src/libsodium/include/sodium/*.h` (fetched 2026-11-09 at 1.0.0, 1.0.5, 1.0.6, 1.0.8, 1.0.9 - 1.0.16, 1.0.17 / 18 / 19 / 20 / 21 / 22-RELEASE for pwhash; full include dir at 9 edge tags) | every `SODIUM_EXPORT` prototype (297 at 1.0.0, 603 at 1.0.18, 750 at 1.0.22), every `*_KEYBYTES` / `*_NPUBBYTES` / `*_ABYTES` / `*_OPSLIMIT_*` / `*_MEMLIMIT_*` / `*_ALG_*` / `*_PRIMITIVE` define | **ISC** (`LICENSE` at 1.0.20-RELEASE, "Copyright (c) 2013-2024 Frank Denis"; same text at every tag read) | the number and size source, through a generator |
| libsodium's `configure.ac` per tag | `SODIUM_LIBRARY_VERSION` (libtool current:revision:age) -> the soname, and `DLL_VERSION` | ISC | release families (section 3.1), read, not typed |
| `vendor/libsodium-symbols/2026-10-03/` (already here) | `emscripten-symbols.def` (651 exports, 1.0.20-RELEASE) + `LICENSE`; used by `scripts/harvest_symbols.py` (W1 export manifest) | ISC, recorded in its `MANIFEST.toml` | kept as is; this pass vendors pinned headers separately (section 4.1) |
| **Argon2 reference** `P-H-C/phc-winner-argon2`, `include/argon2.h`, `Makefile` (tags 20151206, 20160406, 20160821, 20161029, 20171227, 20190702; `master` last commit 2021-06-25, no tag since) | 25 `ARGON2_PUBLIC` functions (20161029 onward), `argon2_type`, `argon2_version`, `argon2_context` | **CC0-1.0 OR Apache-2.0**, at the user's option (`LICENSE`: "You may use this work under the terms of a Creative Commons CC0 1.0 License/Waiver or the Apache Public License 2.0, at your option"; same in each header) | prototypes, enum values, struct offsets, soname (`ABI_VERSION`) |

Licences: **no question this time.** libsodium is ISC (permissive, no copyleft option); Argon2 is
CC0 *or* Apache-2.0 and I propose to record it as taken under **Apache-2.0** (as for mbedTLS),
deriving only names, numbers and offsets. libsodium's bundled third-party code is not read.

## 2. Prior art

| Work | What it does | Numbers published | Relation |
|---|---|---|---|
| Tippe & Berner, *Evaluating Argon2 Adoption and Effectiveness in Real-World Software* (arXiv 2504.17121 v2, 2025-10-30; LNCS 15993) | GitHub repositories using Argon2; parameters extracted **by hand** from source; cracking-cost simulation | 1,032 Argon2 repositories found; 253 starred -> **161 with usable Argon2id parameters**; **46.6 % weaker than OWASP** (75 weaker / 86 stronger); most frequent configs t=3 / m=4096 KiB (33), t=3 / 64 MiB (28), t=2 / 19456 KiB (11); OWASP's 46 MiB cuts compromise by 42.5 % vs SHA-256 at $1 per account | the inventory question on source, manually; no binaries, no per-library split. Shows the values our pass reports are the ones that matter, and that library defaults dominate (section 3.3) |
| **CryptoREX** (Zhang et al., RAID 2019; dossier 0020) | lifts firmware binaries to IR, taint over 165 crypto APIs, misuse rules | 521 images, 679 misuses, 24.2 % of images violate a rule | names-at-call-sites works on binaries; the paper's rules are misuse checks; no Argon2 / scrypt cost extraction reported |
| CryptoGuard, CogniCrypt-SAST, CryptoAPI-Bench (Java source); NDSS'22 poster on crypto-detector failures | PBE iteration-count rules (thresholds 500 / 1,000; NDSS'24 slides: CogniCrypt flags 10,000 against a 1,000 minimum) | per-tool | iteration counts as a rule target, on Java source; no memory cost, no binaries |
| Fluid Attacks SAST rules (Dart) | flags Argon2 memory / hash length below thresholds in source | none | same parameters, source only |
| This repo, `crypto-bench` native samples (`generators/native/snip_c_libs.py`) | libsodium 1.0.20: 17 samples incl. `pwhash_argon2id`, `pwhash_argon2i`, `pwhash_scrypt` (interactive limits); argon2 20190702: `argon2id_hash_raw(2, 1<<12, 1, ...)`, `argon2i_hash_raw` | identification only so far | reused as study inputs; their truth gains the parameters |
| This repo, 0020 c04 | `EVP_PBE_scrypt(..., N=16384, r=8, p=1, ..., keylen=64)`: arg 10 is a **stack argument** on x86-64 and was read exactly | 364/364 exact (OpenSSL) | evidence that `crypto_pwhash`'s 7th / 8th and `argon2_hash`'s 13th / 14th arguments are reachable with the existing facts |

No prior work extracts password-hash costs (passes, memory, lanes, variant) from compiled binaries,
with or without a measured accuracy. The closest, Tippe & Berner, does it manually on source.

## 3. What the binary contains: five facts that shape the design (verified in the headers)

1. **Sonames** (libtool `current - age` from `configure.ac` per tag; Ubuntu 24.04's
   `libsodium23` 1.0.18-1ubuntu0.24.04.1 confirms `.so.23`):

   | libsodium | 1.0.0 - 1.0.5 | 1.0.6 | 1.0.7 - 1.0.14 | 1.0.15 - 1.0.18 | 1.0.19 - 1.0.22 |
   |---|---|---|---|---|---|
   | soname | `.so.13` | `.so.17` | `.so.18` | `.so.23` | `.so.26` |
   | `DLL_VERSION` | 6 | 7 | 8 | 8 (1.0.15/16), 23, 24 | 26 |

   Argon2 reference: no soname at 20151206; `libargon2.so.0` at 20160406 - 20161029; **`.so.1`**
   (`ABI_VERSION = 1`) at 20171227, 20190702 and `master` (Ubuntu 24.04 `libargon2-1`
   0~20190702+dfsg-4build1, every importer in section 5.3 needs `libargon2.so.1`). Windows: the
   reference Makefile builds an unversioned `libargon2.dll`; libsodium's MSVC solution an
   unversioned `libsodium.dll` (MinGW libtool names carry a number; not checked on binaries).

2. **No prototype changed meaning; one group of numbers changed, at a soname boundary.** Diffing
   every `SODIUM_EXPORT` prototype across 1.0.0 -> 1.0.5 -> 1.0.6 -> 1.0.8 -> 1.0.14 -> 1.0.15 ->
   1.0.18 -> 1.0.19 -> 1.0.22: zero arity or argument-order changes; the only signature diffs are
   cosmetic (`const char *str` vs `str[]`, `const` placement, 1.0.15 -> 1.0.18
   `crypto_sign_final_verify`'s sig gains `const`). Exports are only added, except
   `crypto_stream_aes128ctr*` (removed 1.0.15), `randombytes_salsa20_*` / `nativeclient` (1.0.8),
   `crypto_sign_edwards25519sha512batch_*bytes` (by 1.0.14). The variant-specific constants are
   identical at every tag where they exist: `crypto_pwhash_argon2i_ALG_ARGON2I13 = 1`,
   `argon2id_ALG_ARGON2ID13 = 2`; Argon2i limits OPS 4 / 6 / 8, MEM 32 / 128 / 512 MiB; Argon2id
   OPS 2 / 3 / 4, MEM 64 MiB / 256 MiB / 1 GiB, OPSLIMIT_MIN 1, MEMLIMIT_MIN 8192; scrypt OPS
   524288 / 33554432, MEM 16 MiB / 1 GiB (Argon2i `MEMLIMIT_MIN` was 1 at 1.0.12, 8192 from 1.0.13;
   1.0.9 used `ULL` suffixes, later `U`: same values). **What changed** is the generic alias set,
   in **1.0.15** -- the release that moved to `.so.23`: `crypto_pwhash_ALG_DEFAULT` 1 -> 2,
   `OPSLIMIT_{MIN,INTERACTIVE,MODERATE,SENSITIVE}` 3/4/6/8 -> 1/2/3/4, `MEMLIMIT_*` 32/128/512 MiB
   -> 64 MiB/256 MiB/1 GiB, `STRPREFIX` `$argon2i$` -> `$argon2id$`, and inside the library
   `crypto_pwhash_str()` itself switched from `crypto_pwhash_argon2i_str` to
   `crypto_pwhash_argon2id_str` (`crypto_pwhash.c`, 1.0.14 vs 1.0.15). The generic `*_PRIMITIVE`
   strings of box / secretbox / sign / auth / hash / stream / generichash / shorthash /
   onetimeauth / scalarmult are the same at 1.0.0 and 1.0.22.

   Consequence: a **macro** constant is compiled into the caller as a plain number
   (`crypto_pwhash_OPSLIMIT_INTERACTIVE` is `2` in the call), so the number needs no release table.
   The release family is needed for **meaning computed inside the library**: (a) the variant
   `crypto_pwhash_str` / `_str_verify`'s default uses (`.so.18` Argon2i, `.so.23` / `.so.26`
   Argon2id; `.so.13` / `.so.17` have no pwhash), (b) the **function forms**
   `crypto_pwhash_opslimit_interactive()`, `crypto_pwhash_memlimit_moderate()`,
   `crypto_pwhash_alg_default()`, which language bindings and some C programs call (PHP 8.3 and
   proftpd `mod_sql_passwd` import 6 and 8 of them, section 5.3): their value is the library's
   alias at run time, decidable by soname. This is liboqs's situation (0025), not mbedTLS's: no
   per-release argument positions, release families for meaning only.

3. **libsodium's Argon2 has one lane, and its scrypt derives N / r / p.** `crypto_pwhash_argon2id`
   calls `argon2id_hash_raw((uint32_t) opslimit, (uint32_t) (memlimit / 1024U), (uint32_t) 1U,
   ...)` (`pwhash_argon2id.c`, 1.0.18; same for Argon2i): opslimit **is** t (passes), memlimit is
   **bytes** (m = memlimit / 1024 KiB), parallelism is always 1, salt 16 bytes
   (`crypto_pwhash_SALTBYTES`), version 0x13. `crypto_pwhash_scryptsalsa208sha256(out, outlen, ...,
   opslimit, memlimit)` is not N: `pickparams()` derives r = 8 and N, p from (opslimit, memlimit)
   deterministically (interactive 524288 / 16 MiB -> N = 2^14, r = 8, p = 1; sensitive 33554432 /
   1 GiB -> N = 2^20, r = 8, p = 1). Reporting opslimit as `iterations` would be a wrong value
   under scrypt's meaning (OpenSSL's rule reports N there); the `_ll` form
   `crypto_pwhash_scryptsalsa208sha256_ll(passwd, passwdlen, salt, saltlen, N, r, p, buf, buflen)`
   gives N / r / p directly (bcachefs imports it).

4. **libargon2: one ABI since 2016.** `argon2_type` `Argon2_d = 0, Argon2_i = 1` (+ `Argon2_id = 2`
   from 20161029), `ARGON2_VERSION_10 = 0x10`, `ARGON2_VERSION_13 = 0x13 = ARGON2_VERSION_NUMBER`
   from 20160406. `argon2_hash(t_cost, m_cost, parallelism, pwd, pwdlen, salt, saltlen, hash,
   hashlen, encoded, encodedlen, type, version)` is unchanged 20160406 -> master: 13 arguments,
   type **arg 12** (as the KB says), version **arg 13** (the KB's declaration string shows an empty
   slot after `saltlen`; the generator pins positions from the prototype). The one-shot
   `argon2{i,d,id}_hash_{raw,encoded}(t_cost, m_cost [KiB], parallelism, pwd, pwdlen, salt,
   saltlen, hash, hashlen[, encoded, encodedlen])` use version 0x13 internally. `argon2_context` is
   **byte-identical 20160406 -> master** (diffed): `out, outlen, pwd, pwdlen, salt, saltlen, secret,
   secretlen, ad, adlen, t_cost, m_cost, lanes, threads, version, allocate_cbk, free_cbk, flags`
   -- offsets on LP64 `outlen` 8, `saltlen` 40, `t_cost` 76, `m_cost` 80, `lanes` 84, `threads` 88,
   `version` 92 (size 120); on ILP32 4, 20, 40, 44, 48, 52, 56. A stack-filled context passed to
   `argon2_ctx(ctx, type)` / `argon2id_ctx(ctx)` is exactly the `mem` fact of 0021 / 0022.
   `argon2_hash` is **not** a libsodium export (absent from libsodium's 1.0.20 export list;
   libsodium's Argon2 core is internal), so an imported `argon2_hash` is libargon2's -- the
   `x1/symbols_generated.py` row `("argon2_hash", "argon2", "libsodium", ...)` describes a static
   symbol, not an import (no change proposed here; noted for identification).

5. **How the costs appear in code.** Each cost is a constant at the call in the common idiom
   (macros, literals, `1 << 26`, `64 * 1024 * 1024` folded by the compiler) or a call result
   (`{"fn": "crypto_pwhash_memlimit_interactive"}`: the existing `fn` value kind,
   `CryptoFacts.java` `PcodeOp.CALL` case -- no new fact). `memlimit` is `size_t`: on LP64 a 64-bit
   register or stack slot whose value fits an imm32 up to 2 GiB (expected `mov` of an immediate;
   the x86-64 / aarch64 / i386 codegen probe was written but not run -- WSL timed out --, so this
   is checked in the study); on ILP32 `size_t` is 32 bits but `opslimit` is `unsigned long long`
   and arrives as two 32-bit halves (stack words on i386, an even register pair on armhf). Without
   prototypes Ghidra may report the halves separately; the study corpus stays x86-64 / aarch64 as
   in 0020 - 0025, and 32-bit targets are a listed gap. On x86-64 SysV `crypto_pwhash`'s memlimit
   (7) and alg (8), `argon2_hash`'s 7 - 13 are stack arguments, on Win64 everything from 5: 0020's
   `EVP_PBE_scrypt` arg 10 (stack) read exactly, so expected fine.

## 4. Design (additive to 0020 - 0022, 0025)

### 4.1 Vendored (`scripts/vendor_fetch.py`, pinned tags, licence with them)

- New source **`libsodium-api-headers`**, one directory per tag: `src/libsodium/include/sodium/*.h`
  (small), `configure.ac` (the soname, read not typed), `LICENSE`. Proposed: **all 23 tags 1.0.0 -
  1.0.22** -- headers only, a few hundred KB each -- so the generator can *test* that every release
  inside a soname family agrees (the claim of 3.2), and the coverage report knows each API's first
  release. Builds for the study (section 5): 1.0.14 (`.so.18`, last Argon2i default), 1.0.18
  (`.so.23`, Ubuntu 22.04 / 24.04), 1.0.20 (`.so.26`, the bench's, already in `/root/blibs`),
  1.0.22 (`.so.26`, latest, ML-KEM). `.so.13` / `.so.17` (1.0.0 - 1.0.6) have no `crypto_pwhash`
  (from 1.0.9) and only name-fixed algorithms: vendored, not built (question 1).
- New source **`argon2-api-headers`**: `include/argon2.h`, `Makefile` (ABI_VERSION / soname),
  `LICENSE` at **20160406, 20161029, 20190702** (first `version` / layout, first Argon2id, the one
  every distro ships); test asserts the three layouts and enum values agree where they overlap.
  Built for the study: 20190702 (already in `/root/blibs/argon2-20190702`).
- KB snapshot gains `libsodium_crypto_api_spec.csv`, `libargon2_crypto_api_spec.csv`,
  `common/kdf_cost_arguments.csv` (same commit `cd86e31`). `vendor/libsodium-symbols` stays.

### 4.2 Generator

`scripts/generate_c_param_rules_sodium.py --check` -> `params/c_rules_libsodium.toml`,
`params/c_rules_argon2.toml`, `params/sodium_tables_generated.json`; prototype parsing and
`library_abi` family emission imported from the mbedTLS / liboqs generators.

- **Symbol rules for libsodium** (generated from the headers, union over releases): each export
  whose name fixes the algorithm gets `algorithm` + `implies` from the same header's size macros:
  `crypto_aead_chacha20poly1305_ietf_*` -> ChaCha20-Poly1305, key 256 bits, nonce 96 bits, tag
  128 bits; `xchacha20poly1305_ietf` nonce 192; `aes256gcm`; `aegis128l` / `aegis256` (1.0.19+);
  `crypto_secretbox(_xsalsa20poly1305|_xchacha20poly1305)`, `crypto_box(_curve25519xsalsa20poly1305|
  _curve25519xchacha20poly1305)` (X25519 + cipher), `crypto_sign(_ed25519)`, `ed25519ph`,
  `crypto_kx` (X25519 + BLAKE2b), `crypto_scalarmult(_curve25519|_ed25519|_ristretto255)`,
  `crypto_stream_*`, `crypto_auth(_hmacsha256|512|512256)`, `crypto_onetimeauth(_poly1305)`,
  `crypto_hash(_sha256|_sha512)`, `crypto_shorthash(_siphash24|_siphashx24)`,
  `crypto_secretstream_xchacha20poly1305_*`, and after 1.0.20 `crypto_kem(_mlkem768|_xwing)_*`
  (ML-KEM-768: pk 1184, ct 1088; X-Wing pk 1216; the generic `crypto_kem_PRIMITIVE` is `"xwing"`),
  `crypto_hash_sha3*`, `crypto_xof_{shake,turboshake}{128,256}*`, `crypto_ipcrypt*` (absent from
  1.0.20's export list, present at 1.0.22; 1.0.21 to be read when vendoring). Generic names map
  through `*_PRIMITIVE` (`crypto_box_*` -> curve25519xsalsa20poly1305). Accessors (`*_keybytes`,
  `*_keygen`, `*_statebytes`, `*_primitive`, `sodium_*`, `randombytes_*`) are `NO_PARAMETER`.
- **Argument rules** (positions from the prototypes, checked against the KB's
  `kdf_cost_arguments.csv`):

  | API | algorithm | iterations | memory_cost | parallelism | others |
  |---|---|---|---|---|---|
  | `crypto_pwhash`, `_argon2i`, `_argon2id` | arg 8 `sodium_pwhash_alg` (1 Argon2i, 2 Argon2id; the per-variant functions also take `alg`, and refuse a mismatch at run time) | arg 6 | arg 7, bytes | implied 1 | output_size arg 2; salt_size implied 16 |
  | `crypto_pwhash_str`, `_str_needs_rehash` | `sodium_pwhash_default:family` (Argon2i `.so.18`, Argon2id `.so.23` / `.so.26`) | arg 4 (rehash: 2) | arg 5 (3) | 1 | rehash = the program's target policy, `operation = "config"` (question 3) |
  | `crypto_pwhash_str_alg` | arg 6 | arg 4 | arg 5 | 1 | |
  | `crypto_pwhash_argon2{i,id}_str(_needs_rehash)` | by name | arg 4 (2) | arg 5 (3) | 1 | |
  | `crypto_pwhash_scryptsalsa208sha256(_str)` | scrypt | N derived (3.3) | r derived | p derived | needs both args 6 + 7 (`_str`: 4 + 5): a two-argument decoder (question 2) |
  | `crypto_pwhash_scryptsalsa208sha256_ll` | scrypt | arg 5 (N) | arg 6 (r) | arg 7 (p) | salt_size arg 4, output_size arg 9 |
  | `argon2{i,d,id}_hash_{raw,encoded}` | by name | arg 1 | arg 2, KiB | arg 3 | salt_size arg 7, output_size arg 9 (`_raw`) / **arg 8** (`_encoded`, which has no hash buffer -- corrected 2026-11-12, found by the generator's prototype check); version implied 0x13 |
  | `argon2_hash` | arg 12 `argon2_type` | arg 1 | arg 2, KiB | arg 3 | salt_size arg 7, output_size arg 9, version arg 13 |
  | `argon2_ctx(ctx, type)`, `argon2{i,d,id}_ctx(ctx)` | arg 2 / by name | `mem` `t_cost` | `mem` `m_cost`, KiB | `mem` `lanes` | `mem` outlen, saltlen, version |
  | `crypto_generichash(_blake2b)` | BLAKE2b | | | | output_size arg 2, key_size arg 6 (bytes, 0 = unkeyed: `c_size` already treats 0 as "not given") |
  | `crypto_generichash(_blake2b)_init` | BLAKE2b | | | | key_size arg 3, output_size arg 4 |
  | `crypto_generichash_blake2b_salt_personal`, `_init_salt_personal` | BLAKE2b | | | | as above; salt / personal fixed 16 |
  | `crypto_kdf(_blake2b)_derive_from_key` | BLAKE2b KDF | | | | output_size arg 2 |
  | `crypto_kdf_hkdf_sha{256,512}_expand` | HKDF-SHA-256 / 512 | | | | output_size arg 2 |
  | `crypto_pwhash(_argon2i|_argon2id|_scryptsalsa208sha256)_{ops,mem}limit_*()`, `crypto_pwhash_alg_default()` | -- | -- | -- | -- | not rules: **values** -- a decoder `sodium_limit:family` maps `{"fn": name}` to the library's number for that family; the generic ones differ `.so.18` vs `.so.23+`, the variant ones never |

- `*_verify` / `str_verify` (both libraries): `NO_PARAMETER` events (the costs are in the stored
  hash string, data).

### 4.3 Schema / engine, additive only

- **Fields** `memory_cost` and `parallelism` (0024 decision 8), with the existing `iterations` as
  Argon2 passes / scrypt N. `memory_cost` unit: proposed **always bytes** in the output
  (libsodium's memlimit as is, libargon2's KiB x 1024, decoder `kib_to_bytes`), so one CBOM field
  means one thing; scrypt's `r` goes to `memory_cost` as written in 0024 ("scrypt r, p") -- that
  is a block-size factor, not bytes, so question 4 asks whether scrypt should instead report
  `memory_cost` = 128 x N x r bytes (what the hash actually allocates) and r in a note.
- Decoders: `sodium_pwhash_alg`, `sodium_pwhash_default:family`, `sodium_limit:family`
  (`fn` values and plain ints: both arrive at the same argument), `sodium_scrypt_params` (two
  arguments -> N, r, p; a reimplementation of `pickparams` from its description in 3.3, tested on
  libsodium's documented interactive / sensitive pairs), `argon2_type`, `argon2_version`,
  `kib_to_bytes`, `argon2_context_{t,m,lanes,version,outlen,saltlen}` (offsets by pointer size;
  accepted only when the cells agree with Argon2's own validity rules: `t_cost >= 1`,
  `m_cost >= 8 x lanes`, `1 <= lanes <= 2^24 - 1`, `version` in {0x10, 0x13}).
- Families: `sodium_tables.family_tags` from the `DT_NEEDED` soname, one library, one soname per
  family (as liboqs). Narrowing for unversioned DLLs and static-name collisions by release-unique
  imports: `crypto_stream_aes128ctr*` -> <= 1.0.14 (Argon2i default); `crypto_core_ed25519_*`
  (1.0.16+), `crypto_aead_aegis*` (1.0.19+), `crypto_kem_*` (1.0.21/22) -> Argon2id default.
  Without a family: `crypto_pwhash_str` reports algorithm "Argon2" (family only) with
  `note = "variant depends on the libsodium release"`, the function-form limits stay unread unless
  both families agree (all variant-specific ones do). libargon2 needs no family: one table.
- A two-argument parameter (scrypt): `ParamSpec.with_args = (6, 7)` handing both value sets to
  the decoder -- additive, unused by every existing rule.
- **Nothing new in `CryptoFacts.java`**: ints, `fn` call results, stack arguments and `mem` stack
  structs all exist.

## 5. Measurement plan (the three numbers of section 7 of the plan)

1. **API coverage** (`scripts/param_api_coverage.py`, test-asserted): KB decision points vs rules,
   per library: libsodium **28** (expected 28/28; the `*_init` ones as symbol rules with no
   argument), libargon2 **11** (expected 11/11, the three `*_ctx` and `argon2_ctx` through `mem`).
   Beyond the KB, counted separately: scrypt (5 APIs), `_needs_rehash`, `generichash` sizes,
   function-form limits, the post-1.0.20 KEM / SHA-3 / XOF / ipcrypt exports, and the generated
   symbol rules / exports per release (expected 100 % of name-fixed exports at 1.0.22).
2. **Accuracy on ground truth** (`crypto-bench/studies/cparams`, new `s*` / `a*` programs with
   `truth.toml`, `since` / `before` by release): s01 AEAD / box / secretbox / sign / kx by name
   (sizes implied), s02 `crypto_pwhash` with macros, literals and computed values per variant,
   s03 `_str` / `_str_alg` / `_needs_rehash` (variant from the family), s04 function-form limits
   and `alg_default()` (values per family), s05 scrypt (both forms; derived N / r / p), s06
   generichash / kdf / hkdf lengths, s07 secretstream, s08 KEM (1.0.22 only), s09 run-time costs
   (from `argv` / a config: must yield no value), s10 a cost through a helper's parameter
   (candidates); a01 libargon2 one-shots, a02 `argon2_hash` type + version, a03 `argon2_ctx` with a
   stack context (and one on the heap: must yield no value), a04 run-time costs. Built against
   libsodium **1.0.14, 1.0.18, 1.0.20, 1.0.22** and argon2 **20190702** x x86-64 gcc -O0 / -O2 /
   -O2 stripped, aarch64 clang -O2, shared libraries, in WSL with the bench's `build_libsodium` /
   `build_argon2` recipes (`libs.py`) into `/root/blibs/cparams-sodium` (no apt install). About 120
   binaries. Verdicts exact / candidates / wrong / missed; **wrong = 0** is the gate; plus the
   `--no-abi` run (agreed values only), and the bench's 17 + 2 existing samples re-scored with
   parameters in their truth.
3. **Real programs** (`real.py`, no truth). Fetched with `apt-get download` + `dpkg-deb -x` in WSL,
   nothing installed -- **already done for this dossier** (2026-11-09, Ubuntu 24.04.3, 54
   packages from `apt-cache rdepends libsodium23 libargon2-1`; 0ad and the PHP SAPIs other than
   `php8.3-cli` left out). 87 ELF files need `libsodium.so.23` and / or `libargon2.so.1`; the
   password-hash importers:

   | package (binary) | lib | password-hash / sized imports |
   |---|---|---|
   | vim-nox 9.1 (`vim.nox`) | sodium | `crypto_pwhash`, secretstream init / push / pull |
   | php8.3-cli (`php8.3`) | both | `crypto_pwhash`, `_str`, `_str_alg`, `_needs_rehash`, `_argon2id`, 6 function-form limits, scrypt + its 4 limits, `crypto_kdf_derive_from_key`, generichash, secretstream; `argon2_hash` |
   | proftpd-mod-crypto (`mod_sql_passwd.so`) | sodium | `crypto_pwhash_argon2i`, `_alg_argon2i13()`, 4 Argon2i + 4 scrypt function-form limits, scrypt |
   | dovecot-core (`doveadm`, `auth`) | sodium | `crypto_pwhash_argon2i_str`, `_argon2id_str`, `str_verify` |
   | remmina | sodium | `crypto_pwhash`, `_str`, `_str_verify` |
   | pure-ftpd (`pure-pw`; daemons verify only) | sodium | `crypto_pwhash_str`; scrypt / pwhash `str_verify` |
   | oidc-agent-cli (`oidc-add`, `oidc-agent`, `oidc-gen`) | sodium | `crypto_pwhash` |
   | lcsync (`lcsync`, `lcshare`) | sodium | `crypto_pwhash`, `crypto_generichash` |
   | libopaque0, liboprf0t64, libsphinx0 | sodium | `crypto_pwhash` (+ generichash) |
   | libgnunet0.20t64 (`libgnunetutil`) | sodium | `crypto_pwhash_argon2id` |
   | minisign | sodium | `crypto_pwhash_scryptsalsa208sha256`, generichash multi-part |
   | libtoxcore2 | sodium | `crypto_pwhash_scryptsalsa208sha256` |
   | bcachefs-tools | sodium | `crypto_pwhash_scryptsalsa208sha256_ll` |
   | keepassxc (`keepassxc`, `keepassxc-cli`) | argon2 | `argon2_hash` |
   | inspircd (`m_argon2.so`) | argon2 | `argon2_hash`, `argon2_verify` |
   | znc; slapd (`argon2.so`) | argon2 | `argon2id_hash_encoded` (+ verify) |
   | securefs; libdar64 | argon2 | `argon2id_hash_raw` |
   | yapet (3 binaries); libopendht3t64 | argon2 | `argon2i_hash_raw` |
   | libcryptsetup12 | argon2 | `argon2_ctx` |
   | libreoffice-core-nogui (`libmergedlo.so`) | argon2 | `argon2id_ctx` |
   | gdnsd, rspamd, dnsdist, pdns-server, qtox, warzone2100, libequihash0 | sodium | generichash / shorthash only |

   The other 30-odd importers (libzmq5, shadowsocks-libev, toxcore-utils, curvedns, fastd,
   quicktun, netsniff-ng `curvetun`, nix, monero, libnats, libmacaroons, libusbguard, libxeddsa,
   proftpd `mod_sftp` / `mod_proxy`, pdns-recursor, belenios, kickpass, adios2) use name-fixed
   APIs only: identification, implied sizes. Ranked before / after as in 0022: (a) unclassified
   decision points, (b) rule-matched arguments left unread. Expected unread by design: cryptsetup
   (costs from a run-time benchmark), keepassxc / PHP / inspircd (costs from the database header /
   `options` array / config), gnunet. Expected readable: vim, dovecot, pure-pw, remmina,
   oidc-agent, minisign, toxcore, bcachefs, znc, slapd, securefs, yapet, dar, opendht, proftpd's
   function-form limits, LibreOffice's `argon2id_ctx` context if it is stack-filled with
   constants.

Not counted as done until all three are in this dossier with before / after, and ruff, mypy,
pytest are green with OpenSSL, Windows, mbedTLS, liboqs and Go tests unchanged.

## 6. Expected gaps (to be confirmed by the numbers)

- **Static linking** (libsodium is often vendored: Rust `libsodium-sys`, Node `sodium-native`
  prebuilt, Go `cgo`; argon2 in many projects' `third_party/`): no imports, nothing here (W7). The
  constant scanners already see BLAKE2b / Salsa / ChaCha IVs.
- **Run-time costs** -- the norm in password managers and servers (KeePassXC's KDF parameters live
  in the database, PHP's in `password_hash()` options, cryptsetup's from a benchmark): unread by
  design, never guessed. Defaults compiled into the program but merged at run time (PHP's
  `PASSWORD_ARGON2_DEFAULT_*`) may reach the call only through a phi: candidates at best.
- **Heap / global `argon2_context`**: `mem` reads stack locals only.
- **32-bit targets**: `opslimit` (`unsigned long long`) split into two words without prototypes;
  not in the corpus; expected unread or candidates, a wrong-value test guards it.
- **Language bindings** (PyNaCl / pysodium / libnacl via `ctypes` or cffi, ruby-rbnacl, R sodium,
  Haskell argon2): either `dlopen` (no `DT_NEEDED`) or values from the host language: the bytecode
  passes (0023 / 0024) own those.
- **Unversioned Windows DLLs**: agreed values only unless a release-unique import narrows.
- **PHC strings in data** (`$argon2id$v=19$m=65536,t=3,p=4$...`) and `crypto_pwhash_STRPREFIX`
  literals: evidence of stored hashes' costs, not of a call's parameters -- out of scope here; a
  possible identification-side addition later.

## 7. Questions for the user

1. **Release set**: vendor headers of **all 23 libsodium tags** 1.0.0 - 1.0.22 (so "one family =
   one set of values" is test-checked) and build four (1.0.14, 1.0.18, 1.0.20, 1.0.22) for the
   study -- or also build 1.0.0 / 1.0.6 (`.so.13` / `.so.17`: name-fixed APIs only, no pwhash)? For
   argon2: vendor 20160406, 20161029, 20190702, build 20190702 only?
2. **scrypt through libsodium**: report the derived N, r, p (a reimplementation of libsodium's
   `pickparams` behind a two-argument decoder, `ParamSpec.with_args`), or report nothing for
   `crypto_pwhash_scryptsalsa208sha256` but the algorithm and output size (opslimit / memlimit are
   not scrypt's parameters, so they cannot go into `iterations` / `memory_cost` as they are)?
3. **`crypto_pwhash_str_needs_rehash(str, opslimit, memlimit)`**: report its costs as the
   program's target policy (`operation = "config"`), or ignore it as a check?
4. **Units**: `memory_cost` always in bytes (libargon2's KiB x 1024), and for scrypt
   `memory_cost` = 128 x N x r bytes with r in a note -- or keep 0024's wording (scrypt r in
   `memory_cost`) and add a unit `KiB` for Argon2 as written in the API?
5. **Argon2 version** (0x10 vs 0x13, `argon2_hash` arg 13 / `argon2_context.version`): a note on
   the finding, or `parameter_set = "v1.3"`? (Every other route fixes 0x13.)
6. **Post-quantum in libsodium** (`crypto_kem_mlkem768`, `crypto_kem_xwing`, new after 1.0.20):
   include in this module's symbol rules and study (s08), as done for liboqs's per-algorithm
   exports?

## Sources

- libsodium: https://github.com/jedisct1/libsodium (tags, `configure.ac`, `include/sodium/*.h`,
  `crypto_pwhash/crypto_pwhash.c`, `argon2/pwhash_argon2id.c`,
  `scryptsalsa208sha256/pwhash_scryptsalsa208sha256.c`, `LICENSE`); releases API (1.0.22-RELEASE
  2026-04-09, 1.0.21 2026-01-06, 1.0.20 2024-05-25, 1.0.19 2023-09-13, 1.0.18 2019-05-30).
- Argon2 reference: https://github.com/P-H-C/phc-winner-argon2 (`include/argon2.h`, `Makefile`,
  `LICENSE`, tags 20151206 - 20190702).
- CodeQL: https://github.com/github/codeql/tree/main/cpp/ql/lib/experimental/quantum ;
  sonar-cryptography: https://github.com/cbomkit/sonar-cryptography (README).
- Tippe & Berner: https://arxiv.org/abs/2504.17121 (v2 HTML read for the counts).
- CryptoREX: https://www.usenix.org/conference/raid2019/presentation/zhang-li ; NDSS'22 poster
  https://www.ndss-symposium.org/wp-content/uploads/NDSS2022Poster_paper_24.pdf ; NDSS'24 slides
  https://www.ndss-symposium.org/wp-content/uploads/2024-1032-slides.pdf ; Fluid Attacks
  https://db.fluidattacks.com/rul/SAST-MERYR/
- Ubuntu 24.04 packages: `apt-cache policy` / `rdepends` in WSL; binaries from `apt-get download`,
  imports read with `readelf -d` / `nm -D --undefined-only` (nothing installed).

## 8. Decisions (2026-11-09)

The user agreed to all recommendations:

1. Release set as proposed: headers of all 23 libsodium tags, study builds of 1.0.14, 1.0.18,
   1.0.20, 1.0.22; Argon2 headers at 20160406, 20161029, 20190702, with 20190702 built.
   Argon2 taken under Apache-2.0.
2. libsodium scrypt: report the derived N, r, p, computed with libsodium's own formula.
3. `crypto_pwhash_str_needs_rehash`: its costs reported as the program's target policy,
   labelled as such, not as use.
4. `memory_cost` is always in bytes; for scrypt it is 128 * N * r.
5. The Argon2 version (0x10 / 0x13) goes in `parameter_set`.
6. libsodium's ML-KEM-768 / X-Wing (after 1.0.20) are in this module.

## 9. Results (2026-11-12)

**Built.** `scripts/generate_c_param_rules_sodium.py` reads all 23 libsodium tags (1.0.0 -
1.0.22) and Argon2 20160406 / 20161029 / 20190702 and writes `c_rules_libsodium.toml` (188
rules: 32 argument rules, the per-family `crypto_pwhash_str` variants, 119 name-fixed export
groups covering 364 exports), `c_rules_argon2.toml` (19 rules) and `sodium_tables_generated.json`.
Families: `libsodium-so13` (1.0.0 - 1.0.5), `-so17` (1.0.6), `-so18` (1.0.7 - 1.0.14, Argon2i
default from 1.0.9), `-so23` (1.0.15 - 1.0.18, Argon2id), `-so26` (1.0.19 - 1.0.22, Argon2id).

**What the generator's checks found** (each stopped generation until resolved from the source):

- `argon2{i,d,id}_hash_encoded` has no hash buffer: `hashlen` is argument **8**, not 9 as
  section 4.2 first said (the table is corrected above).
- libsodium <= 1.0.14 converts memlimit to KiB with `memlimit /= 1024U;` before the Argon2
  call, from 1.0.15 inside it: bytes either way (the check accepts both forms, nothing else).
- scrypt's `pickparams` is the same at every tag but for a `(size_t)` cast added in 1.0.1 (the
  same value).
- `crypto_scalarmult_ed25519` / `_ristretto255` sit under the generic `crypto_scalarmult`
  prefix but are other primitives: generic resolution now accepts only known operation
  suffixes and stops on anything else; group operations and constant accessors get no rule.
- `crypto_aead_*_beforenm` is key-schedule precomputation, not key agreement (only
  `crypto_box_beforenm` is).
- 1.0.4 - 1.0.8 spell the IETF ChaCha20-Poly1305 nonce macro `..._IETF_NPUBBYTES`; found by the
  corpus as a missed (never wrong) nonce size, then read.

**Engine additions** (additive, for every language): `implies_units` (an implied size with its
unit) and numeric implied values as numbers (`NUMERIC_FIELDS`); `ParamSpec.with_arg` (a value
from two arguments). The Go `scrypt.Key` rule now reports N and 128 * N * r (decision 4, which
its note had left open); the four Go rules with implied sizes gained their units.

**1. API coverage** (`scripts/param_api_coverage.py`): libsodium **28/28**, libargon2 **11/11**
KB decision points. KB events without a rule: the edwards25519 group operations and
`randombytes_*` (no algorithm choice at the call; identified by the static scan).

**2. Ground truth** (`crypto-bench/studies/cparams`, 13 programs s01 - s06, s08 - s10, a01 -
a04; libsodium 1.0.14 / 1.0.18 / 1.0.20 / 1.0.22 and libargon2 20190702; x86-64 gcc -O0 / -O2 /
-O2 stripped, aarch64 clang -O2; 148 binaries, all analysed):

| | expectations | exact | wrong | missed |
|---|--:|--:|--:|--:|
| with the soname family | 1,256 | **1,256 (100%)** | **0** | 0 |
| soname withheld (`--no-abi`) | 1,256 | 1,192 | 16 (*) | 48 (**) |

(*) Without a soname, `crypto_pwhash_str` reports the family `Argon2` with its note instead of
Argon2i / Argon2id: by design (decision in 4.3), scored as wrong only because the truth names the
variant. (**) The generic limit functions (`crypto_pwhash_opslimit_moderate()` ...) return
the running library's numbers, which differ between families: without a soname they stay
unread, never guessed. Spurious values with the family: **0**. The whole C corpus (522 binaries at the time)
stayed at 0 wrong.

**3. Real programs**: Ubuntu 24.04, 75 packages from `apt-cache rdepends libsodium23
libargon2-1`, 126 ELF files importing either library (`fetch_real_sodium.sh`). The Ghidra run
over them was still going at the time of this commit (large binaries -- LibreOffice's
`libmergedlo.so` is 88 MB; two hit the 30-minute limit and are reported as not analysed); its
numbers are added to this dossier when it finishes.

**Found in passing, not changed here:** the Python Argon2 rules (0024) report `memory_cost` in
the library's own KiB with no unit, against decision 4 here (bytes) -- a follow-up.
