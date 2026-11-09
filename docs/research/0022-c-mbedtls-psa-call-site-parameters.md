# 0022 — C call-site parameters, mbedTLS and PSA Crypto: one rules file, three ABIs

**Written:** 2026-11-05; built and measured 2026-11-05 .. 2026-11-09. **Status:** done (section 9). **For:** the optional
`--ghidra` pass (`params/`), workstream W3 of `docs/plans/call-site-parameters-other-languages.md`,
first library: which algorithm, key size, curve, hash, mode, padding, KDF cost and TLS versions /
suites / groups a native binary's calls into mbedTLS (`libmbedcrypto`, `libmbedtls`) and the PSA
Crypto API (`psa_*`, in mbedTLS 2.28 / 3.6 and in TF-PSA-Crypto under mbedTLS 4.x) are given.
Inventory facts only. Same engine as dossiers 0020 / 0021.

## Why

mbedTLS is the second most common C TLS library after OpenSSL, and the usual one in embedded
Linux, IoT SDKs and small daemons (Ubuntu 24.04: privoxy, lighttpd's TLS module,
shadowsocks-libev, nng, librist, micropython ...). Its API is fine-grained, so a call says a
lot: `mbedtls_rsa_gen_key(ctx, rng, p, 2048, 65537)`, `mbedtls_gcm_setkey(ctx, CIPHER_ID_AES, key,
256)`, `mbedtls_ssl_conf_ciphersuites(conf, list)`. The static scan already says "AES and RSA
are here"; this pass says which key sizes, which mode, which TLS versions.

## 1. Knowledge bases surveyed (checked 2026-11-05, from the sources themselves)

| Source | mbedTLS / PSA content | Licence | Use here |
|---|---|---|---|
| **PQCA / cbomkit sonar-cryptography** (README, `main`) | Java (JCA, BouncyCastle), Python (pyca), Go (stdlib). **No C** | Apache-2.0 | none |
| **CodeQL** `cpp/ql/lib/experimental/quantum/` (`main`, last change `cf88e3f`, 2025-10-08) | one library directory: `OpenSSL/`. **No mbedTLS, no PSA** | MIT | none |
| **Wind River crypto-detector** (`api_definitions.txt`, last push 2020-01) | keyword lists per library; **0 mbedTLS entries** | Apache-2.0 | none |
| **QuantShield KB** (the user's, commit `cd86e31`, `knowledge_base/C/`) | `mbedtls_crypto_api_spec.csv` (198 rows, **64 decision points**, 23 headers), `mbedtls_psa_crypto_api_spec.csv` (52 rows, **15 decision points**), `mbedtls_constants.csv` (359 names), `mbedtls_psa_constants.csv` (61), real headers of 2.16.12 / 3.1.0 / 4.2.0 (+ TF-PSA-Crypto `crypto.h`, `crypto_values.h`) | internal; header-derived rows inherit mbedTLS's licence (below) | decision points = the **coverage denominator** and the unclassified-call list, as in 0020. Its constants give names only. Its header versions (2.16 / 3.1) are not the ones vendored below, so it supplies no numbers |
| **mbedTLS's own headers** (`include/mbedtls/*.h`, `include/psa/*.h`) | every enum, `#define`, prototype, `static inline` setter, struct layout | Apache-2.0 OR GPL-2.0-or-later (`LICENSE` and SPDX line of every file, read at v2.28.10, v3.6.5, v4.2.0) | the number source, through a generator |
| **TF-PSA-Crypto** (mbedTLS 4.x's crypto, separate repo, tags v1.0.0 - v1.2.0) | `psa/crypto_values.h` (157 `PSA_ALG_*` defines at v1.2.0), `crypto_struct.h`, `mbedtls/md.h`, `mbedtls/pk.h` | Apache-2.0 OR GPL-2.0-or-later (`LICENSE` at v1.2.0) | numbers for 4.x |
| **mbedTLS's machine-readable test metadata**: `tests/suites/test_suite_psa_crypto_metadata.data` | one line per PSA algorithm / key type with its expected classification and sizes (`hash_algorithm:PSA_ALG_SHA_1:20`) | same dual licence | an **independent cross-check** of the PSA decoder: a test asserts our decoding agrees with every line (as dnfile / GoReSym were for 0017) |
| `include/mbedtls/ssl_ciphersuites.h` | `MBEDTLS_TLS_*` suite ids, which **are the IANA code points** | same | no new table: decoded with the vendored IANA registry (`vendor/iana-tls-parameters`) |

**Licence decision needed from you.** mbedTLS and TF-PSA-Crypto are dual-licensed
*Apache-2.0 OR GPL-2.0-or-later*: a user may take them under either. I propose to take them under
**Apache-2.0** (recorded in the vendor manifest) and derive only numbers and names (enum values,
`#define`s, argument positions, struct offsets), as for OpenSSL. This is not a GPL-only header
like wolfSSL / GnuTLS, but it has a GPL option, so I'm asking rather than assuming.

## 2. Prior art

| Work | What it does | Numbers published | Relation |
|---|---|---|---|
| **argXtract** (Mantz et al., arXiv 2105.03135) | stripped ARM Cortex-M firmware: recovers the arguments of security-relevant supervisor and function calls by partial-knowledge static analysis | case studies: 243 Nordic BLE binaries, plus Nordic ANT and STMicro BlueNRG sets; no per-argument accuracy in the abstract | the same question (argument values at known calls) on bare-metal firmware; BLE configuration, not crypto parameters. Open source; not used |
| Yavuz, *Security Analysis of IoT Frameworks using Static Taint Analysis* (CODASPY '22; seen via search, not read in full) | taint over IoT SDK **source**; reports mbedTLS API misuse (e.g. FreeRTOS) | not checked | source, misuse; not parameters |
| **CryptoREX** (RAID 2019, dossier 0020) | firmware binaries, 165 crypto APIs, misuse | 521 images, 679 misuses | names-at-call-sites works on binaries; not parameters |
| This repo, `crypto-bench/studies/params` (2026-10-28) | Ghidra vs Joern on the bench's native samples, including mbedTLS 3.6.2 | Ghidra 96% unstripped / 87% stripped -O2 (all libraries together) | the engine's ancestor; its mbedTLS samples are reused |
| This repo, dossiers 0020 / 0021 | OpenSSL, Windows | 364/364 and 126/128 exact, 0 wrong | the engine and the method this dossier reuses |

No prior work maps mbedTLS or PSA calls in binaries to CBOM parameters with a measured accuracy.

## 3. What the binary contains: three facts that shape the design (verified in the headers)

1. **Enum numbers change between releases.** Diffed 2.28.10 vs 3.6.5: of the names both share,
   `mbedtls_cipher_type_t` 37 of 75 have a different value, `mbedtls_md_type_t` 6 of 8
   (`MBEDTLS_MD_SHA1` is 4 in 2.28 and 5 in 3.6, where 4 is RIPEMD-160), `mbedtls_cipher_mode_t`
   4 of 13, `mbedtls_cipher_id_t` 2 of 8. `mbedtls_ecp_group_id`: 0 of 14 (stable). A
   `mbedtls_md_info_from_type(4)` decoded with the wrong release's table is a **wrong** value,
   which the rules forbid. The release is visible in the binary, though: each LTS line keeps
   its ABI and has its own soname, read from `library/CMakeLists.txt`:

   | line | libmbedcrypto | libmbedx509 | libmbedtls | crypto lib |
   |---|---|---|---|---|
   | 2.28.x (Ubuntu 24.04: 2.28.8) | `.so.7` | `.so.1` | `.so.14` | |
   | 3.6.x (bench: 3.6.2) | `.so.16` | `.so.7` | `.so.21` | |
   | 4.2.0 | `.so.18` | `.so.9` | `.so.23` | `libtfpsacrypto.so.2` (TF-PSA-Crypto 1.2) |

   So the `DT_NEEDED` soname (or the PE import DLL) picks the table. A binary whose soname is not
   one of these (3.0-3.5, 2.16, static links, unversioned DLLs) gets **only the values all
   vendored releases agree on**, the policy 0020 used for OpenSSL 1.1.1w vs 3.5.0; the rest stay
   unread, never guessed.

2. **Signatures change too.** `mbedtls_rsa_init(ctx, padding, hash_id)` in 2.28 is
   `mbedtls_rsa_init(ctx)` in 3.6; `mbedtls_ssl_conf_min_version(conf, major, minor)` is a
   function in 2.28 and deprecated in 3.6, where `mbedtls_ssl_conf_min_tls_version` (since 3.2)
   replaces it. The
   generator reads each prototype per release; a rule valid for one ABI is scoped to it.

3. **Inline setters are not calls.** In 3.6 and 4.2, `mbedtls_ssl_conf_{min,max}_tls_version`
   are `static inline` stores into `mbedtls_ssl_config` (both lines put `max_tls_version` and
   `min_tls_version` first in the struct, so offsets 0 and 4 regardless of build options), and
   `psa_set_key_type` / `_bits` / `_algorithm` are `static inline` stores into a
   `psa_key_attributes_t`. The binary has no call there, only stores into a struct that is then
   passed by pointer (`mbedtls_ssl_setup(&ssl, &conf)`, `psa_generate_key(&attr, &key)`). That is
   the `mem` shape W2 built for `SCHANNEL_CRED`: offsets computed from each release's header.
   Caveat: `psa_key_attributes_s`'s layout depends on build options (3.6 prepends a slot number
   under `MBEDTLS_PSA_CRYPTO_SE_C`; 2.28 orders type, bits, lifetime, id, policy, 3.6 / 4.2 type,
   bits, lifetime, policy, id), so a decoded struct is accepted only when its type *and* bits
   fields are both valid PSA values for each other (an AES key of 256 bits, not 0x7100 / 3).

PSA's algorithm and key-type encodings (`PSA_ALG_SHA_256 = 0x02000009`, `PSA_ALG_RSA_PSS(hash)`)
are fixed by the PSA Crypto specification, not by a release. The generator still reads them per
release and refuses any value that differs.

## 4. Design (additive to 0020 / 0021)

- **Vendored** (`scripts/vendor_fetch.py`, pinned tags, `LICENSE` with them):
  mbedTLS v2.28.10, v3.6.2 (the bench's build, so the study links against exactly these
  headers), v4.2.0 + TF-PSA-Crypto at the commit 4.2.0 pins (checked to be v1.2.0 when vendored):
  only the headers the generator reads (`md.h cipher.h ecp.h pk.h rsa.h ssl.h ssl_ciphersuites.h
  gcm.h ccm.h aes.h pkcs5.h hkdf.h` and `psa/crypto.h crypto_values.h crypto_struct.h
  crypto_types.h crypto_extra.h`), plus the PSA metadata test file. The QuantShield KB snapshot
  gains the two mbedTLS spec CSVs (same commit `cd86e31`).
- **Generator** `scripts/generate_c_param_rules_mbedtls.py --check` ->
  `params/c_rules_mbedtls.toml` (one file for the library, PSA included) and
  `params/mbedtls_constants_generated.py` (per-ABI enum tables, PSA tables, struct offsets).
  Shared helpers with `generate_c_param_rules.py` (prototype and enum parsing) are imported, not
  copied. Every rule's function and argument positions checked against its prototype, as now.
- **Rules (examples).** Algorithm by name: `mbedtls_aes_setkey_enc` (bits arg 3),
  `mbedtls_gcm_setkey` (cipher id arg 2, bits arg 4), `mbedtls_chachapoly_setkey`, `des3_*`.
  Algorithm by enum: `mbedtls_cipher_info_from_type` (algorithm, key size, mode in one value),
  `mbedtls_md_info_from_type`, `mbedtls_pk_info_from_type`, `mbedtls_ecp_group_load` /
  `ecp_gen_key` / `ecdsa_genkey` / `ecdh_setup` (curve). By string:
  `mbedtls_cipher_info_from_string`, `md_info_from_string`. Flags: `mbedtls_md_setup(ctx, info,
  hmac=1)` is HMAC; `mbedtls_sha256_starts(ctx, is224)` and `sha512_starts(ctx, is384)` are
  `when` rules. Sizes: `mbedtls_rsa_gen_key` bits, `mbedtls_cipher_setkey` bits,
  `mbedtls_cipher_set_iv` length, `mbedtls_pkcs5_pbkdf2_hmac(_ext)` iterations + output length +
  hash. TLS: `mbedtls_ssl_config_defaults` preset (DEFAULT / SUITEB), 2.28
  `ssl_conf_min/max_version` (major 3 as a `when`, minor -> TLS 1.x), 3.6 / 4.2 versions via
  `mem` on `mbedtls_ssl_setup`'s config, `ssl_conf_ciphersuites` (IANA ids), `ssl_conf_groups`
  (IANA groups), `ssl_conf_curves` (curve ids), `ssl_conf_sig_algs`. PSA: the algorithm argument
  of `psa_hash_setup/compute`, `psa_mac_*`, `psa_cipher_*`, `psa_aead_*`, `psa_sign_*` /
  `verify_*`, `psa_asymmetric_*`, `psa_raw_key_agreement`, `psa_key_derivation_setup`;
  `psa_key_derivation_input_integer(op, PSA_KEY_DERIVATION_INPUT_COST, n)` as iterations;
  `psa_generate_key` / `psa_import_key` attributes via `mem`. Post-quantum (3.6, `lms.h`):
  `mbedtls_lms_generate_private_key(ctx, type, otstype, ...)` gives the LMS and LM-OTS
  parameter sets (`MBEDTLS_LMS_SHA256_M32_H10`, `MBEDTLS_LMOTS_SHA256_N32_W8`).
- **Schema / engine, additive only:**
  - `Rule.library_abi` (tuple of sonames), like `pointer_size`: a rule applies only to a binary
    that imports from that soname. `c_api.c_crypto_imports` already reads the import side; it
    gains the needed-library list. Rules without it (all of OpenSSL's, Windows') are unaffected.
  - **Constant arrays**: `ssl_conf_ciphersuites` / `ssl_conf_groups` take a pointer to a
    zero-terminated `int[]` / `uint16_t[]`, usually `static const` in `.rodata`.
    `CryptoFacts.java` already reads a Go slice's static backing array; it gains a fact for "a
    constant pointer into read-only data", the bytes there up to `MEM_SPAN`, and decoders split
    them by element size and stop at the terminator. A stack-built list is `mem`, as now.
  - Decoders: `mbedtls_md_type`, `mbedtls_cipher_type`, `mbedtls_cipher_id`,
    `mbedtls_pk_type`, `mbedtls_ecp_group`, `mbedtls_rsa_padding`, `mbedtls_ssl_minor`,
    `mbedtls_tls_version`, `mbedtls_ssl_preset`, `mbedtls_cipher_name`, `tls_suite_id_array`,
    `tls_group_id_array`, `tls_sigscheme_array`, `psa_alg`, `psa_key_type`,
    `psa_key_attributes`, `mbedtls_ssl_config_versions`. Enum decoders take the binary's ABI.
- **Pipeline**: none beyond the above; a native binary importing any mbedTLS / PSA rule's API
  already gets the pass through `api_names()`.
- **Not new:** no new engine, no new caller mode.

## 5. Measurement plan (the three numbers of section 7 of the plan)

1. **API coverage** (`scripts/param_api_coverage.py`, test-asserted): the KB's 64 + 15 = 79
   decision points vs rules, per library (mbedtls / mbedtls_psa). Expected explained
   (`NO_PARAMETER`): `ssl_conf_authmode`, `ssl_set_hs_authmode` (peer verification),
   `ecdsa_from_keypair` (copies a key made elsewhere). APIs the KB lacks but binaries call (PSA
   one-shot functions, `pkcs5_pbkdf2_hmac_ext`, `ssl_conf_sig_algs`,
   `psa_key_derivation_input_integer`) get rules and are counted separately ("beyond the KB").
2. **Accuracy on ground truth** (`crypto-bench/studies/cparams`, new `m*` programs with
   `truth.toml`): m01 legacy ciphers, m02 digests / HMAC / HKDF / PBKDF2, m03 RSA / EC / pk,
   m04 TLS (static and stack lists, versions, preset), m05 PSA operations, m06 PSA key
   attributes, m07 run-time values (must yield no value), m08 a value through a helper's
   parameter. Built against **2.28.10, 3.6.2, 4.2.0** (4.2 gets the PSA and TLS programs; its
   legacy cipher API is gone) x x86-64 gcc -O0 / -O2 / -O2 stripped and aarch64 clang -O2,
   dynamically linked: about 80 binaries. 3.6.2 is in `/root/blibs` already; 2.28.10 and 4.2.0
   are built from their source tarballs in WSL with the bench's recipe (cmake and both
   compilers are installed; no apt package needed). Verdicts exact / candidates / wrong /
   missed, spurious values; **wrong = 0** is the gate. One extra check specific to this
   library: every m* binary is also decoded as if its soname were unknown, to show the
   agreed-values fallback loses values but never turns one wrong.
3. **Real programs** (`real.py`, no truth): Ubuntu 24.04 packages linking mbedTLS 2.28.8 --
   privoxy, lighttpd `mod_mbedtls`, shadowsocks-libev, libnng, librist / rist-tools,
   libdislocker, micropython, neko, libbctoolbox, mongrel2, obs-studio, parsec-service, fldigi,
   supertuxkart, ncbi-vdb (15). Ranked (a) unclassified decision points, (b) rule-matched
   arguments left unread; top items fixed and re-run. Ubuntu packages no program against 3.6 or
   4.x; if wanted, two or three (curl `--with-mbedtls`, nng) can be built against 3.6.2, marked
   as built by us.

Not counted as done until all three are in this dossier with before / after, and ruff, mypy,
pytest are green with OpenSSL, Windows and Go tests unchanged.

## 6. Expected gaps (to be confirmed by the numbers)

- Statically linked mbedTLS (the common case in firmware): no import names, so not analysed
  (W7), as for OpenSSL.
- `mbedtls_ssl_config` / `psa_key_attributes_t` on the heap or in a global: `mem` reads stack
  locals only, so versions / key attributes there stay unread.
- Builds of 3.6 with `MBEDTLS_PSA_CRYPTO_SE_C` or a client/server PSA split (TF-M): the
  attributes layout differs; the validity check makes them unread rather than wrong.
- Post-quantum through PSA: TF-PSA-Crypto v1.2.0 defines no ML-KEM / ML-DSA / LMS key type or
  algorithm in `crypto_values.h` or `crypto_extra.h` (grepped), so there is nothing to decode
  there yet. mbedTLS 3.6's own LMS API *is* covered (section 4).

## 7. Decisions (answered 2026-11-05)

1. Licence: mbedTLS and TF-PSA-Crypto taken under **Apache-2.0** (their `LICENSE` vendored with
   the headers).
2. Real programs: Ubuntu 24.04 packages fetched with `apt-get download` and unpacked with
   `dpkg-deb -x` in WSL -- nothing installed.
3. Release set: **every release line**, each with its own sonames, so a binary of any of them
   gets its own tables rather than the agreed-values fallback: 2.16.12, 2.28.10, 3.0.0, 3.1.0,
   3.2.1, 3.3.0, 3.4.1, 3.5.2, 3.6.2, 4.0.0, 4.1.1, 4.2.0 (+ TF-PSA-Crypto at the commit each 4.x
   tag pins).

## 8. As built (where it differs from section 4)

- **Twelve release families**, not three. A family is the set of sonames one release ships
  (`libmbedcrypto.so.7` + `libmbedx509.so.1` + `libmbedtls.so.14` is 2.28; 4.x adds
  `libtfpsacrypto.so.N`, and its `libmbedcrypto.so` is a copy of it with that SONAME).
  `mbedtls_tables.family_tags` intersects the families of every mbedTLS soname a binary
  imports: exactly one family or none. Neighbouring releases share sonames (3.3 and 3.4 both
  ship `libmbedtls.so.19`; 3.0-3.3 `libmbedx509.so.4`), so a binary that imports only a shared
  one (as-needed linking of a TLS-only program) gets no family -- the fallback below.
- **Output files**: `params/c_rules_mbedtls.toml` (674 rules) and
  `params/mbedtls_tables_generated.json` (families, sonames, per-family enum / PSA tables,
  struct layouts, TLS groups from the IANA registry via the KB's aliases). Runtime code:
  `params/mbedtls_tables.py`, `params/mbedtls_decode.py`.
- **Rules per family only where needed.** For each API one unscoped rule reads with decoders
  `name:any` (the values all twelve releases agree on); a `library_abi`-scoped rule per family
  is emitted only where argument positions or tables differ. `apply.matching_rules` prefers a
  scoped rule that holds over unscoped ones (additive: no OpenSSL / Windows rule is scoped).
  Arguments are located by **parameter name** in each release's prototype, which handles
  moved parameters (`mbedtls_rsa_pkcs1_sign`'s `md_alg` is the 5th argument in 2.x, the 4th in
  3.x).
- **PSA tables generated by evaluating the header macros** (hash-parameterised algorithms, key
  agreement + KDF combinations, ECC / DH families), and checked in the tests against mbedTLS's
  own `test_suite_psa_crypto_metadata.data`: 82/82 algorithms and key types for 3.6.2, 80/80
  for TF-PSA-Crypto under 4.2.0.
- **Inline setters.** `mbedtls_ssl_conf_{min,max}_tls_version` (3.2+) and `psa_set_key_*` are
  `static inline`: with optimisation they disappear into stores into the struct, read as `mem`
  at `mbedtls_ssl_setup` / `psa_generate_key` / `psa_import_key` with the family's layout
  (`psa_key_attributes_t`'s algorithm at offset 16 in 2.28-3.5, 12 from 3.6; computed from the
  config-dependent `#if`s of `crypto_struct.h`, and only accepted when 4- and 8-byte pointers
  agree). Unoptimised they stay local calls: rules on the inline names too.
- **Engine changes in `CryptoFacts.java`** (each forced by a corpus binary):
  - a `data` fact: the bytes a constant pointer argument points to in initialised, read-only,
    non-executable memory (zero-terminated cipher-suite / group lists);
  - a value loaded from read-only data (the compiler's constant pool) and stored into the
    struct is a `mem` cell: GCC merges `max_tls_version = 0x304; min_tls_version = 0x303` into
    one 8-byte load and store;
  - a stack value the decompiler builds from constants and read-only data
    (`PIECE(0, ram[.rodata]) << 32`, the 16-byte store GCC uses to zero a PSA key policy and set
    its algorithm) is folded and split into 8-byte cells. Decoders read cells byte-wise, so cells
    straddling fields are fine.
- **Header facts found while building**, each reflected in rules and truth: the 4.x `md.h` has
  no `mbedtls_md_info_from_string` / HMAC by default; `psa_key_derivation_input_integer` is
  exported only from 3.5; 4.x's `mbedtls_lms_generate_private_key` takes no RNG arguments.
- **Not built**: `mbedtls_ssl_conf_sig_algs` (lists of TLS 1.3 signature schemes) -- no corpus
  program or real program in the set calls it.

## 9. Results (2026-11-09)

### 9.1 API coverage (`scripts/param_api_coverage.py`, asserted by the test suite)

79 decision points in the knowledge base (64 mbedTLS + 15 PSA). Before: 0 with a rule. After:
**mbedtls 56/64, 8 explained, 0 missing; mbedtls_psa 15/15.** The 8 carry no parameter
(`c_api.NO_PARAMETER`): `cipher_setup`, `md_init_ctx` and `pk_setup` take an info object read
where it is made, `rsa_import` (big integers), `ecdsa_from_keypair` (copies a key made
elsewhere), `pkcs5_pbes2` (parameters inside DER), `ssl_conf_authmode` / `ssl_set_hs_authmode`
(peer verification). 674 generated rules, over 12 release families.

### 9.2 Accuracy on ground truth (`crypto-bench/studies/cparams`, the m* programs)

9 programs (legacy ciphers, digests / HMAC / HKDF / PBKDF2, RSA / EC / pk, TLS, PSA operations,
PSA key attributes, run-time values, a value through a helper, LMS) x the releases each
applies to, gcc x86-64 -O2 for all 12, plus -O0, -O2 stripped and aarch64 -O2 for 2.28.10 /
3.6.2 / 4.2.0 = 165 binaries, dynamically linked, through the scanner's own path:

| | expectations | exact | candidates | wrong | missed |
|---|--:|--:|--:|--:|--:|
| mbedTLS, release family from the sonames | 1443 | **1440 (99.8%)** | 0 | **0** | 3 |
| mbedTLS, release family withheld (`--no-abi`) | 1443 | 1338 (92.7%) | 0 | **0** | 105 |
| whole corpus (with OpenSSL 364 and Windows 128) | 1935 | 1930 | 0 | **0** | 5 |

Spurious values: **0**. Per program: m01-m05 and m07-m09 100%; m06 137/140. Per release: every
line 99-100%. Per target: -O2, -O2 stripped and aarch64 100%; -O0 291/294. OpenSSL (364/364)
and Windows (126/128) unchanged by the engine changes. Run-time values (m07): 88/88 correct (no
value reported). Ghidra 15-35 s per binary.

- **The 3 misses**: `psa_generate_key`'s curve at -O0 (one per release with an -O0 build).
  Unoptimised, `psa_set_key_type` and `psa_set_key_bits` stay separate calls; the curve needs
  both, so neither call alone gives it. Type and size are read; the curve is not combined
  across calls.
- **Without the family** every value lost is one the releases number differently (cipher and
  digest enums, PSA attribute layout before 3.6); none turns wrong -- the design's `:any`
  tables only hold values every release agrees on.
- **Family detection**: 163 / 165 binaries get exactly one family. The 2 others (m04 TLS on
  3.3.0 / 3.4.1, linked as-needed) import only `libmbedtls.so.19`, which both releases ship:
  they fall back to `:any` and still score exact.

What the binaries forced, each fixed in the engine and covered by a test (section 8): the
`data` fact for constant lists; the 8-byte constant-pool load GCC uses for the two TLS versions
(10 misses on m04 at -O2 before); the 16-byte folded store for PSA key policies (34 misses on
m06 at -O2 before). Also fixed while running: a Ghidra timeout on Windows could crash the
caller when Java still held a scratch file (`ghidra_runner.py`, cleanup is now best-effort).

### 9.3 Real programs (no truth; `real.py --dir real-mbedtls`, 2026-11-09)

18 Ubuntu 24.04 programs linking mbedTLS 2.28.8, fetched with `apt-get download` and unpacked
with `dpkg-deb -x` (nothing installed). All 18 were detected as family `mbedtls-2.28` from their
sonames. 15 ran (35 s - 89 min each; `libshadowsocks-libev` alone 89 min). `haxe` (21 MB) hit
the 30-minute limit; `supertuxkart` (14 MB) failed inside Ghidra's import, before the script
ran. `parsec` and `ristsender` call no mbedTLS function themselves (`ristsender` uses it through
`librist`), so they have no call sites.

**180 call sites; of the 149 arguments a rule reads, a value for 76 (51%).** The values were
reviewed for plausibility:
- AES-128 / 192 / 256 keys, GCM;
- RC4-128 and MD5 (shadowsocks' legacy `rc4-md5` method);
- RSA-2048 / 3072 with PKCS#1 v1.5;
- SHA-1 / 256 / 384 / 512;
- PBKDF2 at 1024 iterations;
- TLS 1.2 / 1.3 and one ECDHE-ECDSA-AES256-GCM suite.

No zero sizes, no impossible values.

- (a) Unclassified: 1 call, `mbedtls_ssl_config_defaults` where Ghidra recovered no
  arguments, so TLS and DTLS could not be told apart. It is reported, not guessed.
- (b) Unread arguments, ranked. The top ones are run-time values: HMAC and cipher keys whose
  length comes from a variable (`md_hmac` 10, `gcm_setkey` 5, `cipher_setkey` 5), HKDF salt
  and output sizes from parameters (6, 5), and suite lists built at run time (6). These hit the
  same engine limit as dossiers 0020 / 0021: values loaded from memory are not followed.
- Found and fixed from this list: 11 `mbedtls_ssl_setup` calls were counted as unread TLS
  versions, but 2.28's `mbedtls_ssl_config` has no version fields (2.28 sets them through
  `mbedtls_ssl_conf_min/max_version`, which are read). The generator now drops an argument from
  a family's rule when that family lacks the argument's table; the count went from 160 to 149.
  No value changed, and the corpus score is unchanged.
- Found and fixed while running: a Ghidra timeout on Windows crashed the caller (section 9.2).

### What is not covered, and why

- Statically linked mbedTLS (most firmware): no imports, so not analysed (W7).
- A `mbedtls_ssl_config` or `psa_key_attributes_t` on the heap or in a global: `mem` reads
  stack locals only.
- A curve set through separate unoptimised setter calls (9.2).
- `mbedtls_ssl_conf_sig_algs`: no rule (section 8).
- Post-quantum through PSA: TF-PSA-Crypto defines no ML-KEM / ML-DSA yet (section 6); LMS
  through mbedTLS's own API is covered (m09, 26/26).
- Very large programs: Ghidra's import or analysis can exceed the time or memory budget
  (`haxe`, `supertuxkart`): reported as `timeout` / `failed`, never as "no crypto".
