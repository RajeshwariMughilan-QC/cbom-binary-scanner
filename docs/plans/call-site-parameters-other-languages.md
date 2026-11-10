# Work plan: crypto identification and call-site parameters beyond Go

For: a Claude agent working in this repository (`E:\QClairVoyance\binary_analyzer`) in parallel
with another agent that is finishing Go. Read this whole file before touching code.

## 1. The goal, and what is out of scope

The product is a **CBOM inventory** of a binary: every cryptographic algorithm present, where it is,
whether it is actually called, and its parameters (key size, curve, hash, mode, padding, TLS
versions/groups/suites, KDF cost). It is **inventory only**: no migration priority, risk scores or
ranking features. Extra fields in the output are fine during this building phase; do not spend time
on CycloneDX conformance.

Go is done end to end and is the template. Your job is to give the other binary kinds the same two
layers:

| Layer | Question | Runs |
|---|---|---|
| Identification | Which algorithms are in this binary, and where? | every scan |
| Call-site parameters | At each crypto call, with which key size / curve / hash / mode? | opt-in, `--ghidra` (native code); always for bytecode (JVM, Dalvik, .NET) |

## 2. Read these first (in this order)

1. `docs/research/0019-go-call-site-parameters.md`: the Go design and its measured results.
2. `docs/research/0018-call-graph-reachability-capstone-vs-ghidra.md`: why Ghidra, why Joern was
   rejected (do not reintroduce Joern).
3. `src/cbom_binary_scanner/_internal/params/`: the rule engine you will reuse.
   - `schema.py`: rule schema (`Rule`, `ParamSpec`, `StructFieldSpec`, `Link`), fields, decoders.
   - `rules.py`: TOML loading, `extends`/`replaces`/`disabled`, `RULE_FILES` keyed by language.
   - `apply.py`: facts + rules → `ParamFinding`s; key linking; unclassified calls.
   - `decode.py`: value decoders. `validate.py`: rules checked against the real API listing.
   - `ghidra/CryptoFacts.java`: the headless Ghidra facts extractor (one JSON line per call:
     callee, caller, address, argument values with kinds int/str/len/fn/sym).
   - `ghidra_runner.py`: running Ghidra, caching by sha256 + script digest, timeouts.
4. `src/cbom_binary_scanner/_internal/cbom/parameters.py`: call sites → components, promotion of
   exact values, `describes`.
5. `src/cbom_binary_scanner/_internal/pipeline.py` `_run_ghidra_pass`: currently Go-only
   (`is_go_binary`). You will widen it.
6. Existing per-language code you must build on, not duplicate:
   - Native identification: `native/symbol_rules.py`, `native/symbol_table.py`, `native/api_markers.py`,
     `native/cng_literals.py`, `native/constants.py`, `native/oid_scanner.py`, `x1/*_generated.py`.
   - Bytecode parameters already exist: `managed/jca_parameters.py` (JVM, shared with Dalvik
     through `dex_parameters.py`), `managed/dotnet_parameters.py`. These are the starting point for
     JVM/Android/.NET; measure them, do not rewrite them.
7. `crypto-bench/`: the benchmark with generators per language (`generators/native`, `jvm`,
   `android`, `dotnet`, `rust`, `python`, `go`, `windows`) and ground truth. `crypto-bench/studies/goparams/`
   is the Go parameter study (corpus with `truth.toml`, `build.sh`, `run.py`, `score.py`): copy its shape.

## 3. Ground rules for this repo (learned the hard way)

- **Research dossier before each module.** No module starts without a short dossier in
  `docs/research/00NN-*.md`: prior art, their published numbers, and verified licences of anything
  vendored. Add it to `docs/research/README.md`.
- **Vendor, don't hand-copy.** External data goes through `scripts/vendor_fetch.py` into
  `vendor/<source>/<date>/` with a pinned commit/tag and its licence. Generated tables are produced
  by a `scripts/generate_*.py` that has a `--check` mode, and a test asserts the output is current.
  Hand-written rules sit next to generated ones and use `extends`/`replaces`, never edits to the
  generated file.
- **Mixed line endings.** Some files are CRLF, some LF, `autocrlf` is off. Preserve each file's
  endings; check `git diff --numstat` before committing so a whole file is not rewritten.
- **One task at a time, token-frugal.** No fan-out of parallel sub-agents. Keep a compact todo list.
- **Quality gates:** `ruff check`, `ruff format --check`, `mypy`, full `pytest` (coverage floor is
  enforced; it was ~90.9%). New code gets tests, including a fake-Ghidra-runner integration test like
  `tests/_internal/params/test_integration.py`.
- **Do not commit** unless the user asks. Work on your own branch or git worktree.
- **Ghidra:** 12.2 at `E:\Ghidra\ghidra_12.2_PUBLIC`, needs JDK 21 at
  `C:\Program Files\Eclipse Adoptium\jdk-21.0.4.7-hotspot` (system `JAVA_HOME` is 17; set
  `CBOM_GHIDRA_JAVA_HOME`). Ghidra stays an **optional** deep mode (`--ghidra`); everything must
  still work without it, with a coverage flag saying parameters were not analysed.
- **Linux-only builds/tests:** use WSL Ubuntu. From Git Bash, prefix docker commands with
  `MSYS_NO_PATHCONV=1`. `.bat` files mangle `|`, `?`, `()` in arguments.

## 4. Files owned by the Go agent: do not edit

`native/go_pclntab.py`, `native/go_buildinfo.py`, `native/gccgo.py`, `params/go_*.py`,
`params/go_rules*.toml`, `scripts/generate_go_param_*.py`, `crypto-bench/studies/goparams/`.

Shared files you will need to change: `params/schema.py`, `params/rules.py`, `params/apply.py`,
`params/decode.py`, `params/ghidra/CryptoFacts.java`, `pipeline.py`, `cbom/parameters.py`.
Change them **additively** (new decoders, new language keys, new caller patterns); do not rename
or change the meaning of anything Go uses. The Go tests in `tests/_internal/params/` must keep passing.

## 5. The knowledge base at `E:\QuantShield-Code-Scanner\joern-scanner\knowledge_base`

This is the user's earlier work for a source-code (Joern) scanner. It is a strong input but was built
for **source code**, so read it with these caveats.

What it has, per language and library:
- `<Lang>/crypto_api_spec/<lib>_crypto_api_spec.csv`: every crypto API with `role`
  (`decision_point` = chooses algorithm/parameter, vs plain operation), `category`, `algorithm_hint`,
  and for C `context_arg` / `direction_arg` / `output_arg`.
- `<lib>_constants.csv`: constant name → algorithm (`EVP_PKEY_RSA` → RSA, `BCRYPT_*_ALGORITHM`, NIDs …).
- `common/`: `iv_arguments.csv`, `salt_arguments.csv`, `kdf_cost_arguments.csv` (argument position of
  iterations / scrypt N …, checked against real headers), `tls_groups.csv` (group name aliases),
  `key_format_apis.csv`, `random_fill.csv`.
- C libraries: openssl (1.1.1w, 3.0.22, 4.0.2), mbedtls, wolfssl, libsodium, nss, libgcrypt, gnutls,
  bearssl, libtomcrypt, nettle, monocypher, liboqs, s2n, CommonCrypto, Windows CNG / CryptoAPI /
  Schannel, linux kernel. Real downloaded headers are under `raw_headers/<version>/`.
- C++: botan, cryptopp, tink, liboqs-cpp, qt, boost.asio. Java: JDK, BouncyCastle, Conscrypt, Tink,
  spring-security-crypto, nimbus-jose-jwt, jose4j, xmlsec, android-keystore … .NET: BCL,
  BouncyCastle.NET, NSec, libsodium-net. Python, Rust, Swift, JavaScript, PHP, Ruby, Go.

How to use it here:
- **API lists → identification and "unclassified" detection.** The `decision_point` rows tell you
  which imported/called functions must have a rule. Use them for the coverage report (section 7.1).
- **Constants CSVs give names only, not numbers.** A binary sees `415`, not `NID_X9_62_prime256v1`.
  Derive name→number tables from the real headers in `raw_headers/` (or vendor the headers again via
  `vendor_fetch.py`) with a generator; never type numbers by hand.
- **Argument positions** (`iv_arguments`, `kdf_cost_arguments`, `context_arg`) were checked against
  headers. They are 1-based source positions; in a binary the C calling convention keeps the order,
  so they map directly to `ParamSpec.arg`. Verify a sample in Ghidra before trusting all of them.
- **Macros are not calls.** In OpenSSL 1.1, `EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048)` is a macro
  for `EVP_PKEY_CTX_ctrl(ctx, EVP_PKEY_RSA, EVP_PKEY_OP_KEYGEN, EVP_PKEY_CTRL_RSA_KEYGEN_BITS, 2048, NULL)`;
  in 3.x it is a real function. The binary only ever contains what the compiler emitted: rules for
  1.1 must match `EVP_PKEY_CTX_ctrl` and decode the ctrl code. Check every API in the spec for this.
- **Provenance/licences.** Before vendoring any of it, record where each file came from and its
  licence in the dossier (the header-derived data inherits the library's licence: OpenSSL Apache-2.0,
  mbedTLS Apache-2.0, wolfSSL GPL-2.0+/commercial, etc.). Treat the KB as a source to vendor
  through `vendor_fetch.py` (a local-path source with a recorded commit), not as files to copy.
- Joern-specific parts (`*.sc` queries, `c2cpg_src_*`, CPG facts) are not useful here.

## 6. Workstreams, in priority order

Do them one at a time. Each one ends with measured numbers in its dossier and README.

### W1. Native C, dynamically linked OpenSSL (highest value)
Most client Linux binaries call OpenSSL through the PLT, so names are visible even when stripped.
1. Dossier: prior art (cryptoguard-style C rules, CodeQL C/C++ crypto models, PQCA's C rules if any,
   cbomkit-theia), KB coverage, licences.
2. Generalise the engine: `RULE_FILES["c"]`, language-specific caller patterns for
   `CryptoFacts.java`'s `@crypto-callers` mode (today the regexes are Go's), and widen
   `_run_ghidra_pass` from `is_go_binary` to "native binary with crypto imports".
3. Generator `scripts/generate_c_param_rules.py` from the KB spec + headers →
   `params/c_rules_openssl.toml` (generated) + `params/c_rules.toml` (hand-written). Cover at least:
   `EVP_*` factory functions (algorithm from the name), `EVP_get_cipherbyname`/`EVP_CIPHER_fetch`/
   `EVP_MD_fetch`/`EVP_PKEY_CTX_new_from_name` (algorithm from a string argument), RSA/EC keygen
   (`RSA_generate_key_ex` bits, `EVP_PKEY_CTX_set_rsa_keygen_bits`, `EC_KEY_new_by_curve_name` NID,
   `EVP_PKEY_CTX_set_ec_paramgen_curve_nid`), padding (`EVP_PKEY_CTX_set_rsa_padding`), OAEP/PSS/sign
   digests, `PKCS5_PBKDF2_HMAC` iterations, `EVP_PBE_scrypt`, TLS (`SSL_CTX_set_min/max_proto_version`,
   `SSL_CTX_set_cipher_list`/`set_ciphersuites` strings, `SSL_CTX_set1_groups_list`), 1.1 ctrl macros.
4. Decoders: NID → curve/algorithm, `EVP_PKEY_*` ids, TLS version numbers, OpenSSL cipher strings
   (`openssl_cipher_suites.csv`), group lists (`tls_groups.csv`), ctrl codes.
5. Ground truth: a small study corpus like `crypto-bench/studies/goparams/` (C programs with
   `truth.toml`, built `-O0/-O2`, stripped/unstripped, x86-64 + ARM64, OpenSSL 1.1 and 3.x).
   The earlier `crypto-bench/studies/params/` already has native samples and `ParamCalls.java`:
   reuse them. Previous measured baseline there: Ghidra 96% unstripped, 87% stripped -O2.
6. Wire into the output (call sites, promotion) — this is generic already; verify on the user's
   testbed `C:\Users\rajes\Downloads\Binary_Scan_Testbed\Binary_Scan_Testbed\bin`.

### W2. Windows CNG / CryptoAPI
`native/cng_literals.py` already finds algorithm strings. Add call-site parameters:
`BCryptOpenAlgorithmProvider` (arg 2 wide string), `BCryptSetProperty` (chaining mode, key length),
`BCryptGenerateKeyPair` (key bits, arg 3), `BCryptGenerateSymmetricKey`, `NCryptCreatePersistedKey`,
`CryptAcquireContext`/`CryptGenKey` (ALG_ID + key size in the upper 16 bits of flags),
Schannel `SCHANNEL_CRED` / `SCH_CREDENTIALS` struct fields (protocols, cipher/alg lists) — use the
struct-rule mechanism Go uses for `tls.Config`. KB: `windows_cng`, `windows_cryptoapi`, `windows_schannel`.

### W3. Other C libraries
mbedTLS (incl. PSA), wolfSSL (native and OpenSSL-compat names), libsodium (mostly algorithm-by-name,
few parameters), GnuTLS (priority strings), NSS, libgcrypt (`gcry_cipher_open(algo, mode)` ints,
s-expressions for keygen). Same pattern: generated rules from KB + headers, small study, numbers.

### W3b. C++ libraries (added 2026-11-09)
Botan, Crypto++, Tink C++, liboqs-cpp, Qt (`QCryptographicHash`, `QSslConfiguration`), Boost.Asio
(`ssl::context`). Mangled names carry the class and often the algorithm (`Botan::AES_256`,
`CryptoPP::GCM<CryptoPP::AES>::Encryption`, template arguments included), so identification may
come from demangled symbols alone; some exists already (Botan classes in `native/symbol_rules.py`,
a Botan profile in `composition/library_profiles.py`). Then parameters through the C engine:
`Botan::get_cipher("AES-256/GCM")`, `RSA_PrivateKey(rng, 2048)`, `QSslConfiguration::setProtocol`.
Dossier first (KB: `C++/`), after the W3 C libraries.

### W4. JVM, Android (Dalvik), .NET: measure and fill gaps (no Ghidra needed)
Parameters are already extracted from bytecode. Do **not** rebuild; instead:
1. Coverage report: KB `Java/crypto_api_spec` and `CSharp/crypto_api_spec` decision points vs what
   `jca_parameters.py` / `dex_parameters.py` / `dotnet_parameters.py` handle. Per library numbers.
2. Fill the most common gaps first (BouncyCastle lightweight API: `RSAKeyGenerationParameters`,
   `ECNamedCurveTable.getParameterSpec`, `AESEngine`+mode classes; Tink key templates; .NET
   `RSA.Create(int)`, `ECCurve.NamedCurves.*`, `Rfc2898DeriveBytes` iterations + hash, `AesGcm`).
3. Make sure these parameters flow into the same `call_sites` / `parameter_summary` output shape as Go,
   so the user sees one format for every language.

### W5. Rust
1. First measure identification: Rust symbols (legacy and v0 mangling) carry crate paths
   (`ring::`, `aws_lc_rs::`, `rustls::`, `sha2::`, `aes::`, `rsa::`, `p256::`, `ed25519_dalek::`,
   `x25519_dalek::`, `chacha20poly1305::`, `ml_kem::`, `pqcrypto_*`). Check what the scanner reports
   today on `crypto-bench` Rust samples; add a crate → algorithm table like Go's `_PACKAGES`, with a
   completeness test and a catch-all for unknown crypto-looking crates.
2. Then parameters: generics monomorphise, so `Aes256Gcm` / `RsaPrivateKey::new(&mut rng, 2048)`
   often show the algorithm in the symbol; `ring`'s `&RSA_PKCS1_2048_8192_SHA256`-style statics are
   symbol references (the `sym` value kind already exists). rustls `CryptoProvider` and
   `ServerConfig::builder_with_protocol_versions` are config-struct rules.

### W6. Apple: CommonCrypto, Security.framework, CryptoKit
`CCCrypt(op, alg, options, key, keyLength, …)`, `CCKeyDerivationPBKDF` (rounds, PRF),
`SecKeyCreateRandomKey` (attributes dictionary — hard), CryptoKit (Swift generic symbols name the
algorithm: `P256.Signing`, `AES.GCM`). KB: `C/commoncrypto`, `Swift/`. Mach-O handling exists in
`native/macho.py`.

### W7. Statically linked and stripped C (research only, no build yet)
No names at all. Options: Ghidra FunctionID databases built from known OpenSSL/mbedTLS versions,
BSim similarity, or the existing constant/S-box scanners. Produce a dossier with measured numbers on
a few static binaries before proposing any code.

### W8. Script bundles: JavaScript, PHP, Ruby (added 2026-11-09; decided after Python)
These languages ship as source, so they matter only inside an artifact the scanner meets: Node
single-executable apps, `pkg` / `nexe` binaries, Electron `.asar` archives, PHP `.phar`, Ruby gems /
Traveling Ruby. Same problem as Python bundles (dossier 0024): find the embedded scripts, then read
crypto calls from source (`crypto.createCipheriv('aes-256-gcm', ...)`, `openssl_encrypt($d,
'AES-256-CBC', ...)`, `OpenSSL::Cipher.new('aes-256-gcm')`). KB: `JavaScript/`, `PHP/`, `Ruby/`.
Dossier after Python lands; scope (which bundle formats) decided then.

### Scope of v1 (decided 2026-11-10)
Deferred to the next product version, not dropped: **W5 Rust** and **W6 Apple** (CommonCrypto,
Security.framework, CryptoKit; no macOS machine to build or measure on). Their binaries are still
scanned by the native layers in v1; v2 adds their call-site parameters and reachability.

Every language in v1 is done in full -- call-site parameters and reachability, each with its
dossier, rules from sources, execution truth, a held-out set and real apps (user, 2026-11-10);
script bundles (W8) included.

v1 order from here: finish reachability (dossier 0027) and the commits -> precision audit and a
negative-control gate -> W3 liboqs, libsodium + libargon2, NSS (MPL-2.0 decision pending),
s2n-tls -> W3b C++ -> W4 BouncyCastle, Tink, JOSE / jasypt / Spring, real apps -> keys,
keystores, certificates -> W7 research -> W8 script bundles -> crypto-bench re-run and scoring
-> hardware-instruction attribution (off in the pipeline until then).

### Order agreed 2026-11-09
Land mbedTLS (W3) -> Go catch-up (API coverage in `param_api_coverage.py`, stack `tls.Config`,
method signatures, ARM64 field address; dossier 0019) -> reachability label (dossier 0018) ->
Python (dossier 0024, in progress) -> W5 Rust -> W3 liboqs, libsodium + libargon2, NSS, s2n-tls
-> W3b C++ -> W4 BouncyCastle, Tink, JOSE / jasypt / Spring, real apps -> keys, keystores,
certificates -> W6 Apple -> W7 research -> W8. At most two agents at a time, from one session.

## 7. How to measure each workstream (cheap, no hand-checking)

Every workstream reports these three numbers in its dossier:

1. **API coverage (seconds, no binaries).** Decision-point APIs from the KB for that library vs APIs
   that have a rule. Exclude accessors (`*_free`, `*_get0_*`, `Equal`, `Size`, …). Report per library.
   Make it a script and a test that fails if coverage drops. (The Go version of this measured 68% of
   decision points with a parameter rule; gaps were mostly x509/QUIC/ticket APIs.)
2. **Accuracy on ground truth.** Study corpus with `truth.toml`; verdicts exact / candidates / wrong /
   missed. Go reached 230/264 exact (87%), 0 wrong. **Wrong must stay 0**: a missing parameter is
   acceptable, a wrong one is not; prefer reporting candidates over guessing.
3. **Real binaries (no ground truth).** Run on 10–20 real programs that use the library (e.g. curl,
   nginx, openssh, postgres for OpenSSL), and rank (a) unclassified crypto calls by frequency, and
   (b) rule-matched calls whose argument came out unread. Fix only the top items; re-run to show the
   change.

## 8. Definition of done per workstream

- Dossier written and indexed; vendored sources pinned with licences.
- Generated rules with `--check` generator + "generated files are current" test; hand-written rules
  separate.
- Works without `--ghidra` (coverage flag `parametersNotAnalyzed`); with it, call sites appear in the
  same output shape as Go (`call_sites`, `parameter_summary`, `describes`, promoted fields).
- The three numbers from section 7, before and after.
- `ruff`, `mypy`, full `pytest` green; Go tests untouched and passing.
- A short summary for the user: what is covered, what is not and why, with the numbers.
