# 0019 — Go call-site parameters: PQCA's rules, Ghidra's decompiler, measured on a corpus

**Written:** 2026-10-29. **For:** the optional `--ghidra` pass (`src/cbom_binary_scanner/_internal/params/`):
which key size, curve, hash, padding, iteration count or TLS group each crypto call in a Go
binary is given. Inventory facts only (see product scope): no ranking is built on them.

## Why

The static detectors find *which* algorithms a binary carries; a migration inventory also
needs *how* each is used. All RSA is replaced, but RSA-1024 is broken today and RSA-4096 is not;
`tls.Config.CurvePreferences` decides whether X25519MLKEM768 is offered; a SHA-1 signature is
broken now. Earlier work (studies/params, 2026-10-28) chose Ghidra over Joern for this: Joern's
binary frontend is a reduced copy of Ghidra's analysis (no argument values, no data references).
This dossier fixes the knowledge (rules), the engine (a Ghidra script) and measures both.

## Prior art: who already maps Go crypto APIs to parameters

- **PQCA / sonar-cryptography** (IBM's CBOMkit, donated to the Linux Foundation's PQCA), commit
  `bee9964` (2026-10-23), **Apache-2.0** (`LICENSE.txt`, vendored at
  `vendor/sonar-cryptography-go-rules/`). A SonarQube plugin: it reads Go *source*, but its 22
  Go rule classes (98 rules) are API knowledge -- which function is which algorithm, which
  argument is the key size. README claims "100%" of Go's `crypto` except `crypto/x509`.
- **CrySL** (Eclipse CogniCrypt): Java/JCA/BouncyCastle/Tink specifications; no Go. The rule
  repository's licence was not found in the files; not used.
- **CodeQL** crypto models (GitHub, 2023): source-only; current Go coverage unclear; not used.

## Licences, read from the files

- PQCA sonar-cryptography: Apache-2.0 (vendored `LICENSE.txt`). Rules are converted, origin kept
  on every rule (`origin = "pqca/sonar-cryptography@bee9964:GoCryptoRSA.GENERATE_KEY"`).
- Go: BSD-3-Clause (vendored `vendor/go-crypto-api/<date>/LICENSE`). `api/go1*.txt` (every public
  API per release) and the crypto/TLS sources of go1.24.6 and go1.25.3.
- Ghidra 12.2: Apache-2.0 (dossier 0018). JDK 21 required.

## PQCA's Go rules, validated against Go's own API listing

Every rule was checked against `api/go1*.txt` (Go 1.0-1.25) and the 1.24.6 `go doc` listing:

| Covered well | Gaps found (closed in `params/go_rules.toml`) |
|---|---|
| RSA keygen bits, OAEP/PKCS#1/PSS by name | signature hash argument declared, never read (`SignPSS(..., crypto.SHA256, ...)`) |
| ECDSA/ECDH/Ed25519 by curve function | `ecdh.(*PrivateKey).ECDH`, `crypto.Signer` methods (`rsa/ecdsa/ed25519 .Sign`) |
| ML-KEM-768/1024 | TLS `CurvePreferences` (the ML-KEM hybrid setting); `LoadX509KeyPair`, QUIC |
| AES/DES/RC4 key length, GCM/CBC/CFB/CTR/OFB | stdlib `crypto/sha3` (Go 1.24); SHA-512/224, /256; `hkdf.Key`; `GenerateMultiPrimeKey` |
| PBKDF2 iterations/salt/length, HKDF, HMAC | the hash passed to HMAC/PBKDF2/HKDF/OAEP; `crypto.Hash.New`; `crypto/x509` parsers |
| TLS cipher suites, min/max version | `ed25519.Sign` is inlined into unexported `ed25519.sign` by Go 1.24-1.25 |

After conversion and our additions: **120 rules in force, 0 validation problems** (function
exists, argument position exists, Go type suits the decoder); 14 `golang.org/x/crypto` rules and
1 unexported alias are outside the standard library's listing and reported as unverifiable.

## How it is built

`vendor/` (pinned upstream) -> `scripts/generate_go_param_rules.py` -> `go_rules_pqca.toml`
(generated, never edited) + `go_rules.toml` (ours: `extends` / `replaces` a PQCA rule) ->
`params/rules.py` (schema check, merge) -> `params/validate.py` (against Go's API, in tests).
Decoders (`crypto.Hash` 5 = SHA-256, `tls.CurveID` 4588 = X25519MLKEM768, versions, suites, each
release's default groups) are generated from Go's sources by `scripts/generate_go_param_constants.py`.

The engine knows no crypto: `params/ghidra/CryptoFacts.java` reports every call with every
value each argument can take (`int`, `str`, `len` of a slice, `fn` = result of a call, `sym` = a
named global/function), plus fields stored into watched structs (`crypto/tls.Config`).
`params/apply.py` turns facts into parameters with the rules; a crypto call with no rule is
reported with its raw arguments (`unclassified_crypto_calls`), never dropped.

What Go needed beyond a generic decompiler query:

- Ghidra 12.2 ships Go's `abi-internal` calling convention (x86-64, ARM64) and type libraries
  for Go 1.15-1.23; Go 1.24/1.25 binaries still get correct Go-level signatures (measured).
- Multi-word values arrive as `PIECE`s of registers: a slice's length is the part at byte 8,
  an interface's data word the part at byte 8.
- A function passed as a value (`sha256.New` to `hmac.New`) is a pointer to an unnamed static
  closure whose first word is the code pointer: followed to the function's name.
- An inlined constructor (`sha256.New()` to `EncryptOAEP`) is known only by its interface's
  method table, `*crypto/internal/fips140/sha256.Digest__implements__hash.Hash__itab`; one Go type
  serves SHA-224 and SHA-256, so the answer is both, as candidates.
- `tls.Config{...}` that escapes is `runtime.newobject` plus `STORE`s at field offsets; Ghidra's Go
  type information names the field at each offset; a slice field's backing array is another
  `newobject` filled by packed stores.
- A stripped `-O2` ELF's `main` is only address-referenced from `_start`; functions are created at
  every code address referenced from code (also fixed in studies/params, 64% -> 87%).

## Measurement

Corpus: `crypto-bench/studies/goparams/corpus/`, four programs with hand-written truth
(`truth.toml`): P01 constants and a struct literal; P02 value shapes (a size through a helper, a
hash object, a constructor as a value, an interface curve, `crypto.Signer`, ML-KEM, SHA-3);
P03 a TLS server (suites, min version, groups left to the default, certificate from files);
P04 run-time values (key size from the environment, key from a PEM file, key length from input:
correct means the call is found and **no value is reported**). Each built with go1.24.6 and
go1.25.3 for linux-amd64, linux-arm64, windows-amd64 and stripped linux-amd64: 32 binaries,
264 expectations.

| | expectations | exact | candidates (contains truth) | wrong | missed |
|---|--:|--:|--:|--:|--:|
| all | 264 | **230 (87%)** | 8 (3%) | **0** | 26 (10%) |
| linux-amd64 / stripped / windows | 66 each | 58 (88%) | 2 | 0 | 6 |
| linux-arm64 | 66 | 56 (85%) | 2 | 0 | 8 |
| go1.24.6 / go1.25.3 | 132 each | 115 (87%) | 4 | 0 | 13 |
| P04 run-time values | 24 | 24 (100%) | 0 | 0 | 0 |

Stripping (`-ldflags=-s -w`) changes nothing: Go keeps its function table. Ghidra took 69-454 s
per binary (ARM64 ~400 s; x86-64 70-170 s), 89 min for the 32, decompiling only `main.*`. In the
scanner (`@crypto-callers`: only functions that call crypto API or build a watched struct,
outside the crypto packages) P01 took 135 s; a repeat scan reads the cache (6 s).

What is still missed, and why:

| miss | binaries | cause | next |
|---|--:|---|---|
| P01 `tls.Config` fields | 8 x 2 | the config never escapes `main`, so it lives on the stack: field writes are stack copies, not stores into a typed object. Real configs are passed to `tls.*` and escape (P03 reads them) | stack-allocated struct recovery |
| `ecdsa.(*PrivateKey).Sign` hash | 8 | Ghidra's signature for this method has only the receiver, so the decompiler shows no other argument | apply Go signatures from the API listing before decompiling |
| P03 `MinVersion` on ARM64 | 2 | the store's address is formed differently on ARM64 | extend the field-address walk |
| OAEP hash (candidates, not a miss) | 8 | SHA-224/SHA-256 share `sha256.Digest` | read the digest's `is224` initialisation |

## Decisions

- Ghidra is an optional scanner argument (`cbom-scan --ghidra`), not a requirement: the default
  path is unchanged and says `parametersNotAnalyzed` for each Go binary; a requested run that
  cannot happen is the coverage gap `parameterAnalysisFailed`.
- Parameters attach to the component of the same asset (by name; a curve or mode by value); a
  call found in application code also sets the component's usage to `called`, naming the call.
- Exact means one candidate; several candidates are reported as such, never narrowed by guess.
- Next: the three engine gaps above; then the same pipeline for C libraries (OpenSSL, mbed TLS,
  wolfSSL), whose rules would be generated from their headers rather than written by hand.
