# 0028 — Precision audit and a negative-control gate

Status: **approved** (2026-11-10; decisions 1a and 2a). v1 order: after reachability (0027), before
liboqs (0025).

## Why

Every v1 workstream so far measured recall on its own corpus and "0 wrong" on its parameters. No
gate stops a change from adding findings to a binary that has no cryptography, and the last
precision fixes (9b701cb: Go runtime AES instructions, Go magic, PEM header) were found by
accident. An inventory that lists crypto a binary does not contain is wrong in the way that
costs a reader the most trust.

## Baseline (measured 2026-11-10, scanner at a925601, nothing changed)

crypto-bench negatives, **public split only** (803 of 1,007; the 204 holdout inputs stay blind
until the gate's final measurement): `runner.py benchmark --tools cbom-scan --types negative
--splits public`, run `run_20261110_190852_neg-baseline`. 0 errors, 0 timeouts.

| | inputs | cause |
|---|--:|---|
| clean (nothing reported) | 775 | |
| expected finding (`md5_cache_key`: MD5 used as a cache key) | 8 | correct, not a false positive |
| `aes_encrypt_function_name_decoy`: AES (11), RSA (2, at -O0) | 11 | a program's own functions `aes_encrypt`, `rsa_sign_stub` matched by name alone (`api-symbol:`, `symbol-rule:`), rated high, no constant or import behind them |
| Rust `hello_world`: A5/2 | 1 | `symbol-rule` matched inside a Rust legacy mangling hash `h413cf9406508a52b` (`...a52b`) |
| Go 1.23 / 1.26 hello world, static SQLite: salsa20-family | 8 | real ChaCha constants: Go's runtime `internal/chacha8rand.block` (the runtime's random generator since Go 1.22) and SQLite's ChaCha20 randomness; the bench leaves the family unmapped, so it is not scored |

False-positive inputs: **12 of 795** non-MD5 negatives scored (1.5%); 20 with anything unexpected.

## Proposed work

1. **Name matching (the two bugs).**
   - Hash-like name parts are not words: a Rust legacy hash (`h` + 16 hex digits), and any part
     that is a long run of hex digits mixing letters and digits, are dropped before matching.
   - A name alone is weak evidence when the symbol is the program's own (defined, not imported,
     not a library's export): it is reported only when the same algorithm has corroborating
     evidence in the binary (its constants, an import, a library version string); otherwise it
     is listed as a coverage note (`nameOnlyCryptoSymbols`), not a component. Imports and a
     shared library's exports keep their current weight. **Decision 1** below.
2. **Runtime-internal crypto (salsa20-family).** **Decision 2** below.
3. **The gate.**
   - `scripts/negative_gate.py`: runs the scanner over every negative input (public + holdout)
     and fails on any component not in the input's ground truth; prints each with its evidence
     `method`. Run before each workstream's commit (the per-workstream checklist gains a line).
   - A pytest gate over a committed subset of small negatives (one per kind: native gcc/clang,
     Go, Rust, .NET, JVM, Python, decoys), so `pytest` alone catches a regression.
4. **Positive-side precision audit.** Negatives catch findings from nothing; they do not catch a
   wrong extra algorithm on a crypto binary. A deterministic stratified sample of crypto-bench
   positives (`--per-type 15 --splits public`, ~240 inputs over 16 types): every reported
   algorithm not in ground truth and not an `also_present` is listed with its evidence and
   classified (scanner false positive / ground-truth gap / true but out of scope); every scanner
   false positive is fixed at its cause or recorded here with why not. The bench's
   `must_not_report` decoys on positive inputs are counted the same way.
5. **Holdout.** Measured once, after the fixes: negatives holdout (204) through the gate.

Done means: 0 false-positive inputs on all 1,007 negatives (public and holdout), or each remaining
one named here with a reason; the positive sample's false positives classified with none left
unexplained; the gate in the test suite; numbers below; one commit.

## Decisions (user, 2026-11-10: 1a, 2a)

1. **Name-only evidence on a program's own function** (`aes_encrypt` defined in the binary, no
   AES constants, no crypto import). (a) not a component, listed as a coverage note
   *(recommended: a real static crypto library brings constants or version strings with it)*;
   (b) a component with confidence `low`; (c) unchanged.
2. **Crypto inside a language runtime** (Go's `chacha8rand`, in every Go 1.22+ binary; SQLite's
   ChaCha20 PRNG). (a) reported as a component attributed to the runtime / library, with usage
   `runtime-internal`, so the inventory is complete but an application's own choices stay
   separate *(recommended: the product is inventory, and it is true)*; (b) suppressed like the
   runtime's AES instructions (9b701cb); (c) unchanged.

## Results

### What was changed

| cause | fix | where |
|---|---|---|
| a Rust legacy mangling hash read as words (`h413cf9406508a52b` -> A5/2) | a name component that is a hash (`h` + 16 hex, or a 12+ hex run mixing digits and letters) is skipped | `native/symbol_rules.attribute_symbol_table` |
| a source file's name read as a function (`aes_encrypt_function_name_decoy.c`, the ELF FILE symbol, left after clang -O2 inlined the function) | FILE and SECTION symbols are not names; an identifier seen only before a source extension is not a token | `native/symbol_table.image_names`, `native/api_markers.symbol_tokens` |
| a program's own function named like crypto (`aes_encrypt`, `rsa_sign_stub`), nothing else for the algorithm (decision 1a) | one name, defined in a linked ELF/PE, not imported, exported or dynamic, no other evidence of the algorithm in the file: `finding_type = nameOnlySymbol`, out of the asset list, coverage note `nameOnlyCryptoSymbols` | `pipeline._mark_name_only` |
| Go runtime ChaCha8 (`internal/chacha8rand`) in every Go 1.22+ binary (decision 2a) | kept, `provided_by` the Go runtime, usage `runtime-provided` | `pipeline._go_runtime_provided` |
| SHA-256 / SHA-512 reported from the initial value alone in BLAKE2s, BLAKE3, BLAKE2b and Argon2 code (they share it, RFC 7693 2.6) -- found by the positive audit | the initial value is withdrawn (`sharedInitialValue`, coverage `sharedInitialValueOnly`) only when the file shows a hash that shares it (a BLAKE2/BLAKE3/Argon2 record, or the value's own symbol names BLAKE) and nothing else of that SHA-2 family | `pipeline._mark_shared_iv_only` |
| K256/K512 in CRYPTOGAMS x86-64 assembly (ring, OpenSSL, LibreSSL, BoringSSL) is stored with each 16-byte row written twice, so the table marker never matched it; a first, stricter version of the rule above therefore dropped real SHA-2 in ring | new marker `round_constants_rows_doubled` for both tables (measured layout: K256 rows 0,1,2,3,0,1,2,3,...; K512 0,1,0,1,2,3,...) | `x1/derivations.rows_doubled`, `x1/profiles` |

The gate: `scripts/negative_gate.py` (every negative input; fails on any component its ground
truth does not list; `runtime-provided` components listed apart) and
`tests/_internal/test_negative_controls.py` over 24 public negatives committed in
`tests/fixtures/negatives/` (provenance and sha256 in its README; holdout never copied).

### Negatives

| | inputs | unexpected component | errors | runtime-provided only |
|---|--:|--:|--:|--:|
| public, before (a925601) | 803 | 12 (+8 unmapped salsa20-family) | 0 | - |
| public, after | 803 | **2** | 0 | 6 (Go 1.23 / 1.26 hello world: ChaCha8) |
| holdout, measured once, after | 204 | **0** | 0 | 0 |

The 2 left: static SQLite (`libprog_sqlite`, stripped and unstripped). SQLite's
`sqlite3_randomness` is a ChaCha20 generator: the constants are real code, so this is true
presence the bench calls a negative. Attributing it to SQLite (as runtime-internal, decision 2a)
needs a SQLite library fingerprint the scanner does not have, and in the stripped build nothing
else ties the constants to SQLite. Left as a known item.

### Positive sample (precision audit)

`--per-type 15 --splits public` (240 inputs, 16 types; 6 PyInstaller / fat-jar / static
libcrypto inputs hit the bench's 180 s cap). Every algorithm reported but not in the ground
truth was read against its evidence. 60 inputs had one before the fixes:

| class | inputs | examples |
|---|--:|---|
| scanner false positive, fixed (shared SHA-2 initial value) | 7 | libblake3, Go x/crypto blake2 (4) and argon2, Rust blake2b+blake3 |
| real code, linked but not used by the program (inventory: correct) | ~20 | Go packages the linker keeps (SHA-512 family, AES), whole static libraries (libtomcrypt's Anubis/Khazad, mbedTLS LMS, libgcrypt, nettle, static OpenSSL / LibreSSL apps) |
| name or parameter form the bench does not match | ~20 | `RSA[key_bits=2048]` vs RSA, Curve25519 vs X25519, ChaCha20 + Poly1305 vs the AEAD, TLS on config files and containers |
| true, ground truth omits it | ~12 | a PKCS#12's certificate signed with SHA-256, an APK's bundled mbedTLS (SHA-224), ring's Ed25519 (SHA-512), ssh configs' host-key curves |
| ground-truth error | 1 | liblzma's real SHA-256 (round constants, `transform`, `SHA256_K`) listed as a `must_not_report` decoy |

No other scanner false positive was found in the sample. The bench numbers themselves are not
used as a target (its ground truth has the error above and lists use, not presence).

### Trade-offs, stated

- Decision 1a: a program's own genuine AES written without tables (bitsliced, AES-NI only) and
  named `aes_encrypt` becomes a coverage note, not an asset.
- The shared-initial-value rule keeps an initial value alone as SHA-2 when no BLAKE is in the
  file (an adversarial input hides SHA-512's round constants; it is still found).
- Not re-run after the last change (user, 2026-11-10: the audit numbers are not published):
  the positive sample. Re-checked instead: the 7 BLAKE inputs (clean), ring (SHA-256 and
  SHA-512 back, by the new marker), the adversarial SHA-512 (kept), and every negative.
