# 0020 — C call-site parameters, OpenSSL first: rules from headers, the same Ghidra engine

**Written:** 2026-10-29. **For:** the optional `--ghidra` pass (`params/`), widened from Go
(dossier 0019) to native C binaries that call OpenSSL's libcrypto / libssl (workstream W1 of
`docs/plans/call-site-parameters-other-languages.md`). Inventory facts only: which key size,
curve, hash, padding, mode, KDF cost and TLS versions / groups / suites each OpenSSL call is
given. No ranking is built on them.

## Why

Most Linux client binaries call OpenSSL through the PLT: the function names survive stripping
(they are imports), so *which* API is called is known exactly; *with what* is in the arguments.
The static scan already says "RSA is here"; this pass says "RSA-1024 keygen in `make_key`,
PKCS#1 v1.5 padding, TLS 1.0 allowed".

## Prior art

| Work | What it does | Numbers published | Licence / use here |
|---|---|---|---|
| **CodeQL** experimental quantum models, `cpp/ql/lib/experimental/quantum/OpenSSL/` (GitHub, commit `18b48aa`, 2025-26) | OpenSSL algorithm instances (EVP getters, NIDs, names), algorithm value consumers (`EVP_*_fetch`, `EVP_get_*byname`, `EVP_PKEY_CTX_new_id`, `EC_KEY_new_by_curve_name`, `EVP_PKEY_CTX_ctrl*`), operations (cipher, digest, signature, keygen), `EVP_PKEY_CTX` initialisers (`set_rsa_keygen_bits`, `set_rsa_padding`, `set_rsa_oaep_md`, `set_rsa_pss_saltlen`, `set_signature_md`, `set_ec_paramgen_curve_nid`, `set_dsa_paramgen_bits` ...) | none (experimental) | MIT. Source code only (needs a build database). Used as a **checklist** of APIs: every API it models is in our rule set or listed as a gap below. No code taken. |
| **CryptoREX** (Zhang et al., RAID 2019) | IoT firmware *binaries*: lifts to IR, taint from 165 crypto APIs, checks CryptoLint-style misuse (constant keys/IVs, ECB) | 521 firmware images, 679 misuses, 24.2% of images with one | Research artefact (`zhanglikernel/CRYPTOREX`); misuse, not parameters. Shows API-name-based binary analysis works at scale. Not used. |
| **cbomkit-theia** (PQCA) | Container / file-system images: certificates, keys, `openssl.cnf`, java.security | — | Apache-2.0; no call sites. Already a crypto-bench adapter. Not used. |
| **PQCA sonar-cryptography** | Java, Python, Go source rules | — | Apache-2.0; **no C rules**. Not applicable. |
| Näther & Hirsch, *Hidden Ciphers and Where to Find Them* (arXiv 2608.04857, ICICS 2026) | Static scanner over source, config, dependencies, crypto files; CBOM-oriented output | F1 0.75 asset discovery (synthetic), 91% weakness annotation | Paper CC BY 4.0, no tool released. Source, not binaries. |
| This repo, `crypto-bench/studies/params` (2026-10-28) | Ghidra 12.2 `ParamCalls.java` vs Joern on the bench's native samples (OpenSSL 1.1.1w/3.5.0, mbedTLS, wolfSSL, LibTomCrypt, Nettle, LibreSSL) | Ghidra: 96% of expected constants found unstripped, 87% stripped -O2 | Ours. The engine of 0019 descends from it; this dossier reuses its samples. |

No prior work maps OpenSSL calls in *binaries* to CBOM parameters with a measured accuracy.

## Inputs, provenance and licences (read from the files)

- **OpenSSL headers**, `vendor/openssl-api-headers/2026-10-29/` (`scripts/vendor_fetch.py`):
  `obj_mac.h evp.h rsa.h ec.h dh.h dsa.h kdf.h tls1.h ssl.h` at tag `OpenSSL_1_1_1w` (OpenSSL +
  SSLeay dual licence, `1.1.1w/LICENSE`) and `ssl.h.in` + the same at `openssl-3.5.0`
  (Apache-2.0, `3.5.0/LICENSE.txt`). Only numbers and names are derived (NIDs, `EVP_PKEY_*`,
  ctrl codes, padding, TLS versions): facts about the API, kept with their origin.
- **QuantShield knowledge base**, `vendor/qs-knowledge-base/2026-10-29/`: the user's own
  source-scanner KB (private repository `QuantShield-Code-Scanner`, commit `cd86e31`), read with
  `git show <commit>:<path>` so the snapshot is pinned. Internal; its header-derived rows inherit
  the library licences above. Two files are vendored, the ones W1 reads: the OpenSSL API spec
  (its `decision_point` rows are the API-coverage denominator and the unclassified-call list;
  every row is the caller list's input) and `tls_groups.csv` (group-name aliases). Its other
  tables (argument positions for IVs, salts, KDF costs) mix rows from GPL/LGPL libraries and
  are left for the workstream that needs them, after a per-library licence check. Its constants
  CSVs give names only; numbers come from the headers. Its Joern parts are not used.
- **Already vendored and reused:** OpenSSL cipher-suite names via `x1/ciphersuites_generated.py`
  (sonar-cryptography + `openssl-ssl-headers`, Apache-2.0) through
  `artifact_config/tls_policy.parse_cipher_list`.

## What the binary contains: macros are not calls

Counted in the vendored headers: 148 `EVP_PKEY_CTX_set*` / `SSL_CTX_set*` / `SSL_set*` macros
in 1.1.1w, 84 in 3.5.0. In 1.1.1w `EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits)` is
`RSA_pkey_ctx_ctrl(ctx, EVP_PKEY_OP_KEYGEN, EVP_PKEY_CTRL_RSA_KEYGEN_BITS, bits, NULL)`;
`EVP_PKEY_CTX_set_ec_paramgen_curve_nid` is `EVP_PKEY_CTX_ctrl(ctx, EVP_PKEY_EC, ..., nid, NULL)`;
in both releases `SSL_CTX_set_min_proto_version` is `SSL_CTX_ctrl(ctx, 123, version, NULL)`. A
binary only ever shows the expansion. So the generator reads each parameter API's definition per
release: a prototype becomes a rule on the name; a macro becomes a rule on the function it
expands to, with a **`when` condition** on the constant arguments (the ctrl code, key type and
operation) and the parameter at the position the macro's argument lands in.

## Design (additive to the Go engine)

- Rules: `params/c_rules_openssl.toml` (generated by `scripts/generate_c_param_rules.py --check`
  from the headers) + `params/c_rules.toml` (hand-written: `EVP_PKEY_Q_keygen`'s variadic
  arguments, `EVP_CIPHER_CTX_ctrl` AEAD lengths, ...). Numbers in hand-written rules are written
  as header constant names (`const = "EVP_CTRL_AEAD_SET_IVLEN"`) and resolved from the generated
  table at load; a name whose value differs between releases is refused by the generator.
- Schema: `when` conditions (int, string or header constant) on a rule; field `algorithm` for an
  argument that names the algorithm (`EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL)`); decoders
  `openssl_nid_curve`, `openssl_nid`, `openssl_pkey_id`, `openssl_rsa_padding`,
  `openssl_tls_version`, `openssl_cipher_list`, `openssl_groups_list`, `openssl_name`,
  `algorithm_func` (an `EVP_CIPHER*` from `EVP_aes_256_gcm()` names the algorithm).
- Engine: `CryptoFacts.java` gains a caller mode `@callers-of-file:<path>`: decompile only
  functions that call one of the listed API names (the C API list is long; a file avoids the
  Windows `.bat` argument mangling of regexes). The Go mode is unchanged.
- Pipeline: a native (non-Go) binary whose symbols name any C rule's API gets the pass;
  without `--ghidra` it carries `parametersNotAnalyzed`, as Go binaries do.
- Values never invented: a cipher string with keywords (`HIGH:!aNULL`) is reported verbatim,
  not expanded; an argument with several candidate values is candidates, not exact.

## Results (2026-10-29)

### 1. API coverage (`scripts/param_api_coverage.py`, asserted by the test suite)

The KB lists 95 OpenSSL decision points (accessors excluded). Before: 0 with a rule. After:
**89 / 95 (94%)**, 0 missing; the 6 others are explained, not gaps: `SSL_new`,
`EVP_MAC_CTX_new`, `EVP_KDF_CTX_new`, `HMAC_CTX_new` take an object made elsewhere (its
algorithm is read where it is made), and `SSL_CTX_set_verify` / `SSL_set_verify` set a
peer-verification mode, not a cryptographic parameter. 302 rules: 169 getters
(`EVP_aes_256_gcm`, `EVP_sha256`, ...), 129 generated parameter rules (24 of them on a 1.1.1w or
3.5.0 macro's expansion, with `when` conditions), 4 hand-written (`EVP_CIPHER_CTX_ctrl` AEAD
lengths and key length). Every rule's function and argument positions are checked against the
headers by the test suite.

### 2. Accuracy on ground truth (`crypto-bench/studies/cparams`)

8 programs (key generation, ciphers/digests, RSA padding, KDF/MAC, TLS, OpenSSL 3 fetch-by-name,
run-time values, a value through a helper's parameter) x OpenSSL 1.1.1w / 3.5.0 x x86-64 gcc
-O0 / -O2 / -O2 stripped and aarch64 clang -O2 = 60 dynamically linked binaries, through the
scanner's own path (`run_ghidra` + `@callers-of-file`, `build_report(..., "c")`):

| | expectations | exact | candidates | wrong | missed |
|---|--:|--:|--:|--:|--:|
| all | 364 | **364 (100%)** | 0 | **0** | 0 |

Identical for both releases and all four targets; spurious values (anything reported that the
truth does not list): **0**. Run-time values (c07): 32/32 correct -- the call found, no value
invented. A value through a helper (c08): both callers' values as candidates `[2048, 3072]`.
Ghidra 8-11 s per binary, 9 min for all 60.

Two engine fixes the corpus forced, both general: (a) a C `int` arrives in a 64-bit register
without a prototype, so `-1` reads as `0xffffffff` -- conditions and signed decoders compare as
32-bit C ints (`as_c_int`); without it 1.1.1w's `set_rsa_padding` (passes -1) was missed and a
PSS salt length of -1 would have been reported as 4294967295; (b) a wrapper compiled to one
jump (`return EC_KEY_new_by_curve_name(nid)` at -O2) is a Ghidra thunk of the API, so its
callers are now selected too (was 4 misses on -O2).

### 3. Real programs (no truth; `real.py`)

17 OpenSSL-linked programs from Ubuntu 24.04 (OpenSSH 9.6p1 `ssh`/`sshd`/`ssh-keygen`/
`ssh-keyscan`, nginx, HAProxy 2.8, wget, curl 8.5 `libcurl`, `openssl` 3.0.13, rsync, libssh,
libssh2, libgit2, `ab`, `sudo_logsrvd`, `sha256sum`, `systemd-cryptenroll`): all 17 ran, 10-112
s each. 541 call sites; of the 523 arguments a rule reads, a value was recovered for 255 (49%).

- (a) Unclassified decision points: before the fix below, 1,000+ entries dominated by
  `EVP_DigestUpdate` and generic `SSL_CTX_ctrl` codes (session cache, SNI, mode); after it,
  only the 6 explained APIs above (39 x `SSL_CTX_set_verify`, 18 x `SSL_new`, ...). Fix: an
  unclassified call is a KB *decision point* no rule reads; the dispatchers' decision-point
  macros all have rules, so their other codes are plumbing.
- (b) Unread arguments, top: `EVP_CipherInit`/`EVP_EncryptInit_ex`/`EVP_DecryptInit_ex`
  algorithm (OpenSSH and libssh take the `EVP_CIPHER*` from a cipher table at run time),
  `EC_KEY_new_by_curve_name` curve (a NID chosen from the key type), `SSL_CTX_set_cipher_list`
  (the string comes from configuration). These are run-time values or values loaded from
  struct fields / tables -- the engine does not follow memory loads through data structures;
  that is the next engine limit, shared with Go (dossier 0019), not a rule gap.
- Found by plausibility review of every distinct value: lengths of **0** (`EVP_MAC_init(ctx,
  NULL, 0, params)`, a tag length 0) were being reported as sizes. C sizes now decode with
  `c_size` (positive only); 0 sizes after: none.

### What is not covered, and why

- Statically linked or stripped-static OpenSSL: no import names; recorded as not analysed
  (`parametersNotAnalyzed`, "defines the C crypto API but imports none of it"). Workstream W7.
- `EVP_PKEY_CTX_ctrl_str(ctx, "rsa_keygen_bits", "2048")` and `OSSL_PARAM` arrays: parameters
  passed as strings / parameter arrays, not read yet.
- `SSL_CTX_set_options` protocol masks (`SSL_OP_NO_TLSv1`): a bit mask, not a version; no field.
- The user's testbed (`Binary_Scan_Testbed\bin`, 240 binaries) is all Go: nothing for the C
  pass there; real programs were taken from WSL instead.
- The KB was vendored only for what W1 reads (OpenSSL spec, `tls_groups.csv`): rows derived from
  GPL/LGPL library headers (wolfSSL, GnuTLS, libgcrypt, Nettle, the kernel) stay out of the
  tree; W3 decides per library, with its licence, in its own dossier.
