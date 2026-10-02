# Coverage leadership roadmap — out-find manual/LLM analysis, out-trust everything else

**Status:** proposed. **Written:** 2026-09-30. **Extends:**
[x1-knowledge-base-expansion.md](x1-knowledge-base-expansion.md) (its open Phases 5-6 become
W1 and W3/W5 here) and keeps every invariant of that plan: vendored snapshots only, licence
verified against the actual `LICENSE` file, derivation + known-answer test for constants,
generated files checked in, no runtime fetching.

## 1. Measured starting point (2026-09-30)

Forty inputs across every supported type were scanned by the scanner and, independently and
blind to it, by a manual analyst working the way an LLM does (strings, symbol tables, `javap`,
`dexdump`, constants, OIDs). The analyst's "certain" findings are the ground truth.

| Input type | Ground truth | Scanner at `0d2ae86` | Scanner after today's fixes |
|---|---|---|---|
| Native / PE / Go (21 binaries) | 709 certain algorithms | 282 (39.8%) | 290 (40.9%) |
| &nbsp;&nbsp;LibTomCrypt · Botan · Nettle · Go 1.15 | — | 29% · 30% · 18% · 21% | ≈ same |
| &nbsp;&nbsp;OpenSSL · BoringSSL · Go 1.23 | — | 49–58% | ≈ same |
| JVM jar, `--release 8` (16 call sites) | 16 | 9 | 14 |
| Android DEX (20 call sites) | 20 | 13, then 16 **+ 6 junk names** | 17, 0 junk |
| .NET assembly (14 methods) | 14 | 12, no parameters, no method names | same |
| PKCS #12 / JKS keystores | contents + weak protection | nothing | contents + default-password flag |
| nginx.conf | 3 suites, 3 protocols, 1 curve | nothing | nothing |
| Container image | final filesystem | a deleted cert reported, NSS dropped | exact final filesystem |

**What today's fixes changed** (committed separately): container layer merging from image
metadata; unblob probed once per scan and never run on already-understood formats; DEX
concatenation filtered to real JCA names; library symbols matched as whole names (no more
BoringSSL = BoringSSL + LibreSSL + AWS-LC); corrected SLH-DSA OIDs and an X25519MLKEM768
profile sourced from IANA instead of invented OIDs; `KeyAgreement`; SHA-2 round-constant
tables; documented-default keystore passwords. Net on the benchmark: +28 real findings,
−13 junk names, every false library attribution gone.

**Honest reading.** Today's work was mostly *precision*. Recall on native code barely moved,
because the reason a manual/LLM analysis "finds more" is not cleverness: it reads every
per-library symbol name (`register_cipher(&twofish_desc)`, `nettle_serpent_encrypt`,
`botan_mac_init`) and our knowledge base knows about 2 symbols per algorithm, mostly
OpenSSL's. That is a data problem with a data solution.

## 2. Why we lose findings, ranked by findings lost

1. **Thin per-library symbol vocabulary** — the analyst's evidence for most of the 419 native
   misses was a per-library symbol name (W0 will measure the exact share). 219 attributed
   symbols in total; zero for libgcrypt, Nettle, GnuTLS, NSS, Crypto++, CNG, CAPI,
   CommonCrypto, Security.framework.
2. **Variant granularity.** The analyst reports AES-CBC/CCM/CFB/CTR/ECB/GCM/KW/OCB/OFB/SIV/XTS
   where we report `aes`. A CBOM needs the mode (ECB and CBC-without-MAC are findings).
3. **Classifier gaps.** 288 of 333 OID-derived names and 13 of 20 scanned curves carry no
   quantum-risk verdict, so they are found but unexplained.
4. **Managed API surface.** Unmodeled: `SecureRandom`, `SecretKeySpec`, `KeyStore`,
   `TrustManagerFactory`, `javax.crypto.KEM`, Java 9+ `invokedynamic` string concatenation,
   key sizes (`initialize(1024)`, `RSA.Create(1024)`) and curves (`ECGenParameterSpec`,
   `ECCurve.NamedCurves`) — RSA-1024 and RSA-4096 look identical today. .NET findings carry
   no method location.
5. **Missing config parsers:** nginx, Apache httpd, HAProxy, `sshd_config`/`ssh_config`, SSH
   key files.
6. **Stripped-binary constants still missing:** BLAKE2 (its IV equals SHA-2's, so BLAKE2 is
   currently reported *as* SHA-2), RC2 PITABLE, SEED, Twofish, RIPEMD-160, SM3, Whirlpool,
   GOST, RFC 7919 ffdhe and the remaining MODP groups, Falcon.
7. **OS crypto APIs:** a CNG/CAPI binary yields "CNG used", not "RSA-2048 via BCrypt".
8. **Noise the other way:** ≈ 70 names per OpenSSL build come from its compiled-in OID table
   (`c2pnb163v1`, `rsa-md2`, …) and are reported like findings.

## 3. Strategy

**Out-find** a manual/LLM analysis by giving the deterministic pipeline the same breadth of
vocabulary the analyst uses — imported from authoritative, licence-clean sources, never typed
from memory. **Out-trust** every tool, LLM included, on what they cannot offer: every finding
carries its evidence, tier, confidence and source; results are reproducible byte-for-byte;
nothing is hallucinated because nothing is generated.

The benchmark from §1 becomes a standing gate: the scanner must beat the analyst baseline per
input type, and a workstream that grows the catalogue without moving the scorecard is reported
as such.

## 4. Workstreams, in order

Each has a measurable gate. Sizes: S ≤ 2 days, M ≤ 1 week, L > 1 week.

### W0 — Scorecard first (S)
Freeze the 40 inputs and both analysts' ground truth into `corpus/benchmark/` (inputs rebuilt
by script, ground truth as reviewed JSON). `scripts/scorecard.py` reports per input: recall vs
ground truth, junk names, false attributions, runtime. Runs in CI on the corpus job.
**Gate:** numbers above reproduced by the script.

### W1 — Native symbol harvest (L) — the biggest single lever
The open Phase 5 of the X1 plan, executed. Three views per library, labelled by agreement
(`confirmed` / `documented_not_observed` / `observed_undocumented`):
- **Upstream export manifests:** OpenSSL `libcrypto.num`/`libssl.num` per release tag
  (vendored, Apache-2.0); LibreSSL `Symbols.list` (ISC); libsodium exports (ISC); GnuTLS
  `libgnutls.map` (LGPL-2.1) and NSS `nss.def` (MPL-2.0) — see open question 1.
- **Debian `deb-symbols(5)` files** — symbol → first providing version, turning
  `capability_cutovers` into data.
- **Corpus harvest** (`scripts/harvest_symbols.py` exists) over every unstripped build.
Attribution by per-library naming rules (`nettle_<alg>_*`, `*_desc` in LibTomCrypt,
`botan_*`, `gcry_cipher_*` + algorithm-name strings, `mbedtls_<alg>_*`, `wc_<Alg>*`,
`PK11_*`/`CKM_*`), validated leave-one-library-out as in research dossier 0004.
**Gate:** native recall vs analyst-certain from 41% to ≥ 80% on unstripped builds, junk = 0.

### W2 — Classifier completion (M)
Every name the scanner can emit resolves to a verdict. Map OID-derived refs to base
algorithms (`ecdsa-with-sha256` → ECDSA + SHA-256, `aes-128-cbc` → AES-128 + CBC, `ecpublickey`
→ EC), and classify every scanned curve. Sources: CycloneDX `cryptography-defs` (vendored;
upstream `lastUpdated` 2026-02-24, nothing newer), NIST IR 8547 (transition and deprecation
dates, US-government public domain), SP 800-131A, CNSA 2.0.
**Gate:** 0 unclassified names on the benchmark, each verdict citing its source.

### W3 — Managed API completeness (M)
Import rather than type: BouncyCastle provider registrations (bc-java, **MIT**) and Conscrypt
(vendored, Apache-2.0) for JCA names and aliases; PQCA `sonar-cryptography` detection rules
(Apache-2.0) for Java/Python/Go API → algorithm; GitHub CodeQL's quantum/crypto models
(**MIT**) as the reference for which argument carries key size, curve or mode;
`dotnet/runtime` reference API (**MIT**) for every `System.Security.Cryptography` type
including concrete subclasses (`RSACng`, `AesManaged`, `RSACryptoServiceProvider`) and .NET
10's ML-KEM/ML-DSA/SLH-DSA.
Build: `SecureRandom`, `SecretKeySpec`, `KeyStore`, `TrustManagerFactory`/`KeyManagerFactory`,
`javax.crypto.KEM`; `invokedynamic makeConcatWithConstants` (recipe + constant arguments);
key-size and curve extraction; .NET method attribution; ternary merging in the JVM simulator.
**Gate:** Java fixture 16/16, DEX 20/20, .NET 14/14 with parameters.

### W4 — Configuration and protocol surfaces (M)
Parsers for nginx, Apache httpd, HAProxy, `sshd_config`/`ssh_config`, OpenSSH public/private
key files. Vocabulary from IANA TLS and SSH registries (public), `ssh-audit`'s algorithm
database (**MIT**) for SSH classification, Mozilla server-side TLS guidelines JSON
(**MPL-2.0**: vendored unmodified with its notice), and the vendored sonar-cryptography
cipher-suite decomposition for OpenSSL-style suite names.
**Gate:** the benchmark nginx.conf fully decomposed (RC4-MD5, DES-CBC3-SHA, TLS 1.0/1.1
flagged); an sshd_config fixture with `ssh-rsa`/`diffie-hellman-group1-sha1` flagged.

### W5 — Stripped-binary constants (M)
Per the X1 Tier 3 rule: normative spec + independent derivation + known-answer test, with
Project Wycheproof (Apache-2.0) and NIST ACVP vectors as the behavioural check.
`findcrypt-yara`'s rules (**BSD-3-Clause**, 126 rules) serve as a cross-check list, never as
imported data (much of it is malware-family-specific). Add BLAKE2 σ (which also stops BLAKE2
being reported as SHA-2), RC2 PITABLE, SEED SS0-SS3, Twofish q0/q1/MDS, RIPEMD-160, SM3,
Whirlpool, GOST pi tables, RFC 7919 ffdhe2048–8192, RFC 3526/2409 MODP groups, Falcon
q = 12289 tables, and the draft hybrid name `X25519Kyber768Draft00` (seen in Go 1.23).
Attach shared constants at primitive level (as `keccak-f1600` and the new
`sha256-compression` do).
**Gate:** stripped-build recall reported per library; no constant without a KAT.

### W6 — OS crypto APIs (M)
CNG algorithm-identifier strings and CAPI `CALG_*` identifiers from `windows-rs` (vendored,
**MIT**; `win32metadata` rejected: it disclaims re-licensing the SDK headers), matched as
UTF-16 literals and imports; Apple Security.framework `kSecAttrKeyType*`/`SecKeyAlgorithm`
constants (APSL-2.0) and CommonCrypto enums (vendored).
**Gate:** `certutil.exe` yields algorithm-level findings, not "CNG used".

### W7 — Precision hardening (S–M)
- OID-table-only names become a "compiled-in table" record, not a finding.
- Library versions from the PE `VERSIONINFO` resource (the principled replacement for the
  bare-number heuristic that happened to read "Nettle 3.10" and fabricated "Nettle 1.3").
- Keystores and certificates stop also emitting `unrecognizedFormat`.
- Go 1.15 pclntab (8 of 28 algorithms found today).

### W8 — What an LLM cannot do (L, after W1–W4)
- **Usage, not just presence:** reachability from application entry points to crypto
  (`native/xrefs.py` exists) — separates "linked" from "called".
- **Runtime confirmation** (M6) extended beyond Linux native.
- **Scale and determinism:** a 10,000-file image in minutes with identical output every run.
- **Optional LLM-assist lane (experiment, off by default):** only for call sites the
  deterministic pipeline flags unresolved, output marked as model-suggested and never merged
  into verified findings. Adopt only if the scorecard shows gain without precision loss.

## 5. Source register (licences read from the actual files, 2026-09-30)

| Source | Licence | Use |
|---|---|---|
| CycloneDX specification | Apache-2.0 | vendored — identity, families |
| OpenSSL objects.txt, *.num | Apache-2.0 | vendored — OIDs, symbols |
| IANA TLS / SSH registries | public (IANA terms) | vendored / to vendor |
| PQCA sonar-cryptography, cbomkit-theia | Apache-2.0 | import rules (W3, W4) |
| mandiant capa-rules | Apache-2.0 | vendored (partial) |
| std-curves | MIT | vendored |
| microsoft windows-rs | MIT | vendored; CALG/CNG ids (W6) |
| github/codeql | MIT | W3 reference models |
| bcgit/bc-java | MIT | W3 JCA names/aliases |
| dotnet/runtime | MIT | W3 .NET API |
| golang/go | BSD-3-Clause | Go API lists |
| open-quantum-safe liboqs / oqs-provider | MIT | PQC names, OIDs, code points |
| jtesta/ssh-audit | MIT | W4 SSH algorithm database |
| anchore/syft | Apache-2.0 | binary classifiers (version patterns) |
| C2SP/wycheproof | Apache-2.0 | W5 KATs |
| polymorf/findcrypt-yara | BSD-3-Clause | W5 cross-check only |
| mozilla/server-side-tls | MPL-2.0 | W4, unmodified file + notice |
| PQClean | per-scheme `LICENSE` | check each scheme at import |
| **Excluded:** intel/cve-bin-tool (GPL-3.0), TorgoTorgo/ghidra-findcrypt (GPL-3.0), semgrep-rules (Semgrep Rules License v1.0), Yara-Rules (GPL-2.0), signature-base (DRL 1.1) | | |
| **Unverified:** CROSSINGTUD CrySL rules, NIST ACVP-Server (LICENSE path not found) | | resolve before use |

## 6. Competitive claims

No competitor number is claimed here: the landscape dossier (commercial CBOM tools,
cbomkit-theia, FindCrypt, capa, academic identifiers such as Aligot, CryptoHunt and
"Where's Crypto?", and published LLM-for-binary evaluations) is **not yet written**. It is a
prerequisite for any external "better than X" statement, and the §1 scorecard is the only
basis for claims until then.

## 7. Sequencing

W0 → W1 → W2 → W3 → W4 → W5/W6 (parallel-safe) → W7 → W8. W1 first because it carries most
of the recall gap; W2 right after because every new finding W1 produces needs a verdict.
Each workstream starts with its short research note per `docs/research/README.md`.

## 8. Open questions for the owner

1. **Symbol lists from copyleft projects.** GnuTLS `.map` (LGPL-2.1) and NSS `.def`
   (MPL-2.0) are lists of names. Vendor them as unmodified data files with notices, or harvest
   only from our own corpus builds?
2. **Deleted container-layer content** is counted today, not reported. Should the CBOM carry
   a separate "present in image layers, deleted at runtime" section (it still ships)?
3. **LLM-assist lane (W8):** in scope as a gated experiment, or out of scope?

## 9. W1 progress log

Decisions taken at kickoff (2026-10-01): GnuTLS `.map` and NSS `.def` are **not** vendored —
their symbols are harvested from our own corpus builds of both libraries instead (open
question 1, conservative answer). Deleted container-layer content stays counted, not reported
(open question 2; outside W1).

- [x] **P1 — reference recall harness** (2026-10-01). `corpus/benchmark/native_reference.json`
  holds the blind manual inventory for the 18 corpus artifacts (the Windows DLLs of §1 are not
  reproducible from the corpus and are left out). `scripts/reference_recall.py` scores the
  scanner against its `certain` findings with one documented name normalization;
  `tests/scripts/test_reference_recall.py` pins that normalization and the file's shape.
  `scripts/scorecard.py` is unchanged: it stays a baseline diff, this is the labelled
  reference it deliberately did not invent.
  **Baseline: unstripped 192/497 = 38.6%, stripped 53/99 = 53.5%.** Gate for W1: unstripped
  ≥ 80% with no precision loss.
- [x] **P2 — symbol matching engine** (2026-10-01). `native/api_markers.py` no longer searches
  for each marker as a raw substring. `symbol_tokens()` reads every identifier in the binary
  once (removing PE `__imp_` thunks and leading underscores, and splitting Itanium-mangled C++
  names into their length-prefixed components), and `MarkerIndex` matches a marker against a
  name only as the whole name or as a run of whole underscore-delimited segments. That keeps
  `gnutls_hkdf_expand` → `hkdf_expand` and `_ZN5Botan6Sodium18crypto_hash_sha256…` →
  `crypto_hash_sha256`, and stops `C_Encrypt` inside `CBC_Encryption`, `aes_encrypt` inside
  `vpaes_encrypt` and `tls_init` inside `gnutls_init`. Cost no longer grows with the
  vocabulary: 1.17 s → 0.27 s on the 21 MiB Botan archive (a first version that materialised
  every segment run took 5 s and 180 MiB; markers are now indexed by first segment).
  **Reference recall: unstripped 191/497 = 38.4% (−1: `nettle_rsa_generate_keypair` no longer
  passes for `rsa_generate_key`, recovered by the P4 Nettle rule), stripped 53/99 unchanged.**
  Test fixtures that glued symbols to text (`b"padding" + b"RSA_generate_key_ex" + …`) were
  made NUL-delimited like a real string table. Environment note: drive C ran out of space
  mid-phase; test temp now goes to the gitignored `corpus/w1.tmp/`.
- [x] **P3 — harvest becomes compiled data** (2026-10-01). `scripts/harvest_symbols.py --write`
  turns the existing (report-only) attribution rules into `x1/symbols_generated.py`:
  every unstripped `.a` plus the `.dynsym` exports of each corpus `.so` (read with `lief`,
  covering GnuTLS and NSS without vendoring their copyleft symbol lists), C++ names reduced
  to their Itanium components, and OpenSSL's documented-but-unobserved exports. Rules added
  on top of dossier 0004's: an extended algorithm vocabulary (Twofish, Serpent, KASUMI,
  Salsa20/XChaCha20, SipHash, Tiger, SM2/SM3, Streebog, CMAC/GMAC/KMAC, OCB/EAX/SIV/XTS,
  HPKE, XMSS/LMS, …) mapped to canonical names; the cipher mode composed in when it follows
  the cipher past key sizes and `ede3`/`crypt` (`EVP_des_ede3_cbc` → `3des-cbc`,
  `mbedtls_aes_crypt_xts` → `aes-xts`); SHA-512/224 and /256 kept distinct; words that are
  also English or register names (`safer`, `eax`, `srp`, `tiger`, …) attributed only beside
  an operation word. **Bare algorithm names (`MD5`, `SHA_256`, `Twofish`) are excluded**: the
  scanner matches identifiers anywhere in a file, and a bare name also occurs in help text and
  name tables that prove nothing — measured, they were worth ~19 reference hits, which are
  given up deliberately. `scripts/compile_x1.py` merges the table beneath the profiles
  (profile claims win; profile-ambiguous symbols stay excluded); `harvest_symbols.py --check`
  joins the `generated` gate (skips without a corpus). 3,913 harvested markers over 144
  algorithms (771 `confirmed` by OpenSSL's manifest and the corpus); `SYMBOL_ATTRIBUTION` 214
  → 3,948 entries.
  **Reference recall: unstripped 378/497 = 76.1% (from 38.4%), stripped 73/99 = 73.7%
  (from 53.5%).** Precision check: zero harvested hits on notepad, cmd, certutil, bash, ls,
  python312.dll, git and gofmt; libcurl gains `aes` from cipher-suite name tables it really
  carries. Full suite: 2,077 passed, coverage 90.66% (rerun once drive C was freed).
- [x] **P4 — per-library rules for the remaining misses** (2026-10-01). Each fix targets a
  measured cause, not an artifact:
  - *scheme over base algorithm*: `rsa` + `oaep`/`pss` → `rsa-oaep`/`rsa-pss` (missed in
    seven libraries); *constructions over their primitives*: `HMAC_DRBG` → DRBG, `aes_cmac` →
    CMAC (KDFs, MACs, HPKE, ECIES);
  - *library spellings*: LibTomCrypt `omac`/`rmd160`/`kseed`/`f9`/`des3`, mbedTLS `dhm`,
    libsodium `hmacsha256`/`scryptsalsa208`, OpenSSL `kbkdf`/`sshkdf`/`sskdf`/`x963kdf`/
    `pkcs12_key_gen`, TLS `prf` (only beside a TLS token), OCB/SIV modes, BLAKE2b/2s variants;
  - *context-resolved*: `ecc` + sign/verify → ECDSA, + shared/secret → ECDH; wolfSSL's
    documented digitless SHA-1 API (`wc_InitSha`) — library-scoped, never applied elsewhere;
  - *namespace-qualified C++ markers*: `Botan::Twofish` is evidence where a bare `Twofish`
    is not, so mangled names now also contribute `Outer::Inner` pairs (scanner and harvest
    use the same function, so they cannot drift);
  - *Go*: the go1.2–go1.15 `pclntab` format is now read (no name-table offset; `_func`
    offsets relative to the table start; accepted only when every name reads as a name);
    `vendor/` paths with no module prefix are normalised (the standard library's own vendored
    x/crypto — HKDF, Poly1305, ChaCha20-Poly1305 — was invisible); a small exact-name
    function table names what packages cannot (`crypto/rsa.EncryptOAEP`,
    `crypto/sha256.New224`, `crypto/tls.prf12`, `chacha20poly1305.NewX`).
  Defects found and fixed along the way: wolfSSL's `DoHandShakeMsgType` attributed to SHAKE
  (camelCase `HandShake`; SHAKE now needs its output length or SHA-3 context); my own
  bare-SHA rule firing on `wc_Sha256FinalRaw` (the shared tokenizer keeps `256FinalRaw`
  whole, so W1 attribution now marks the digit→letter boundary on its own copy); two Go
  package entries duplicated over existing ones (lint caught it; originals kept).
  Reference-recall normalization gained only true spelling equivalences (`KBKDF
  (SP800-108)` = kbkdf, `LMS/HSS` = lms, …) and the rule that a cipher in a mode proves the
  mode; a family is never aliased to a member (`gost` ≠ GOST 28147-89).
  **Reference recall: unstripped 481/497 = 96.8% (gate ≥ 80% met), stripped 75/99 = 75.8%.**
  Per library, unstripped: OpenSSL, wolfSSL, libsodium, LibTomCrypt 100%; BoringSSL 96%;
  Botan 95%; Go 1.15 / 1.23 93%; mbedTLS 93%; GnuTLS 88%; NSS 67% (1 miss of 3).
  Precision: zero harvested hits on notepad, cmd, certutil, shell32, bash, python312.dll,
  git, libstdc++ and both `gofmt` builds. Full suite 2,123 passed, coverage 90.67%.
- [x] **P5 — validation** (2026-10-01). `scripts/validate_harvest.py` holds each library out
  of the harvest (its symbols, and for OpenSSL its manifest), rebuilds attribution from the
  rest plus the rules, and re-measures that library:

  | Library (unstripped) | Full table | Held out |
  |---|---|---|
  | BoringSSL | 96.4% | 78.2% |
  | Botan | 94.7% | 40.0% |
  | GnuTLS | 87.5% | 50.0% |
  | libsodium | 100% | 94.7% |
  | LibTomCrypt | 100% | 37.9% |
  | mbedTLS | 92.9% | 59.5% |
  | NSS | 66.7% | 0% (3 items) |
  | OpenSSL | 100% | 76.3% |
  | wolfSSL | 100% | 46.4% |
  | **All** | **426/438 = 97.3%** | **242/438 = 55.3%** |

  **What this means.** On a library the corpus contains, native recall is ~97%. On one it
  has never seen, ~55% — still well above the 38.6% starting point, but most of the
  headline gain is library-specific vocabulary, and it is reported as such rather than as
  general capability. The cause is structural: the attribution *rules* would handle an
  unseen library's names (they resolve `twofish_ecb_encrypt` or `nettle_serpent_encrypt`
  wherever they appear), but the scanner only matches names that were *harvested*.

### W1 outcome and the follow-up it points to

Gate met: unstripped reference recall 38.6% → **96.8%** (stripped 53.5% → 75.8%), with no
precision loss on non-crypto binaries and the suite green. Two levers remain, in order:

1. **W1b — apply the rules at scan time to real symbol-table entries.** *Done 2026-10-01 —
   held-out recall 55.3% → 97.7%; see [w1b-general-attribution.md](w1b-general-attribution.md).* Move
   `registry_ref_of` from the harvest script into the package and run it over the target's
   own `.symtab`/`.dynsym`/PE exports/Mach-O symbols (never over raw strings, which is what
   keeps precision). This closes most of the held-out gap above for any unstripped library,
   including ones we have never built. Gate: held-out recall ≥ 80% with zero hits on the
   non-crypto precision set.
2. **Corpus breadth.** Every library and version added to `corpus/` raises the
   seen-library number directly: Nettle/hogweed, libgcrypt, LibreSSL, AWS-LC and Crypto++
   are the obvious next builds (their profiles already exist from the earlier fix set).

Stripped builds (75.8%) are a constants problem, not a symbols problem: they are W5's job
(BLAKE2 σ, RC2, SEED, SM3, Whirlpool, FFDHE groups), and the misses listed by
`scripts/reference_recall.py --misses` are its worklist.

### W5 progress (2026-10-02)

First slice landed: `scripts/generate_primitive_tables.py` parses RC2, SEED, ARIA, Camellia,
GOST R 34.11-94 / 34.12 / 34.11-2012, BLAKE2 and SM3 constants out of vendored RFC text
(`vendor/ietf-cipher-specs/`), derives Whirlpool, requires every emitted layout to occur in a
corpus build, and gates behaviour with KATs (`tests/_internal/x1/test_primitive_tables.py`).
Stripped reference recall 88/99 -> 95/99, unstripped 483/497 -> 487/497, 0 scorecard
identities lost. A lone BLAKE2-style IV no longer reports SHA-2. See dossier
[0007](../research/0007-primitive-constant-tables.md) for what was not done.

### W3 progress (2026-10-02)

Parameter extraction landed for JVM, DEX and .NET (dossier
[0008](../research/0008-managed-crypto-parameters.md)): key size, curve, mode, padding and hash
reach the evidence and the CBOM (`RSA-1024` and `RSA-4096` are different components).
`SecureRandom`, `KeyStore`, `TrustManagerFactory`/`KeyManagerFactory`, `javax.crypto.KEM`,
`SecretKeySpec`, `invokedynamic` string recipes, forward-branch stack merging and .NET method
attribution are in. The 16/16, 20/20, 14/14 gate refers to a benchmark that is not in the
repository; the equivalent gate on the checked-in fixtures is in the dossier.

### W4 progress (2026-10-02)

nginx, Apache httpd (`mod_ssl`), HAProxy and `sshd_config`/`ssh_config` parsers landed (dossier
[0009](../research/0009-server-config-surfaces.md)). Gate: the benchmark nginx.conf is fully
decomposed (`RC4-MD5` now resolves -- OpenSSL's own headers fill the 97 names the sonar table left
blank), TLS 1.0 / 1.1, RC4-MD5, DES-CBC3-SHA and a 1024-bit dhparam are flagged with their sources;
an sshd_config fixture flags `ssh-rsa`, `diffie-hellman-group1-sha1`, `3des-cbc`, `hmac-md5` and
`hmac-sha1-96`. Not done: OpenSSH key files, client-side (`proxy_ssl_*`, `SSLProxy*`) settings.
