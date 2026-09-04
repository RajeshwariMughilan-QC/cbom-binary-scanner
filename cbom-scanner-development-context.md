# CBOM Binary Scanner — Context Handoff for Development

**Purpose:** this document carries the *reasoning* behind the architecture, not the
architecture itself. It exists so a coding agent picking up this work does not
re-litigate settled decisions, re-derive known ceilings, or repeat mistakes that were
already made and corrected during design.

**Read alongside:**
- `cbom-binary-scanner-architecture.md` — the proposed architecture (what to build)
- `qdrishti_binary_scanner_architecture.md` — referenced here, but not present in this
  workspace as of this writing. The equivalent requirements were instead captured by a
  direct code audit of QDrishti's real `qdrishti/scanner/binary_scan/` module — see
  `docs/decisions/0002-requirements-audit-of-qdrishti.md`.
- `binary_scanner_architecture_comparison.md` — same status: not present; superseded by
  the direct audit above.
- `m6-dynamic-module-spec.md` / `m6-dynamic-module-explained.md` — dynamic module (also
  not present in this workspace; M6 is v2/later scope regardless, see §17 below)

**Status of this project:** QDrishti has a **working, tested static binary scanner**
(~3,660 lines, 12 modules, 61 passing tests — confirmed by direct audit). This package is a
**standalone, greenfield reimplementation** of the architecture below, informed by but not
extending or importing QDrishti's code. It will be integrated back as a separate module only
after being built, tested, and documented independently. Treat effort estimates in the
architecture doc as unvalidated.

---

## 1. What this product is, in one page

**Goal:** produce a Cryptography Bill of Materials (CBOM) from compiled artifacts, to
support post-quantum cryptography (PQC) migration.

**The binary scanner is one module among several** in a larger CBOM platform (others:
network scanner, keystore scanner, source scanner). It must produce evidence in a shape
that merges cleanly with those other sources.

**What matters most, and why it changes priorities:**

Quantum computers completely break **RSA, Diffie-Hellman, DSA, ECDSA, ECDH** (Shor's
algorithm). They only weaken **AES and SHA-2/3** (Grover's algorithm — fixed by doubling
key size).

Therefore **asymmetric cryptography is the priority target**, not symmetric. This inverts
the priorities of every existing crypto-detection tool, all of which were built for
malware triage where symmetric ciphers dominate. This single fact should drive
prioritisation decisions throughout.

**Output format:** CycloneDX (OWASP/Ecma standard). Version 1.7 is current; 1.6 is still
widely consumed. 1.7 **deprecated and restructured** several 1.6 crypto fields — so keep
the internal schema version-independent and put a thin replaceable adapter at the output
boundary.

---

## 2. Non-negotiable principles

These four are architectural invariants. Violating any of them produces a tool that is
actively misleading rather than merely incomplete.

### 2.1 The honesty contract

**Never let an unrecognized or unanalyzable input read as "no crypto found."**

QDrishti already implements this well (`unrecognizedFormat`, `nativeUsageNotAnalyzed`,
`isoLibMissing`, `rpmLibMissing`, `debZstdUnsupported`, `goBuildInfoStripped`, and roughly
twenty more — the full enumeration is in the requirements-audit ADR). Preserve this
property in the new schema. Every new capability must emit a coverage flag when it cannot
complete.

**Known live violation to fix:** `resolver.py`'s 4,000-call cap truncates silently with
only a log line. No coverage flag reaches the CBOM. A large fat jar can lose real
findings with no visible signal. Confirmed by audit at `resolver.py:307-317`. Since this
package doesn't extend `resolver.py`, the fix here is: never build an equivalent cap
without a coverage flag attached from the start.

### 2.2 Dynamic proves presence, never absence

- `invoked: observed` → **promote** to highest confidence
- `invoked: unobserved` → **annotation only, never downgrades a static finding**

Reason: crypto behind a feature flag, an error handler, an admin endpoint, or a monthly
certificate renewal did not run and was not seen. Treating non-observation as refutation
causes a customer to exclude a genuinely quantum-vulnerable asset from their migration
plan.

Every dynamic result must carry a coverage record (entry points run, duration, workload,
function-touch fraction) so "unobserved" is interpretable rather than a shrug.

### 2.3 Refuse to over-specify

If evidence supports only "SPN-like block cipher, 128-bit block," emit exactly that.

**A CBOM asserting AES where the code contains ARIA is worse than one asserting
nothing.** The first causes someone to mark a system as safe. The second causes someone
to look closer. This must be schema-enforced, not left to convention.

### 2.4 No duplicate work between static and dynamic

If static analysis already answers a question, dynamic does not touch it. Dynamic has
exactly six exclusive capabilities (§7.2). Everything else is duplicated effort.

---

## 3. Measured facts and ceilings — do not invent numbers

These are from published research and were verified during design. A coding agent should
use these rather than estimating, and should not claim better without measurement.

| Fact | Source / context |
|---|---|
| Behavioural emulation (N6-class): **~83% Recall@1 clean, ~55% under OLLVM obfuscation** | BinCrypto, OOPSLA 2025. ACM artifact-badged, reproducible. This is state of the art, not a shortfall to engineer away. |
| Constant scanning: **20/48 algorithms matched at -O0 and -O3; 1/48 with XOR-obfuscated constants restored at runtime** | signsrch measured in CREBench, 2026 |
| LLM/ML algorithm identification: **best model 64.0/100 vs. human expert 92.19** | CREBench 2026 |
| **Prototype bias**: models collapse ARIA/Square/MAGENTA → AES, DESX/SC2000 → DES | CREBench 2026 — this is why N7 can never be authoritative |
| angr and S2E **timed out after one hour on every case** | CREBench 2026 — budget scheduler is mandatory, not optional |
| Where's Crypto? (DFG isomorphism): ARM32-only, IDA-bound, **~40 min on `libcrypto.so.1.1`**, effectively dormant | USENIX Security 2021 |
| Where's Crypto? failure modes: RC2/Red Pike evade Feistel signature (use ADD not XOR); SHA-512 exceeds graph budget at >1M vertices; Twofish exceeds signature depth; AES key schedule misreads as Feistel; **CAST/ARIA/SM4 misidentified as AES** | Same paper — encode these as explicit guards |
| CryptoHunt (dynamic trace): **5–6x slowdown, ~30 min offline to find AES in OpenSSL** | S&P 2017 — why full trace analysis was cut |
| jTrans 52.6% / Hermes 30.9% Recall@1 on crypto identification | Measured in BinCrypto's comparison |

**Caveat worth carrying:** jTrans and Hermes were trained on datasets containing OpenSSL,
then tested against OpenSSL-derived targets — i.e. the comparison likely *favoured* them
and they still lost. Do not read their numbers as a fair-fight floor.

---

## 4. What is genuinely impossible (do not attempt)

Static analysis, ours or anyone's, cannot reach these. Detect and label the boundary
rather than guessing.

| Case | Why | Correct response |
|---|---|---|
| **VM-based protectors** (Themida, VMProtect, Denuvo) | Program converted to a custom randomly-generated instruction set interpreted at runtime | Detect, emit `analysis-blocked: protected`, stop. Do **not** run tiers against it and emit low-confidence results. |
| **Runtime-generated code** (JIT, `Reflection.Emit`, runtime-decrypted, downloaded) | The bytes do not exist in the file | Flag; only dynamic can reach |
| **Remote crypto** (HSM, TPM, cloud KMS) | The operation happens outside the binary | Detect the call, do not claim to characterise the operation |
| **Firmware emulation** | Unsolved research problem in its own right | Do not promise dynamic coverage for firmware |
| **Java/Android string encryption** | No mature deobfuscator (unlike .NET, where `de4dot` genuinely reverses ~20 obfuscators) | Flag as `suspected-string-encryption`; seed for dynamic |

---

## 5. Decisions made, with rationale

Do not re-open these without new information.

| Decision | Rationale |
|---|---|
| **M2/M3/M4/M5 run in parallel on the same artifact, not as routing alternatives** | One APK legitimately produces DEX evidence + bundled `.so` evidence + certificate evidence + library-version evidence simultaneously. Most tools pick one lane and miss the rest. |
| **Do NOT build a crypto algorithm registry** | CycloneDX ships a Cryptography Registry (v1.7, Oct 2025) with canonical names, families, synonym resolution, and a standardised curve list sourced from `J08nY/std-curves`. Building a parallel one wastes effort *and* makes output less interoperable. Consume it; add only the **detection profile** layer on top. |
| **Build detection profiles, not a registry** | Standards answer "what is this called and what are its parameters." Nobody has published "what byte patterns/symbols/code shapes appear in a compiled binary when this algorithm is present." That mapping is the actual contribution. |
| **Constants stored algebraically (`2^255 - 19`), never as hand-typed bytes** | Big integers have many in-memory layouts (limb width, endianness, Montgomery form, reduced radix). Hand-typed single-variant tables — which is what `native_presence.py` does today — catch roughly half of real implementations. A materializer generates all variants from the mathematical definition. |
| **LLVM IR is NOT the internal lifted representation for native analysis** | Lifting fidelity is an additive failure mode on top of disassembly error, and lifters commonly mis-handle exactly the hardware crypto instructions (AESENC/PCLMULQDQ) you most need. McSema is unmaintained. Only handle `.bc` if it appears as an actual input file (module 2C, opportunistic). |
| **Apple bitcode and Android NDK bitcode are dead** | Apple deprecated in Xcode 14 (2022), removed in Xcode 16 (2024); App Store stopped accepting it in 2022. Do not build for it. |
| **N5 (DFG structural) restricted to family-level output only** | CAST/ARIA/SM4 reliably misidentify as AES. Emitting a specific algorithm from N5 alone reproduces a known, published error. |
| **N7 (ML/LLM) may never be the sole basis for a CBOM component** | Prototype bias (§3). Permitted only to: rank candidates, break ties between independently-supported hypotheses, attach human-readable rationale. Enforce in code. |
| **N4 (heuristics) suppressed on firmware/embedded targets** | MMIO peripheral register manipulation has the same bitwise-heavy profile as crypto. Documented fatal false-positive source. Make it a dispatcher-driven flag, not a runtime guess. |
| **Full instruction-trace analysis (Aligot/CryptoHunt) CUT** | 5–6x slowdown, GB traces, ~30 min per algorithm — and it finds algorithms whose reference implementations you already have, which API hooking catches for free in a week. Months of work for near-total overlap. |
| **Fuzzing harnesses for bare libraries CUT** | A bare `.so` is where *static* is strongest (exported crypto symbols → N2 reads them off). Months of work to marginally improve the best case. |
| **Intel PT deferred to v3** | Only useful against protected binaries that detect and block hooking. Needs specific hardware + kernel support + `libipt` decoding, and yields control flow not data — a locator, not an identifier. |
| **Key material discovery demoted to optional integration** | See §6.1 — this was a design error, corrected. |

---

## 6. Corrections made during design — do not revert to the earlier version

These were wrong in earlier drafts and were fixed. The wrong versions may still be
lurking in older diagram files or notes.

### 6.1 Key material discovery (M6.11) — significantly overclaimed, then demoted

**What was originally claimed:** scan memory in 16-byte windows, compute the AES key
expansion for each, compare 176 bytes — "deterministic, no false positives."

**What is actually true:**

1. **The algorithm is standard (FIPS 197); the memory layout is not.** Reference C
   (`uint32_t[44]`, endianness varies), OpenSSL T-table, AES-NI (`__m128i`, and the
   *decryption* schedule is passed through `AESIMC` so the values differ entirely),
   bitsliced/constant-time implementations (bit-interleaved — bytes bear **no
   resemblance** to the standard schedule), ARMv8-CE, and on-the-fly expansion (no stored
   schedule at all). Realistic coverage is ~50-60% of AES implementations, and the
   bitsliced case is disproportionately common in security-conscious software.

2. **The naive algorithm was wrong.** Computing a full expansion per window is ~50M
   expansions over 200MB. The correct approach checks the **recurrence relation**:
   ```
   W[i] = W[i-Nk] XOR W[i-1]        (for i mod Nk != 0)
   ```
   i.e. read three 32-bit words, one XOR, one compare. Random data fails with
   probability 1 − 2⁻³², so essentially every window is rejected on the first check.
   Only survivors get full verification. ~100x faster. This is how `aeskeyfind` (Cold
   Boot Attacks, USENIX Security 2008) works.

3. **It is largely redundant.** The hook layer already receives the key as a function
   argument: `AES_set_encrypt_key(userKey, bits, key)`, `EVP_EncryptInit_ex(ctx, cipher,
   impl, key, iv)`. Memory scanning only adds value where hooking failed.

4. **Low value for PQC specifically.** "There's an AES-128 key schedule at 0x7f2a…" is
   near-useless for migration — AES isn't what's being migrated. It's a genuine
   *security-assessment* feature, not a *PQC-migration* feature.

**Correct treatment:** optional integration of existing tools (`aeskeyfind`,
`rsakeyfind`, `bulk_extractor`, Volatility) as a fallback for un-hookable targets. A few
days of wrapping, not 2-3 weeks of building. Mark Green (integrate), not Red (build).

### 6.2 Joern for M2 cross-class dataflow — probably over-engineered for QDrishti

**Originally recommended:** Joern `jimple2cpg` to build a Code Property Graph for
whole-package dataflow.

**After reading QDrishti's actual implementation:** `resolver.py` already does something
cleverer and cheaper — **synthetic source reconstruction**. It rebuilds fake but
syntactically valid Java source from bytecode call-sites at their real line numbers, then
runs it through the *existing* source-code crypto detector. This reuses all JCA and
BouncyCastle algorithm-name resolution logic for free, with no new dependency.

Standing up Joern means a JVM-based CPG service, a Scala query layer, and a second
parallel place where crypto rules live (drift risk). The gap it closes is narrow: a
string set in one class, consumed in another.

**Cheaper path to the same result:** when `classfile.py` clears `pending` because a value
came from a field or method parameter, record an *unresolved binding* with that
reference. Then in `resolver.py` — which already has every class in the artifact in one
pass — resolve those against `static final` field values and single-return-site methods,
and emit the resolved call into the synthetic source.

**Only reach for Joern if the corpus shows real multi-hop interprocedural cases.** Get
evidence first.

### 6.3 Ghidra was mislabelled "integrate, nothing to build"

Ghidra headless is 10-30s startup per binary. Running it as a service with JVM memory
management across thousands of artifacts, under per-function timeouts, is real
infrastructure. Label it **Amber**, design the service explicitly, and amortise by
batching. Request high P-code (decompiler output) only for candidate functions; use raw
P-code for bulk passes. `DecompInterface` has a per-function timeout that **must** be set
explicitly or it will hang.

### 6.4 `cwe_checker` for N6 is the highest-risk item in the design

It is a real, maintained framework with an interval/value-set abstract-interpretation
engine on Ghidra P-code — which is genuinely the right substrate. But it was built for
CWE bug-finding, not crypto I/O fingerprinting. The 83% figure comes from BinCrypto's own
implementation on their own stack, not from this one.

**This needs a spike before anything is designed around it.** It was labelled "Medium
build" and that is not defensible without validation.

### 6.5 Effort estimates generally

"Fork, not build" was doing too much work to make estimates look small. Evidence from
QDrishti's own history: `zstandard` is already a declared dependency and the `.deb` zstd
path *still* degrades to a flag. If a two-line wiring job sits unfixed in a working
system, treat one-week estimates for eBPF forks with static-linking offset resolution as
optimistic until validated.

---

## 7. Implementation specifics worth carrying

### 7.1 Identity resolution — do not infer, ask the library

Crypto libraries resolve their own algorithm identities:

```
EVP_CIPHER_get_nid(cipher)  ->  numeric NID
OBJ_nid2sn(nid)             ->  "AES-256-GCM"    (short name)
OBJ_nid2ln(nid)             ->  "aes-256-gcm"    (long name)
```

Same for curves (`EC_GROUP_get_curve_name` → NID → `OBJ_nid2sn` → `"prime256v1"`) and
digests. This is why dynamic confidence is categorically different from static — there is
nothing to be 83% confident about.

In eBPF you cannot call these from kernel context: capture the NID, resolve in userspace
with a static NID→name table generated by the knowledge base. In Frida, call them
directly with `NativeFunction`.

### 7.2 The six dynamic-exclusive capabilities

Everything else duplicates static work.

1. **Usage confirmation** (`implements` → `uses`) — set intersection of observed vs.
   static findings. The single clearest customer value; ~1 week of work.
2. **Negotiated TLS parameters** — the outcome depends on the *peer*, so it literally does
   not exist until two systems talk. Requires a fake TLS peer (~1 week) or handshakes
   never complete and this finding is lost.
3. **Actual parameters at the call site** — key size, curve, when they come from config
   or computed variables rather than literals.
4. **Values behind obfuscation/reflection** — the encrypted string is decrypted
   immediately before use; the hook reads it as it arrives.
5. **Crypto in protected binaries** — protection obscures the program's own code, not the
   standard library calls underneath.
6. **Key material actually in use** — see §6.1 caveats.

### 7.3 The hook table — ~15 probes cover the PQC-critical surface

Asymmetric operations funnel through very few functions:

| Probe | Yields |
|---|---|
| `EVP_PKEY_keygen`, `EVP_PKEY_CTX_new_id` | asymmetric keygen + type |
| `EC_KEY_new_by_curve_name` | exact curve (NID) |
| `RSA_generate_key_ex` | RSA + bit length |
| `ECDH_compute_key`, `EVP_PKEY_derive` | key agreement performed |
| `EVP_DigestSign*`, `ECDSA_do_sign` | signature performed |
| `SSL_get_current_cipher`, `SSL_get_version` | negotiated suite/version |
| `BCryptOpenAlgorithmProvider` (Windows) | **algorithm as a literal string** — easiest target of all |
| `BCryptGenerateKeyPair` (Windows) | algorithm + key size |
| `Cipher.getInstance`, `KeyGenerator.getInstance` (JVMTI) | resolves M2's unresolvable strings |

**The hook table must be generated by the knowledge base**, from the same registry that
produces static detection rules. Maintained separately, it will silently fall behind.

### 7.4 High-value asymmetric constants (currently completely absent from QDrishti)

`native_presence.py` covers AES/SHA/Keccak/ChaCha/Blowfish/bcrypt — all symmetric and
hashes. **Zero asymmetric or curve constant matching.** For a PQC product this is
backwards.

| Target | Constant | Note |
|---|---|---|
| Curve25519 | p = 2^255-19; a24 = 121665 (`0x1DB41`) | a24 is small and appears in nearly every implementation |
| secp256k1 | p = 2^256-2^32-977 | |
| secp256r1 | p, and b = `5AC635D8AA3A93E7…27D2604B` | b is the stronger marker (higher entropy) |
| secp384r1 | p = 2^384-2^128-2^96+2^32-1; b | |
| DH / MODP | RFC 3526 groups 14/15/16/17; RFC 7919 `ffdhe*` | **Excellent markers** — fixed published primes, high entropy |
| RSA | PKCS#1 v1.5 DigestInfo prefixes (SHA-256: `30 31 30 0D 06 09 60 86 48 01 65 03 04 02 01 05 00 04 20`) | RSA has no other fixed constants; `e=0x10001` is too common to use alone |
| ML-KEM | q = 3329 (`0x0D01`), qinv = 62209, R = 2285, 128-entry Montgomery zeta table | zeta table is the high-confidence hit |
| ML-DSA | q = 8380417 = 2^23-2^13+1 (`0x7FE001`), zeta = 1753, 256-entry zeta table | `0x7FE001` alone is highly distinctive |
| SLH-DSA | Keccak-f[1600] round constants | **shared with SHA-3/SHAKE** — family evidence only, disambiguate via params/symbols |

**Also strong, and cheap:** DER-encoded OIDs as literal byte strings — present in any
binary that parses or emits keys/certs.
```
rsaEncryption   1.2.840.113549.1.1.1  -> 06 09 2A 86 48 86 F7 0D 01 01 01
id-ecPublicKey  1.2.840.10045.2.1     -> 06 07 2A 86 48 CE 3D 02 01
prime256v1      1.2.840.10045.3.1.7   -> 06 08 2A 86 48 CE 3D 03 01 07
secp384r1       1.3.132.0.34          -> 06 05 2B 81 04 00 22
Ed25519         1.3.101.112           -> 06 03 2B 65 70
ML-KEM-768      2.16.840.1.101.3.4.4.2
ML-DSA-65       2.16.840.1.101.3.4.3.18
```
PQC OIDs double as **migration-progress evidence** — same scan, opposite polarity.

**Bignum/modexp API markers** are near-unambiguous (almost nothing but asymmetric crypto
calls modexp): `BN_mod_exp`, `BN_mod_exp_mont_consttime`, `__gmpz_powm`,
`mbedtls_mpi_exp_mod`, `EVP_PKEY_CTX_*` RSA paths, `EC_POINT_mul`.

### 7.5 Limb representation variants the materializer must generate

Why hand-typed single-variant tables miss ~half of implementations:

| Variance | Effect |
|---|---|
| Limb width | 4x64-bit vs 8x32-bit — different layout |
| Limb order | little-endian vs big-endian limb array |
| **Montgomery form** | stored as `a·R mod p` — **the literal prime never appears** |
| Reduced radix | Curve25519 in radix 2^51 (5 limbs) or 2^25.5 (10 limbs) — shares no bytes with the canonical prime |
| Derived-only | some libs store only `p-2` (for inversion) or `-p⁻¹ mod 2^64` (Montgomery `n0`), never `p` |

**Matcher requirement:** YARA byte-string matching alone is insufficient. Add an
**aligned-window numeric comparison** over `.rodata` — interpret N-byte windows as limb
arrays and compare numerically. Run YARA for the cheap exact cases, the limb scanner for
the rest.

**Sourcing:** extract programmatically, never transcribe. Curve params from `std-curves`
or `openssl ecparam -name secp384r1 -param_enc explicit -text`. PQC params from FIPS
203/204/205 and the `PQClean`/`pqcrystals` reference implementations (zeta tables are
literal arrays in `ntt.c`). OIDs from NIST/IANA registries. MODP groups from RFC
3526/7919. **Verify by round-trip**: compile real libraries at O0-O3 with GCC and Clang,
run generated rules, require a hit. Misses = your coverage backlog.

### 7.6 The highest-leverage correlation rule

**M5 (library version) constrains M3's hypothesis space.**

If M5 identifies "OpenSSL 3.0.2," the candidate algorithm set for N5/N6/N7 shrinks to
what that version implements. Two rejection rules follow:

1. **Impossible hypotheses.** N7 reports AES 0.71 / ARIA 0.68 (ambiguous — exactly where
   prototype bias bites). Library ships ARIA, not AES. AES is not merely less likely, it
   is impossible. Discard, promote ARIA.
2. **Anachronistic hypotheses.** An ML-KEM constant match on OpenSSL 1.1.1 — that version
   predates PQC support. False positive. Discard. *Commercially important*: a false "you
   already have post-quantum crypto" tells a customer they finished work they never
   started.

**Implementation caveats:**
- Version ID can be absent or wrong — **no constraint is correct**; a constraint from a
  bad fingerprint actively suppresses true findings
- Binaries contain multiple libraries — constraint is the **union** of all identified
  components, plus an escape hatch for code belonging to none
- Vendors backport and fork — the "version implies menu" assumption breaks

**Therefore: downgrade and flag the contradiction, never silently delete.**

### 7.7 QDrishti's strict adjacency binding — preserve this property

`classfile.py` binds `ldc "AES/GCM"` to the **very next** instruction only. Any
intervening instruction clears `pending`. This is correct: a factory call fed a
dynamic/field value is left unresolved rather than falsely bound to a stale string.

When extending to cross-class resolution (§6.2), preserve the invariant: **an unresolved
binding must stay unresolved unless it is positively resolved**, never guessed from
proximity.

---

## 8. Priority order for development

Given QDrishti exists and works, this was the recommended sequence for *extending*
QDrishti. This project instead builds standalone against
`docs/decisions/0001-phase-plan.md`'s phase order, but the relative priority judgements
below (what matters more) still hold and informed that phase order — see the ADR.

| # | Item | Effort | Confidence in estimate | Why this rank |
|---|---|---|---|---|
| **0** | Coverage flag on `resolver.py`'s 4,000-call cap; add `.iso`/`.rpm`/`.deb`/`.appx`/`.msix`/`.tar` to `_BINARY_ARTIFACT_SUFFIXES` | hours | High | Fixes a violation of the module's own honesty contract, and a capability that exists+is tested but is unreachable from the path most users take |
| **1** | **Asymmetric/bignum constant fingerprinting + algebraic materializer** | 2-3 wk | Medium | **The one gap that directly undercuts the PQC use case.** A stripped static binary containing RSA is currently detectable only if symbols survive. Same technique already in `native_presence.py`, pointed at different constants. |
| 2 | Unified evidence-record schema | ~1 wk | High | QDrishti has the instinct (tiers, coverage flags) but no unified schema. Cheap; everything downstream depends on it. |
| 3 | Cross-class dataflow via extended synthetic reconstruction + reflection detector | 2-3 wk | Medium | Real gaps (§6.2). Reflection is a live undetected false-negative source today. |
| 4 | Cross-artifact caching, then parallelism | 2-3 wk | Medium | QDrishti is strictly sequential and re-parses the same jar N times. Whole-file-in-memory throughout. This is the scaling ceiling, and it bites hardest where format coverage is strongest (container images). |
| 5 | M3 disassembly tiers (N1-N6) | **spike first** | Low | Requires validating Ghidra-as-a-service *and* `cwe_checker` (§6.3, §6.4) before committing |
| 6 | M6 dynamic | **spike first** | Low | Highest unique value, but needs its own sandbox infrastructure (3-4 wk unavoidable) |

### Spikes to run before committing to items 5 and 6

| Spike | Duration | Kill criterion |
|---|---|---|
| `cwe_checker` against a stripped OpenSSL build — can its interval domain be driven to produce per-function I/O feature sequences? | 2-3 days | If crypto feature extraction requires rewriting its core, N6 is a from-scratch build; re-scope. |
| Ghidra headless throughput — batch 100 binaries, measure startup amortisation, memory, timeout behaviour | 2 days | If per-binary cost cannot get under ~10s amortised, N1 needs a different substrate (rizin/angr). |
| Joern `jimple2cpg` vs. extended synthetic reconstruction on a BouncyCastle jar | 1 day | If synthetic reconstruction handles the real cases, drop Joern (§6.2). |
| eCapture fork — retarget event extraction from plaintext to algorithm metadata | 3 days | If the probe points don't expose cipher context, the hook table needs different anchors. |

### Build the evaluation corpus before any of this

5 crypto libraries x 2 compilers x 4 optimisation levels, stripped and unstripped, plus
OLLVM-obfuscated variants and XOR-obfuscated-constant variants, plus Kotlin fixtures
(Kotlin inserts `Intrinsics.checkNotNullParameter` calls between otherwise-adjacent
instructions — a Java-tuned adjacency window silently under-performs on Kotlin).

**Report accuracy broken down** — exact-match, unique-match, and family-vs-specific
separately. A single aggregate hides prototype bias.

---

## 9. Tooling decisions — integrate vs. build

### Integrate (mature, maintained, do not rebuild)

| Need | Tool | Note |
|---|---|---|
| Firmware/container extraction | **unblob** | Prefer over binwalk; better recursive extraction |
| Container images | skopeo | Daemonless — essential for CI |
| Packer/protector ID | Detect It Easy (`diec`) | |
| Package metadata | Syft catalogers | Enormous, maintained |
| File parsing | **LIEF** | ELF/PE/Mach-O/DEX/OAT through one API |
| Disassembly/CFG | **Ghidra + PyGhidra** | See §6.3 caveats |
| Fast disassembly path | rizin (`rz-pipe`) | Much faster startup where Ghidra's depth isn't needed |
| Go symbol recovery | **GoReSym** (Mandiant), `goretk/gore` | Better than rolling your own pclntab parser |
| Pattern matching | **YARA-X** | Rust rewrite, faster, VT's current direction |
| Capability rules | **capa** | Has a Ghidra backend; author crypto rules rather than a parallel engine |
| Abstract interpretation | **cwe_checker** | See §6.4 — spike first |
| Function similarity | Ghidra **BSim** (built-in), BinDiff | BSim is underrated — no extra infra |
| .NET deobfuscation | **de4dot / de4dot-cex** | Genuinely reverses ~20 commercial obfuscators |
| .NET parsing | dnlib | Handles malformed/obfuscated assemblies better than Cecil |
| Artifacts/certs/policy | **cbomkit-theia** | Near-complete fit; explicitly does *not* do code scanning |
| SCA | cve-bin-tool (448 checkers), Syft, Blint, cdxgen | Corpus maintenance problem, not algorithmic |
| Dynamic (Linux) | **gojue/ecapture** | Handles **statically-linked OpenSSL** via uprobe offsets + **GoTLS** module |
| Dynamic (cross-platform) | **Frida** + CodeShare crypto-interceptor scripts | Fork, don't start blank |
| Key material | aeskeyfind, rsakeyfind, bulk_extractor, Volatility | §6.1 |
| Output | cyclonedx-python-lib / -core-java | |
| Standards data | CycloneDX Cryptography Registry, `J08nY/std-curves`, NIST FIPS 203/204/205 | |

### Does not help — don't evaluate

**CodeQL** (source only, no bytecode/binary frontend, licence restricts commercial
non-OSS). **Semgrep** (source patterns only). **Where's Crypto?** (ARM32/IDA-only,
dormant — use as *specification and signature source*, not a dependency).

### Build (nothing comparable exists)

1. **Evidence correlator + confidence engine** — the differentiator
2. **Detection profiles + signature compiler** (algebraic constants → all variants)
3. **Limb-aware bignum scanner**
4. **Crypto feature extraction layer on `cwe_checker`**
5. **Cross-class binding resolution in `resolver.py`**
6. **Dynamic seeding protocol** (static failures → hook targets)
7. **Library-version → algorithm mapping table** (powers §7.6)
8. **Routing exception table** (small code, high silent-failure risk)

---

## 10. Routing exceptions — silent-failure risks

These misroute silently: the scan completes, reports nothing, nobody knows.

| Artifact | Naive routing | Correct |
|---|---|---|
| GraalVM native-image | "it's Java" → managed | **Native** — no bytecode ships. Detect via `svm_` symbols / `com.oracle.svm` strings. |
| .NET NativeAOT | "it's .NET" → managed | **Native** |
| .NET mixed-mode (C++/CLI), ReadyToRun | one or the other | **Both** — split the file |
| Android OAT/ODEX | "it's Android" → managed | **Native** — ELF with AOT-compiled code |
| `CA FE BA BE` | ambiguous | Java classfile **vs** Mach-O fat binary. QDrishti already handles this (checks whether big-endian u32 at offset 4 is a plausible FAT arch count, 1-30). |
| Go binary | generic native | Native **+ pclntab/buildinfo recovery** — names survive stripping |
| Rust binary | generic native | Native + demangling + `.comment`/panic-string version extraction |
| WASM | "bytecode" → managed | **Native family** — contains compiled C/C++/Rust; the stack-VM shape is misleading |

GraalVM/NativeAOT detection is string/symbol heuristics, not a clean header flag. Budget
real fixture-testing time.

---

## 11. Open questions to resolve during development

1. **Language/process boundaries.** Ghidra and Joern are JVM; `cwe_checker` is Rust;
   dnlib is .NET; unblob and Frida are Python. QDrishti is Python. Decide early whether
   orchestration is Python-with-subprocess or something else — this determines iteration
   speed for a year. **Resolved for this project:** Python primary; Go submodules only
   where a Go tool is the natural fork target (e.g. eCapture/GoReSym), isolated behind a
   subprocess boundary — see `docs/decisions/`.
2. **Confidence scoring function.** Repeatedly described as "evidence_type x tier x
   corroboration" without ever being specified. **Start with a transparent rule table,
   not a learned model** — explainability matters more than calibration in a compliance
   artifact. This is Phase 1 of the build plan.
3. **Scope decisions not yet made:** at-rest key material (in scope for this module or a
   sibling?); cloud KMS/HSM calls (does "uses KMS" count as a CBOM entry?); library
   *version* fingerprinting for CVE correlation (different technique family from
   algorithm identification — do not assume N1-N6 gives it for free).
4. **`.deb` zstd payloads** — `zstandard` is already a declared dependency, only wired to
   `.rpm`. zstd has been the default `.deb` compression since dpkg 1.21 (~2022), so a
   meaningful fraction of modern packages silently degrade. Small fix, real coverage.
   Confirmed still present by direct audit (`scanner.py:1188-1191`).
5. **RPM success path has zero test coverage** — the only test exercises the degrade path.
   ISO test is `importorskip`-gated and not running in the current checkout.

---

## 12. One framing to hold onto

The temptation during development will be to make the detectors smarter — push N6 from
83% to 87%, add a better model. **That is the crowded, low-return direction** with
well-funded competitors.

The uncrowded direction is making the **correlation and confidence reasoning genuinely
trustworthy**. A CBOM entry reading *"block cipher, SPN family, parameters unresolved,
static analysis only, inlining suspected"* is more valuable to a migration programme than
one confidently reading *"AES"* and wrong one time in five.

Every commercial CBOM product currently avoids deep native analysis entirely. No open
tool correlates managed + native + artifact + SCA + dynamic evidence in one confidence
model. That gap — plus asymmetric/PQC detection depth — is where the product's value
concentrates.
