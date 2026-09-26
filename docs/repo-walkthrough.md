# cbom-binary-scanner — ingest to emit

A module-by-module walkthrough of the whole repo, in the order bytes actually travel through
it. Written to be read aloud to a teammate.

**What it is:** given a *compiled* artifact (jar, APK, `.so`, `.deb`, container tarball),
produce a Cryptography Bill of Materials, weighted toward the asymmetric algorithms a quantum
computer breaks outright (RSA, DH, DSA, ECDSA, ECDH) over the symmetric ones it merely weakens.

**The one principle that explains almost every file:** *the scanner never guesses.* Every module
either produces a typed claim it can defend, or a named `CoverageFlag` saying what it couldn't
see. Silence is treated as a bug.

**Flow:** `M0 ingest → M1 route → {M2 managed, M3 native, M4 config, M5 SCA in parallel} → M7
correlate → M8 emit`. M6 (dynamic) is built but **not wired** into `scan()`.

---

## A. The shared currency — read these five first

| File | What it does |
|---|---|
| [`__init__.py`](../src/cbom_binary_scanner/__init__.py) | The **only** public surface: `scan(path, *, logger, temp_dir_factory, limits)` and `emit_cbom(result)`. Zero import-time side effects. |
| [`_internal/ports.py`](../src/cbom_binary_scanner/_internal/ports.py) | Injected `Logger` + `TempDirFactory` protocols — narrow enough that `logging.getLogger()` and `tempfile.TemporaryDirectory` satisfy them structurally. The host app owns logging/scratch policy. |
| [`_internal/result.py`](../src/cbom_binary_scanner/_internal/result.py) | `ScanResult`: raw `evidence`, `coverage`, `files_scanned`, `files_skipped`, `assets`. Assets are **additive** — every raw record survives for audit. |
| [`_internal/evidence.py`](../src/cbom_binary_scanner/_internal/evidence.py) (901 L) | The evidence schema. `CoverageFlag`, two tier enums, `Confidence`, `Location`, 5 hypothesis types, and the only 5 functions allowed to build records. |
| [`_internal/confidence.py`](../src/cbom_binary_scanner/_internal/confidence.py) | `score`/`escalate`/`downgrade` — a literal table, not a model. Each tier pinned to a *measured* ceiling. |

**The clever bit** in `evidence.py`: "refuse to over-specify" is enforced by the type checker.
`FamilyOnlyTier` and `SpecificAlgorithmTier` are distinct enums, and only
`build_family_evidence()` accepts the former. A tier known to confuse CAST/ARIA/SM4 with AES
therefore *cannot* name an algorithm — it's a `mypy --strict` failure, and
[`tests/typing/`](../tests/typing/) asserts that error still fires.

---

## M0 — Ingest ([`_internal/ingest/`](../src/cbom_binary_scanner/_internal/ingest/))

- **[`extract.py`](../src/cbom_binary_scanner/_internal/ingest/extract.py)** (543 L) — bounded
  recursive extraction: zip-family (jar/war/ear/aar/apk/appx/msix/nupkg), tar-family,
  `ar`/`.deb` incl. zstd members, `.rpm` (optional `rpmfile`), ISO 9660 (optional `pycdlib`).
  Missing optional dep ⇒ `RPM_LIB_MISSING`/`ISO_LIB_MISSING`, never a crash. Declared sizes
  checked *before* decompression — the zstd stream is read in bounded chunks so a small
  malicious `.zst` can't expand unboundedly.
- **[`containment.py`](../src/cbom_binary_scanner/_internal/ingest/containment.py)** —
  `ContainmentChain`, a typed chain not a hand-built string, so the correlator can later ask
  "which `.so` sits next to this Java class" without re-parsing text.
- **[`dedup.py`](../src/cbom_binary_scanner/_internal/ingest/dedup.py)** — SHA-256 content
  dedup. The same vendored jar in five container layers is analyzed once.

Every bound is a named constant passed explicitly; hitting one ⇒ `CoverageFlag.TRUNCATED`,
never a silent stop.

## M1 — Dispatch ([`_internal/dispatch/`](../src/cbom_binary_scanner/_internal/dispatch/))

Magic bytes, never extension. `route()` returns a **`WorkPlan`** — a *set* of targets
(`MANAGED_JVM`/`MANAGED_DOTNET`/`MANAGED_DEX`/`NATIVE`), not a single answer, so a mixed-mode
C++/CLI assembly gets both lenses.

- **[`router.py`](../src/cbom_binary_scanner/_internal/dispatch/router.py)** — the routing
  table, plus `RuntimeHint` (Go/Rust/GraalVM markers — a hint for later, *never* used for
  routing).
- **[`pe.py`](../src/cbom_binary_scanner/_internal/dispatch/pe.py)** — managed/native/mixed PE:
  finds the COM_DESCRIPTOR (CLR) directory, RVA→offset, reads COR20's `COMIMAGE_FLAGS_ILONLY`.
- **[`pe_structure.py`](../src/cbom_binary_scanner/_internal/dispatch/pe_structure.py)** —
  shared COFF/section-table parsing + `rva_to_offset()`, so `pe.py` and
  `native/pe_imports.py` don't drift.

**Good war story for the team:** wiring the end-to-end test against a real `libsodium.a` found
that `ar` archives start with `!<arch>\n`, matching no branch — so a raw `.a` silently routed to
`UNRECOGNIZED_FORMAT` and the whole native pipeline (already proven correct against those exact
bytes when called directly) never ran. That's the case for corpus-backed end-to-end tests in one
anecdote.

## X1 — The knowledge base ([`_internal/x1/`](../src/cbom_binary_scanner/_internal/x1/))

Most-missed piece on a first read, and the one that makes M3 maintainable. A `DetectionProfile`
is the single source of truth for "what does this algorithm look like in a compiled binary" —
its big integers, byte markers, OIDs, symbols, quantum risk. **Adding a detection is adding a
profile**, and three downstream scanners regenerate from it.

Profiles are Python, not YAML, for a concrete reason: YAML can't hold `2**255 - 19` as anything
but a string, and evaluating it back would need `eval()`, which the project's security standard
forbids.

| File | What it does |
|---|---|
| [`schema.py`](../src/cbom_binary_scanner/_internal/x1/schema.py) | `DetectionProfile`, `BigIntegerConstant`, `FixedByteMarker`, `QuantumRisk`. Every constant must cite `sources`. |
| [`profiles.py`](../src/cbom_binary_scanner/_internal/x1/profiles.py) (635 L) | The 11 starter profiles — pure cited data. |
| [`derivations.py`](../src/cbom_binary_scanner/_internal/x1/derivations.py) | AES S-box from the actual GF(2⁸) inverse + FIPS 197 affine transform; SHA-2 IVs as fractional square roots of primes per FIPS 180-4. SHA-1's IV is the one cited-not-derived value. |
| [`materializer.py`](../src/cbom_binary_scanner/_internal/x1/materializer.py) | Why naive byte search finds ~half of implementations: big-endian, LE 32/64 limbs, Montgomery form (where the literal prime never appears), radix-51, radix-25.5. |
| [`oid.py`](../src/cbom_binary_scanner/_internal/x1/oid.py) | DER encoding of dotted OIDs (X.690 §8.19). No materializer needed — one OID, one encoding. |

Where a value couldn't be independently verified (secp384r1's `b`, the ML-KEM/ML-DSA zeta
tables) it's **omitted with the gap documented**, not transcribed from memory.

## M3 — Native tiers ([`_internal/native/`](../src/cbom_binary_scanner/_internal/native/))

Four lenses over raw bytes. **N2** = metadata (very high precision). **N3** = fixed byte tables
via YARA. **N3b** = limb-aware bignum. All presence-only by construction — this lens sees code
*at rest*, so results carry `NATIVE_PRESENCE` + `NATIVE_USAGE_NOT_ANALYZED`.

| File | What it does |
|---|---|
| [`metadata.py`](../src/cbom_binary_scanner/_internal/native/metadata.py) | **The N2 orchestrator.** Because `N2_METADATA` is a *specific-algorithm* tier, each record must honestly name one algorithm — an ambiguous symbol becomes `"asymmetric (unspecified — modexp API only)"` rather than a guess. |
| [`elf.py`](../src/cbom_binary_scanner/_internal/native/elf.py) | `DT_NEEDED` + undefined dynamic symbols. ELF32/64, both endiannesses, all offsets bounds-checked. |
| [`pe_imports.py`](../src/cbom_binary_scanner/_internal/native/pe_imports.py) | PE import directory: which DLLs, which named functions. Ordinal-only imports skipped. |
| [`macho.py`](../src/cbom_binary_scanner/_internal/native/macho.py) | Mach-O libs + imported symbols via LIEF. `parse()` always returns a `FatBinary` even for thin files — unions across every arch slice rather than guessing which is "real". |
| [`hardware.py`](../src/cbom_binary_scanner/_internal/native/hardware.py) | AES-NI, PCLMULQDQ, SHA-ext, ARMv8 CE — the signal constant-scanners are blind to, since accelerated code has no tables. Matches **both** legacy SSE and VEX/AVX forms: `gcc -maes` on an AVX target emits `vaeskeygenassist`, and a legacy-only matcher missed *every* real-corpus hit. |
| [`api_markers.py`](../src/cbom_binary_scanner/_internal/native/api_markers.py) | Symbols unique to one X1 profile are read *from* profiles, not hand-listed; a symbol claimed by several (e.g. `EC_KEY_new_by_curve_name`) resolves to none and falls through to a generic table. |
| [`oid_scanner.py`](../src/cbom_binary_scanner/_internal/native/oid_scanner.py) | DER-encodes every profile's OIDs and searches. Highest precision per unit cost in the repo. |
| [`constants.py`](../src/cbom_binary_scanner/_internal/native/constants.py) | N3 YARA rules **generated from profiles** at import. Rule #3 is a profile edit, not a change here. |
| [`bignum_scanner.py`](../src/cbom_binary_scanner/_internal/native/bignum_scanner.py) | N3b. Documents a real finding: LE64/LE32 limbs reduce to identical bytes when the length divides both widths (confirmed on Curve25519's prime in real libsodium). |
| [`packer.py`](../src/cbom_binary_scanner/_internal/native/packer.py) | UPX detection. PyArmor/MPRESS deliberately *not* implemented — no verified false-positive-free fixture exists to test against. |
| [`unpack.py`](../src/cbom_binary_scanner/_internal/native/unpack.py) | `upx -d` via `subprocess.run` with an arg list, never `shell=True`. |
| [`protector.py`](../src/cbom_binary_scanner/_internal/native/protector.py) | Themida/VMProtect from publicly documented markers. States plainly no real commercial samples were available to verify recall — but the stop policy it triggers is a control-flow guarantee, independently verifiable. |

**The stop policy:** protector detected ⇒ `ANALYSIS_BLOCKED` and *none* of N2/N3/N3b/OID run.
Running them would emit low-confidence noise dressed as findings. Packer detected ⇒ UPX is
reversible, so unpack and recurse under `…!/upx-unpacked`, bounded to depth 4.

## M2 — Managed code ([`_internal/managed/`](../src/cbom_binary_scanner/_internal/managed/))

The hardest problem here. JVM/.NET crypto is selected by **string argument** to a factory, so
the answer isn't in a symbol table — it has to be traced through bytecode.

**Key design decision to explain carefully:** this does a *real operand-stack simulation*, not a
fixed backward-offset heuristic. The reason is a real bug — `getInstance(algorithm, "BC")` was
misattributing the *provider* "BC" as the algorithm. A fixed offset breaks the moment another
argument's construction takes a variable number of instructions
(`getInstance(algo, new SomeProvider())` → `new`, `dup`, `invokespecial`…).

Three shapes resolve: direct adjacency (dominant), divergent branches into a shared local slot
(**both** literals reported, never one guessed), chained getters across classes bounded to 3
hops with a cycle guard. Runtime concatenation or external config stays
`UNRESOLVED_CRYPTO_CALLS` — honestly.

**JVM:**

- [`classfile.py`](../src/cbom_binary_scanner/_internal/managed/classfile.py) (502 L, JVMS §4)
  — rich `Insn`s only for what the resolver needs, everything else folded into `other` while
  byte offsets stay exact; returns `None` on malformed input, never raises.
- [`jvm_opcodes.py`](../src/cbom_binary_scanner/_internal/managed/jvm_opcodes.py) — complete
  length table; one wrong length desyncs everything after it.
- [`flow.py`](../src/cbom_binary_scanner/_internal/managed/flow.py) — the shared value-flow
  engine.
- [`resolver.py`](../src/cbom_binary_scanner/_internal/managed/resolver.py) — JCA call sites,
  splits `"Algorithm/Mode/Padding"`, demotes provider-internal packages.
- [`reflection.py`](../src/cbom_binary_scanner/_internal/managed/reflection.py) —
  `Class.forName`; unresolvable ⇒ `REFLECTION_UNVERIFIED`, because silence would render an
  undetected reflective crypto call as a clean scan.
- [`native_delegation.py`](../src/cbom_binary_scanner/_internal/managed/native_delegation.py) —
  `native` method + `System.loadLibrary` in the *same class*; shared-loader-class is a stated
  known gap.

**.NET:**

- [`dotnet_metadata.py`](../src/cbom_binary_scanner/_internal/managed/dotnet_metadata.py)
  (754 L) — real ECMA-335 tables-stream reader; coded-index widths computed from the stream's
  own row-count header, not guessed.
- [`cil_opcodes.py`](../src/cbom_binary_scanner/_internal/managed/cil_opcodes.py) — both opcode
  spaces in one flat dict by keying two-byte ops as `0xFE00|b`.
- [`cilfile.py`](../src/cbom_binary_scanner/_internal/managed/cilfile.py) — IL disassembly;
  resolves `call`/`callvirt`/`newobj` tokens and `ldstr` literals up front.
- [`cil_flow.py`](../src/cbom_binary_scanner/_internal/managed/cil_flow.py) — keyed by
  `(method_rid, depth)`; CIL tokens already name an exact row.
- [`dotnet_resolver.py`](../src/cbom_binary_scanner/_internal/managed/dotnet_resolver.py) —
  `CryptoConfig.CreateFromName` etc.; every finding is `CALL_SITE` tier unconditionally, since
  the BCL's own crypto lives in a separate assembly.

**Android:**

- [`dex_resolver.py`](../src/cbom_binary_scanner/_internal/managed/dex_resolver.py) (446 L) —
  built on `androguard`, a choice *verified* against a real `d8`-compiled fixture first: direct
  adjacency and static-final indirection come free (`d8` constant-folds the latter), while
  divergent branches and chained getters were confirmed *not* resolved by androguard, so this
  adds a small linear register-candidate accumulator on top.

## M4 — Artifacts & config ([`_internal/artifact_config/`](../src/cbom_binary_scanner/_internal/artifact_config/))

Half of an app's real posture is declarative. Runs against *every* file regardless of routing;
content sniff decides the parser, extension is a weak last resort.

| File | What it does |
|---|---|
| [`scanner.py`](../src/cbom_binary_scanner/_internal/artifact_config/scanner.py) | The content-sniffing dispatcher. |
| [`certificates.py`](../src/cbom_binary_scanner/_internal/artifact_config/certificates.py) | X.509 + standalone PEM keys; unparseable ⇒ `CERT_PARSE_FAILED`. |
| [`keystores.py`](../src/cbom_binary_scanner/_internal/artifact_config/keystores.py) | PKCS12 (`cryptography`) + JKS (`pyjks`). |
| [`java_security.py`](../src/cbom_binary_scanner/_internal/artifact_config/java_security.py) | **Feeds correlation rule 3** — `jdk.tls.disabledAlgorithms`, format confirmed against a real OpenJDK 17 install. |
| [`openssl_config.py`](../src/cbom_binary_scanner/_internal/artifact_config/openssl_config.py) | `MinProtocol`/`MaxProtocol`/`CipherString`/`Ciphersuites`, cited to `SSL_CONF_cmd.pod`; scans *every* INI section since real deployments name it differently. |
| [`android_netsec.py`](../src/cbom_binary_scanner/_internal/artifact_config/android_netsec.py) | Network Security Config XML via `defusedxml` — an APK's bundled config is untrusted, so XXE protection isn't optional. |
| [`spring_config.py`](../src/cbom_binary_scanner/_internal/artifact_config/spring_config.py) | Spring Security encoders (`NoOpPasswordEncoder` = plaintext storage, a genuine finding) + Spring Boot `server.ssl.*`; `yaml.safe_load` only. |

**Why we never try an empty keystore password:** a keystore is definitionally the thing a
password protects, and this is an unattended scanner with no prompt. Production always passes
`password=None` and degrades to `KEYSTORE_PASSWORD_REQUIRED` — the honest "we have no password
to try", not "no attempt was made". Tests call the same functions with the real fixture password
to prove parsing works.

## M5 — Composition ([`_internal/composition/`](../src/cbom_binary_scanner/_internal/composition/))

Fingerprint the library, resolve the version, map to what it implements — which is what lets M7
*contradict* a finding (OpenSSL 1.1.1 can't implement ML-KEM).

Two genuinely different signal shapes: **full banners** (OpenSSL, mbedTLS, Botan, LibTomCrypt)
bake name+version into one literal so a version match alone is attributable; **bare semver**
(wolfSSL, libsodium, GnuTLS, NSS) exposes only `X.Y.Z` with no name, so it needs symbol
corroboration.

| File | What it does |
|---|---|
| [`library_profiles.py`](../src/cbom_binary_scanner/_internal/composition/library_profiles.py) | The hand-curated table: version patterns, corroborating symbols, `capability_cutovers`. |
| [`scanner.py`](../src/cbom_binary_scanner/_internal/composition/scanner.py) | Same substring mechanism as `api_markers.py`, bounded by the router's existing scan window. |
| [`capabilities.py`](../src/cbom_binary_scanner/_internal/composition/capabilities.py) | Version → capability by tuple-of-int comparison; deliberately no semver dependency. |
| [`jvm_manifest.py`](../src/cbom_binary_scanner/_internal/composition/jvm_manifest.py) | Reads `Bundle-Version`, because inspecting the real pinned `bcprov-jdk18on-1.78.1.jar` showed it has no `Implementation-Version` key at all. |

Note for the team: `cve-bin-tool` was investigated and rejected (GPL-3.0, CLI-only, no stable
API, live network CVE fetch by default, checkers cover almost nothing crypto-relevant). Its
regexes were used only as a pointer to *which* library had a viable signal, then re-derived
clean-room from each library's own headers — nothing GPL-derived entered the codebase.

## M7 — Correlation ([`_internal/correlator/`](../src/cbom_binary_scanner/_internal/correlator/))

**This is the product.** "Everything before it is a supplier; everything after it is formatting."
Producers emit a flat unmerged list; a naive tool emits six findings about one artifact. The
right answer is a small asset set, each carrying every supporting occurrence and one honest
confidence.

Five rules, and the *ordering* is the interesting part —
[`correlate.py`](../src/cbom_binary_scanner/_internal/correlator/correlate.py) justifies every
position:

1. **[`collapse.py`](../src/cbom_binary_scanner/_internal/correlator/collapse.py)** (rules 5+2)
   first, so each distinct algorithm becomes exactly one asset. Key is
   `(hypothesis type, name)` — keying on *type* is what keeps "refuse to over-specify" intact:
   a family-only and a specific finding can never merge even under a name collision. Confidence
   isn't new math; it calls the same `score`/`escalate` producers use, with the corroboration
   count no single producer can know.
2. **[`decompose.py`](../src/cbom_binary_scanner/_internal/correlator/decompose.py)** (rule 6) —
   `SHA256withRSA` splits into hash + signature halves, since a hash weakness and a signature
   break are different risks with different remediations. Runs *after* collapsing so halves
   merge into an already-collapsed asset; hash halves normalize to `SHA-256` so they match other
   tiers' spelling.
3. **[`link.py`](../src/cbom_binary_scanner/_internal/correlator/link.py)** (rule 4) — the
   JVM↔native bridge, "unique to our design". Connects the "this class declares a native method"
   finding to the M3 evidence in the specific sibling `.so` the pipeline matched, via
   `corroborating_evidence_ids`.
4. **[`constrain.py`](../src/cbom_binary_scanner/_internal/correlator/constrain.py)** (rule 1) —
   M5 can only contradict a *settled* asset. Downgrades one step rather than deleting.
5. **[`contradict.py`](../src/cbom_binary_scanner/_internal/correlator/contradict.py)** (rule 3)
   — a claim of *use* against a real `java.security` disabled directive. Not circular, because
   the claim of use didn't come from re-parsing the policy file.

Output type: [`schema.py`](../src/cbom_binary_scanner/_internal/correlator/schema.py)'s
`CryptographicAsset` — reuses `evidence.py`'s `Hypothesis` rather than a parallel identity type,
and carries evidence *IDs*, not locations.

## M8 — Classify & emit ([`_internal/cbom/`](../src/cbom_binary_scanner/_internal/cbom/))

CycloneDX 1.7 deprecated and restructured cryptography fields from 1.6, so: a version-independent
IR plus two thin adapters. `ir.py` knows no CycloneDX field name; the two adapters are the only
files that do.

| File | What it does |
|---|---|
| [`emit.py`](../src/cbom_binary_scanner/_internal/cbom/emit.py) | `emit_cbom()` → 1.7 + 1.6 + internal JSON, all three. |
| [`ir.py`](../src/cbom_binary_scanner/_internal/cbom/ir.py) | `CbomDocument`/`CbomComponent`/`CbomOccurrence` — the version-independent representation. |
| [`compiler.py`](../src/cbom_binary_scanner/_internal/cbom/compiler.py) | The one place that reads back from asset occurrence IDs to `EvidenceRecord`s, and the one place that calls the classifier. |
| [`crypto_registry.py`](../src/cbom_binary_scanner/_internal/cbom/crypto_registry.py) (494 L) | The name → quantum-risk table, every entry citing which NIST category grounds its number. |
| [`pqc_classifier.py`](../src/cbom_binary_scanner/_internal/cbom/pqc_classifier.py) | `classify()` — a deliberately thin, stable surface over the registry. |
| [`cyclonedx_16.py`](../src/cbom_binary_scanner/_internal/cbom/cyclonedx_16.py) | The 1.6 adapter. `algorithmProperties.curve` is a free string; no `algorithmFamily` field exists. |
| [`cyclonedx_17.py`](../src/cbom_binary_scanner/_internal/cbom/cyclonedx_17.py) | The 1.7 adapter. `curve` → `ellipticCurve`, plus the new `algorithmFamily`. |
| [`cyclonedx_registry_data.py`](../src/cbom_binary_scanner/_internal/cbom/cyclonedx_registry_data.py) | 93 algorithm families + 246 curves, vendored verbatim and sorted for a stable re-vendor diff; never live-fetched. |

Two things worth calling out. **1.7 omits rather than emits invalid** —
`algorithmFamily`/`ellipticCurve` are strict enums with `additionalProperties: false`, so an IR
value outside the vendored set is dropped. That's the one real *behavioural* difference from 1.6,
not just a rename. And the **deliberate duplication**: `crypto_registry` keeps precise cited NIST
category integers (1≈AES-128 search, 2≈SHA-256 collision, 3≈AES-192, 4≈SHA-384, 5≈AES-256)
because that's what `nistQuantumSecurityLevel` wants, while X1's `QuantumRisk` stays a coarse
5-bucket ordinal for internal "worse than" comparisons.

## M6 — Dynamic ([`_internal/dynamic/`](../src/cbom_binary_scanner/_internal/dynamic/)) — wired, two collectors

**Say this plainly, because it's the easiest thing to misrepresent in either direction:** this is
reachable from `scan()` (the `dynamic=` parameter, off by default), and an observed call reaches
CycloneDX 1.6/1.7 as a `runtime-observed` occurrence at `cbom:confidence: very_high`. What it is
*not* is cross-platform. Two collectors exist — eCapture (Linux, root, no cipher suite) and Frida
(OpenSSL, unprivileged, with the cipher suite) — and a Windows **target** still cannot be launched
at all, because `PosixProcessOrchestrator` is the only `SandboxRunner` there is. ADR 0009's
addenda have the dated built / not-built splits and the substrate defects each phase's first real
run exposed — read them before planning on top of this package.

| File | What it does |
|---|---|
| [`schema.py`](../src/cbom_binary_scanner/_internal/dynamic/schema.py) | `operation` mandatory; `algorithm` optional *only* because some APIs genuinely can't expose it; every `DynamicParameters` field populated only from what the target itself reported (e.g. `EVP_CIPHER_get_nid`→`OBJ_nid2sn`). |
| [`redact.py`](../src/cbom_binary_scanner/_internal/dynamic/redact.py) | The hard secret-removal boundary. No collector may skip it. |
| [`ports.py`](../src/cbom_binary_scanner/_internal/dynamic/ports.py) | `Collector`/`SandboxRunner`/`WorkloadRunner` — keeps eBPF and Frida interchangeable rather than two special-cased paths. |
| [`orchestrator.py`](../src/cbom_binary_scanner/_internal/dynamic/orchestrator.py) | `PosixProcessOrchestrator`, named for its *host* deliberately. Lifecycle, sandbox policy, kill-tree-on-timeout, bounded event channel, audit record. |
| [`coverage.py`](../src/cbom_binary_scanner/_internal/dynamic/coverage.py) | `DynamicCoverage` → existing `CoverageFlag`s, so "not observed" is interpretable instead of a shrug. |
| [`normalize.py`](../src/cbom_binary_scanner/_internal/dynamic/normalize.py) | `DynamicEvent` → `EvidenceRecord`. |
| [`collectors/ebpf_native.py`](../src/cbom_binary_scanner/_internal/dynamic/collectors/ebpf_native.py) | Wraps stock `gojue/ecapture` in `-m keylog` mode — the spike found the negotiated TLS version is only formatted by the keylog-mode handler; text mode never prints it. Known gap: the cipher suite is resolved inside eCapture's Go struct but never logged. |

Two design commitments:

- **Secrets can't leave the collector.** A Frida script or eBPF reader is untrusted input in
  exactly the sense a parsed file is. `redact.py` is the single validation point, enforcing the
  allowlist structurally by field-name denial + length cap. `schema.py` backs it at the type
  level: *there is no field shaped to hold a secret*. The eBPF collector extends the boundary to
  disk — reads only eCapture's stdout, points the real TLS keylog file (actual traffic secrets)
  at a throwaway path, deletes it unread on detach.
- **A killed run must never look like a clean exit** — kill the whole process tree on timeout,
  mark coverage truncated.

`normalize.py` is the piece that makes M6 reach the CBOM: a resolved algorithm →
`SpecificAlgorithm`; a negotiated TLS version/suite → `ProtocolConfig`, the same type M4 uses for
*configured* TLS, distinguished only by `RUNTIME_OBSERVED` — which keeps the
configured-vs-negotiated distinction visible. Neither ⇒ `None` plus a coverage fact, because
"something cryptographic happened here" isn't an honest hypothesis.

---

## B. The orchestrator — [`_internal/pipeline.py`](../src/cbom_binary_scanner/_internal/pipeline.py) (801 L)

The one place everything runs together; read this for real control flow. Two non-obvious pieces:

- **Deferred grouping** — a single `.class` can't support cross-class resolution, so JVM classes
  collect into groups keyed by their immediate containing archive and get analyzed as a set. Same
  for `classes.dex`/`classesN.dex`, which multidex needs to resolve through one shared androguard
  `Analysis`.
- **Sibling tracking** — files indexed by parent containment, so `System.loadLibrary("crypto")`
  can be matched against an actual sibling `libcrypto.so` and routed natively.

Per-file decision order and the flag on each path:

| Condition | Result |
|---|---|
| content hash already seen | in `files_skipped`, never re-analyzed |
| no router branch matches | `UNRECOGNIZED_FORMAT` |
| VM protector detected | `ANALYSIS_BLOCKED` — N2/N3/N3b/OID never run |
| packer, no `upx` on PATH | `PACKER` + `PACKER_UNPACK_TOOL_MISSING` |
| packer, unpack fails | `PACKER` + `EXTRACT_ERROR` |
| packer, unpack succeeds | `PACKER` + unpacked bytes' findings under `…!/upx-unpacked` (depth 4, then `TRUNCATED`) |
| native, nothing found | `NATIVE_PRESENCE` + `NATIVE_USAGE_NOT_ANALYZED` + `NATIVE_NO_CRYPTO_RESOLVED` |
| JVM, nothing resolved | `MANAGED_NO_CRYPTO_RESOLVED` / `UNRESOLVED_CRYPTO_CALLS` / `MANAGED_CLASS_PARSE_FAILED` |
| JVM native delegation | `NATIVE_DELEGATION_RESOLVED` or `NATIVE_DELEGATION_LIBRARY_NOT_FOUND` |
| .NET file | `DOTNET_PROVIDED_CATALOG` / `DOTNET_NAME_DRIVEN_CRYPTO` / `UNRESOLVED_CRYPTO_CALLS` |

`DOTNET_NAME_DRIVEN_CRYPTO` deserves its own sentence as the pattern the whole project is built
around: referencing `CryptoConfig` at all means late-bound name-driven algorithm selection is
possible; the declaration-only scan can't see which algorithm; so it reports exactly that and
names no algorithm.

## C. Around the code

- **[`tests/`](../tests/)** mirrors `src/` one-for-one, backed by real compiled fixtures: real
  `.class`/`.dll` from a checked-in `CryptoUsage.java`, a real `classes.dex` from `javac`+`d8`,
  real `.so`/`.dylib`/`.a`, a UPX-packed ELF, real `.deb`/`.rpm`/`.iso`/tar, real keystores and
  certs, the official CycloneDX schemas, the real BouncyCastle manifest.
  [`tests/typing/`](../tests/typing/) is the odd one out — it asserts a *type error* still fires.
- **[`docs/decisions/`](decisions/)** — 9 numbered ADRs (phase plan, engineering standards,
  resolver evidence, one scope ADR per module). Plus per-module reference docs
  ([`pipeline.md`](pipeline.md), [`evidence-schema.md`](evidence-schema.md),
  [`ingestion.md`](ingestion.md), [`native-tiers.md`](native-tiers.md),
  [`managed-code-analysis.md`](managed-code-analysis.md),
  [`x1-knowledge-base.md`](x1-knowledge-base.md),
  [`composition-fingerprinting.md`](composition-fingerprinting.md),
  [`artifact-config-scanner.md`](artifact-config-scanner.md),
  [`cbom-emitter.md`](cbom-emitter.md)), and at root
  [`cbom-binary-scanner-architecture.md`](../cbom-binary-scanner-architecture.md) (target) and
  [`cbom-scanner-development-context.md`](../cbom-scanner-development-context.md) (rationale +
  measured ceilings).
- **`corpus/`** — real fixtures across libraries × compilers × opt levels, stripped/unstripped.
  This is what caught both the VEX-encoding gap and the `ar` routing gap.
- **[`demo/cbom_demo.py`](../demo/cbom_demo.py)** — console front-end over the public API only,
  no new deps: `scan`, `risk`, `cbom`, `matrix`, `evidence`, colour-coded by quantum risk.
- **Merge gate:** `ruff check` clean, `mypy --strict` clean, `pytest --cov` over a 90% branch
  gate — all three requiring the **full** extras set (`pip install -e ".[dev,all]"`). `mypy`
  cannot resolve `lief`/`cryptography`/`pycdlib`/`zstandard` without it, and the suite asserts
  against real installations rather than mocks by design, so a `.[dev]`-only environment
  reports 15 type errors and 33 test failures that say nothing about the code. CI's
  `minimal-deps` job separately holds the property that the *scanner* still degrades honestly
  without the extras (every optional-parser call site is gated on an `*_available()` probe
  emitting a `*_LIB_MISSING` flag).
- **Coverage is two numbers, not one.** `dynamic/orchestrator.py` and
  `dynamic/collectors/ebpf_native.py` are POSIX-only, so they're omitted from the portable
  aggregate and gated separately by CI's `dynamic-coverage` job on `ubuntu-latest`
  (`.coveragerc.dynamic`). Measured 2026-09-08: portable 92.13% on Windows / 91.72% on Linux;
  orchestrator 94% (gate 90%); eBPF collector 60% (gate 60% — a structural ceiling, its
  remaining paths need root plus a real `ecapture` binary, so treat it as a ratchet). A single
  blended figure would let either side regress behind the other's slack.
- **Some tests need `make corpus-smoke` first.** `corpus/build/` is `.gitignored` with nothing
  tracked, so it is absent on a fresh checkout and in CI; corpus-dependent tests carry
  `skipif(not _CORPUS_*.exists())` guards and skip rather than fail. On Linux without the
  corpus the suite is 912 passed / 30 skipped.

---

## D. If you only have ten minutes with the team

1. **One input, one aggregate out.** `scan(path)` → `ScanResult`, then `emit_cbom(result)` →
   CycloneDX 1.6 + 1.7 + internal JSON. Everything else is `_internal` with no stability
   guarantee.
2. **Extract, then route by content, never extension** — and routing returns a *plan*, not a
   choice.
3. **Four producer families run in parallel per file** (native tiers, managed bytecode,
   configs/certs, library fingerprints), all speaking one typed evidence currency.
4. **Confidence is a table, not a model** — each tier pinned to a measured number, and "refuse to
   over-specify" enforced by the type checker.
5. **Correlation is the product** — six findings collapse into a small asset set, composites
   decompose, the JVM↔native bridge links across modules, library versions can contradict a
   claim.
6. **Coverage flags are first-class output** — a protected binary, a missing `upx`, a locked
   keystore, an unresolvable reflective load: each is a named flag. Silence is the bug the whole
   design exists to prevent.
