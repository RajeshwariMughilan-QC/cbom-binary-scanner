# Roadmap v2 — gap closure, cross-verified

## Start here (paste this whole file as your first message in the new chat)

**Project:** a standalone Python package at `E:\QClairVoyance\binary_analyzer` — a CBOM
(Cryptography Bill of Materials) binary scanner. It statically analyzes artifacts (native
binaries, JVM/.NET managed code, archives/packages, certs/keystores/config files) and emits
typed evidence through a correlator into a CycloneDX 1.6/1.7 CBOM. Never imports from or
depends on any sibling QDrishti codebase — standalone only. This file is self-contained:
everything you need to start working is below, plus the repo itself.

**Standing engineering rules (non-negotiable, apply to every future phase, not just this one):**
- `mypy --strict` (`python -m mypy`, no args — config already points at `src`+`tests`) must
  stay clean on the whole package. `ruff check .` must stay clean. `ruff format --check .`
  should be driven to clean too (see Phase 0 below — it isn't, right now).
- `pytest` (`python -m pytest -q`) must pass at the 90% line+branch coverage gate, aggregate.
  Install `.[dev,all]`, not `.[dev]` — every gate needs the full optional-dependency set
  (see pyproject.toml's `all` extra). Coverage is **two** metrics: the portable aggregate,
  plus a separate Linux-only gate for `dynamic/orchestrator.py` (90%) and
  `dynamic/collectors/ebpf_native.py` (60%, a root/eBPF-bound ceiling) via
  `.coveragerc.dynamic` and CI's `dynamic-coverage` job.
- All input is hostile: no `eval`/`pickle`/`shell=True`; validate archive member paths resolve
  inside the target dir; check declared sizes before decompressing, not after; no unbounded
  allocation from attacker-controlled fields; bound every new scan/parse the same way
  `dispatch/router.py`'s `_SCAN_WINDOW_BYTES` already bounds native byte-scanning.
- Plan first (enter plan mode) for any non-trivial change; get explicit approval before
  implementing. No stubs — deferred work either isn't started, or raises `NotImplementedError`
  with a reason, never a silent empty/default.
- Real fixtures over synthetic ones, wherever feasible — this project's whole track record
  (BouncyCastle jars, real compiled OpenSSL/wolfSSL/etc. builds, real Debian/Ubuntu `.deb`
  packages, a real live Let's Encrypt cert, a real installed JDK's `java.security`) is built on
  "verify against real ground truth," not hand-built byte strings, and every place a hand-built
  fixture WAS still used is honestly documented as a stated limitation, not silently passed off
  as equivalent.
- Before integrating any external tool: verify its real license and real integration shape
  yourself (in-process importable library vs. subprocess/CLI vs. GPL/copyleft) — don't trust a
  tool's reputation or a gap-analysis document's recommendation at face value. Part 2 below is
  the template for how this project already does that (and it's already caught two wrong
  recommendations along the way: `cve-bin-tool` for SCA, rejected for GPL-3.0; `cbomkit-theia`
  for M4, rejected for an architectural mismatch even though its license was clean).
- **Never `git commit` unless the user explicitly asks.** This rule still stands. What has
  changed since it was written: the repo *is* now initialized on `main` with commits, so a
  clean `git status` is normal rather than a sign someone broke the rule. Ask before
  committing; don't infer permission from the fact that history exists.

**How this document was produced:** an external gap-analysis document
(`cbom_scanner_context.md`, referred to below as "the source doc") was fed in and the
instruction was explicitly "don't follow the doc blindly — cross-verify and plan accordingly."
Every factual claim in it was checked directly against this repo's real code, and every tool
it proposed integrating was independently researched for license and architecture — not
trusted uncritically. Corrections are called out explicitly below where its claims didn't
hold up. Also read `cbom-binary-scanner-architecture.md` and `docs/decisions/` (ADRs
0001-0008) for the full design history behind everything summarized here.

## What's actually built today (verified against the repo, not assumed)

> **Status note (updated 2026-09-08).** This section described the repo *before* the
> phased plan in Part 3 was executed. Phases 0, 1, 2 and 3 have since shipped, so the
> "not built" list below no longer holds. It is corrected in place rather than left to
> mislead; the per-phase sections in Part 3 carry their own status markers.

M0 (ingestion/extraction), M1 (format dispatch), M2 (managed-code JVM+.NET resolvers), M3
(native N2/N3/N3b/OID tiers), M4 (artifact/config scanner — certs, keystores, java.security,
OpenSSL config, Android Network Security Config, Spring Security/Boot config), M5
(composition/library fingerprinting — 9 native libraries + BouncyCastle), M7 (evidence
correlator — rules 2/4/5/6, plus narrow forms of rules 1 and 3), M8 (CBOM emitter — CycloneDX
1.6/1.7 + PQC classifier).

Also built since this document was written:

- **Android DEX analysis** (Phase 1) — `managed/dex_resolver.py` on `androguard`; routed via
  `AnalyzerTarget.MANAGED_DEX`. Bounded DEX crypto-factory resolution, not comprehensive
  Android crypto analysis: it handles `const-string`, `move-result`, return values and
  selected `invoke` patterns, multidex grouping, reflection recognition, same-class native
  delegation, and JNI-to-sibling-`.so` linkage by filename. It does **not** model general
  Dalvik register movement (`move-object`), full CFG/basic blocks, object fields, builders,
  arrays, or obfuscated strings, and does not yet extract Android Keystore parameter
  semantics (purposes, key size, curve, block modes, paddings, auth requirements,
  hardware-backed status).
- **Mach-O parsing** (Phase 2) — `native/macho.py` on `lief`; linked libraries and imported
  symbols. Structural only, no call-site semantics.
- **X1 profile breadth** (Phase 3) — 11 → 26 profiles. Still a curated starter knowledge
  base, and the profile *compiler* remains unbuilt, so profiles are still wired to
  consumers by hand rather than generated from one source of truth.
- **M6 foundation** — the dynamic-analysis substrate (event schema, redaction boundary,
  ports, coverage model, normalizer, POSIX orchestrator) plus one collector
  (eCapture/eBPF TLS, Linux-only). **Not** wired into the public `scan()` flow: there is no
  `observe()` API, plan builder, workload runner, collector lifecycle attachment, or
  dynamic-to-CBOM provenance path. "M6 platform exists" ≠ "runtime CBOM analysis works".

Still not built: N4 (code heuristics), N5 (structural matching — the architecture doc labels
this "planned for v2"), N6 (behavioral emulation), native call-graph/reachability, native
argument recovery, WASM semantic analysis, whiteout-aware container layer merging, and the
X1 profile compiler.

## Part 1 — Verifying the source doc's factual claims

> **Historical.** This is the audit as run on the day this document was written. Several rows
> record conditions that have since been fixed by Phase 0 and Phase 3 — the profile count is
> now 26, `ruff format --check .` is clean, and both stale-docstring bugs are corrected. Kept
> as the record of how the verification was done, not as a current defect list.

Re-checked directly against the code before trusting any of it:

| Claim | Verified? | Note |
|---|---|---|
| "11 detection profiles" | **Confirmed** | `x1/profiles.py`'s `ALL_PROFILES` — exact match, same 11 names. |
| "`ruff format --check` fails on 15 files" | **Confirmed exactly** | `python -m ruff format --check .` → "15 files would be reformatted, 162 files already formatted", right now. |
| "Public `scan()` says managed code is not analyzed" | **Confirmed — real bug** | `src/cbom_binary_scanner/__init__.py`'s `scan()` docstring literally says "Managed-code files (JVM/.NET) are recognized and routed but not yet analyzed (Phase 5)" — stale; M2 has been built, tested, and gate-green for a long time. **Fix this first, it's a 2-minute doc-drift bug, not a design question.** |
| "`docs/pipeline.md` says the same" | **Confirmed** | Its per-file coverage-flag table still lists `MANAGED_NOT_YET_ANALYZED` as the flag for every managed-code file, unconditionally — needs the same correction. |
| "Repository not initialized... branch is `master`, CI targets `main`" | **Confirmed, but not a bug** | Matches `git status`. This project's standing rule this entire engagement has been "never commit unless explicitly asked" — nothing has been committed on purpose. This is a **user decision** (when to make the first commit and reconcile `master`/`main`), not an autonomous fix — flag it to the user, don't just do it. |
| "Container analysis is not filesystem-aware" (layer merging) | **Confirmed, but already honestly documented** | `ingest/extract.py`'s own module docstring already states this exact limitation explicitly ("OCI/Docker container-image *layer merging* ... stays out of scope ... files are all still reached, just not presented as one merged view") — this is a known, deliberate, already-flagged scope boundary, not a silent gap the way the source doc's framing implies. Real limitation (a file deleted in a later layer can still produce a stale finding from an earlier layer), but already on record. |
| "No .NET reflection analysis (Activator, Type.GetType)" | **Confirmed** | Grepped `managed/dotnet_resolver.py`/`dotnet_metadata.py` — no reflection handling exists, matching the JVM side's own `reflection.py` equivalent (which DOES exist for JVM, at `Class.forName` unresolved-risk level only). |
| "Correlation groups mostly by hypothesis name... potential false merging" | **Plausible, worth a closer look before acting** | `collapse.py` does group by `(hypothesis type, hypothesis name)` — genuinely coarse. Whether this causes *real* false merges in practice (vs. a theoretical risk) hasn't been measured against a real corpus with the specific ambiguous cases the source doc describes (RSA-for-cert-verify vs. RSA-for-data-encryption). Treat as a real, not-yet-quantified risk, not a confirmed bug. |
| "Optional dependencies create capability variability... needs a capability preflight" | **Confirmed as a real, currently-missing feature** | Every optional-dependency degrade (`RPM_LIB_MISSING`, `ISO_LIB_MISSING`, `CRYPTO_LIB_MISSING`, `YAML_LIB_MISSING`, ...) is real and already reported per-scan via `CoverageFlag`, but there's genuinely no pre-scan "what can this installation even do" preflight API yet. |

## Part 2 — Tool-by-tool build-vs-integrate verification

The source doc's Part 2 recommends replacing several hand-built subsystems with external
tools. Every one was independently re-verified for license and *architectural* fit — the
same standard this project has already applied twice this engagement (`cve-bin-tool` and
`cbomkit-theia` were both investigated and rejected as *runtime* dependencies for concrete,
cited reasons — see ADR 0007/0008). The decisive architectural question every time is:
**does it run in-process as an importable Python library (findings flow straight into our
own `EvidenceRecord` pipeline), or does it require a subprocess/external binary (findings
arrive pre-packaged, foreign to our confidence/correlation model)?**

| Tool | License (verified) | Integration shape (verified) | Verdict |
|---|---|---|---|
| **unblob** | MIT (confirmed via its own `LICENSE` file) | Python library + CLI, in-process usable. Maintained by ONEKEY, 30+ formats. | **Good integration candidate for archive/firmware extraction** — clean license, real breadth (SquashFS/ext/UBIFS/CPIO/Android images this project doesn't parse today), genuinely commodity work. Still needs sandboxing/resource-bounding since it's now processing untrusted bytes with a much larger parser surface than this project's own narrow extractors — run as a bounded subprocess/worker even though the library itself is in-process-capable, precisely because its parser breadth is also a larger attack surface against hostile input. |
| **LIEF** | Apache-2.0 (confirmed via `LICENSE`) | `pip install lief`, genuine in-process Python bindings (not a CLI wrapper) — actively maintained (commits within the last month at verification time). | **Strong integration candidate.** This is architecturally the *best* case of any tool investigated this engagement — real Python API, findings can flow directly into `EvidenceRecord` construction with no subprocess/adapter translation layer at all. Real candidate to replace/extend the hand-written ELF/PE parsers and to add Mach-O (a genuine, currently-zero-coverage gap) without writing a Mach-O parser from scratch. |
| **capa** (`flare-capa`) | Apache-2.0 (confirmed) | `pip install flare-capa`, real Python library (`import capa`), not CLI-only. Rule set (`capa-rules`) is a separate fetch, similar in spirit to this project's own corpus-fixture-fetch precedent. | **Reasonable supplementary-signal candidate**, exactly as the source doc frames it — capability hints and packer/anti-analysis signals feeding LOW/MEDIUM-confidence evidence, never the CBOM authority. In-process, so no subprocess-translation cost. |
| **Androguard** | Apache-2.0 (confirmed) | `pip install androguard`, in-process Python, actively maintained (May 2026 commits at verification time), has a dedicated `dex-parser` sub-project. | **Strong integration candidate for Android DEX** — the single highest-value, most "straightforward engineering" gap named in the source doc (Android is a major real-world binary ecosystem this project currently cannot see into at all beyond `DEX_USAGE_NOT_ANALYZED`). In-process parsing, this project's own crypto *resolver* logic (mirroring the JVM resolver's `Cipher.getInstance`/`MessageDigest.getInstance` pattern) still gets built in-house on top of it — same "integrate the parser, keep the crypto semantics ours" split this project already applies everywhere. |
| **Ghidra** | Apache-2.0 (confirmed, NSA project) | Headless CLI (`analyzeHeadless`), NOT an in-process Python library — script-driven, JVM-based. Has a real `-analysisTimeoutPerFile` flag, though GitHub issues confirm it doesn't always reliably stop true infinite loops during auto-analysis (a real, cited limitation, not assumed). | **Optional deep-tier candidate only, exactly as the source doc frames it — never a default path.** Subprocess-shaped (like `cbomkit-theia`), heavyweight (a full JVM + analysis database per invocation), and its timeout enforcement has documented edge-case gaps — this raises the same "hostile-input resource bound" concern `cbomkit-theia`/`cve-bin-tool` did. Only justified for a small, deliberately-selected set of ambiguous native files (N4/N5-flagged candidates), never the default per-file path, and needs its own hard wall-clock/process-level kill (not just its own `-analysisTimeoutPerFile`) given the confirmed timeout gap. |
| **Frida** | wxWindows Library Licence v3.1 (confirmed — NOT GPL) | `pip install frida`/`frida-tools`, Python bindings exist, but the actual instrumentation model is inject-into-a-running-process (dynamic analysis, not static parsing) — architecturally a different category from every tool above. | **License is fine** (wxWindows is an LGPL-style license with an explicit linking exception permitting proprietary use — the same category concern that killed `cve-bin-tool`'s GPL-3.0 does NOT apply here). But Frida is irrelevant to *this* roadmap's near-term phases — it only matters once M6 (dynamic analysis) is actually being built, which this document deliberately sequences last (see Part 3). Don't evaluate it seriously until M6's own feasibility gate (already planned, see below) says dynamic analysis is worth doing for a given artifact class. |

**Net correction to the source doc's framing:** it's right that these are mostly real,
implementable, license-clean options — but it understates how much the *in-process vs.
subprocess* distinction should drive sequencing. LIEF and Androguard are the two highest-value,
lowest-friction integrations (real Python libraries, Apache-2.0, active maintenance) and
should come before unblob/capa (still good, but lower urgency) and well before Ghidra/Frida
(both real but heavyweight, deliberately-optional, last-resort tiers this project's own
established pattern says to gate behind real evidence of need — same reasoning ADR
0004/0005/0007 already used for Joern, rule 1/3, and `cve-bin-tool`/`cbomkit-theia`).

## Part 3 — The actual phased plan

### Phase 0 — immediate, no-planning-needed fixes — **DONE**
1. Fix `scan()`'s docstring in `src/cbom_binary_scanner/__init__.py` (remove the stale
   "not yet analyzed (Phase 5)" claim — M2 is built).
2. Fix `docs/pipeline.md`'s per-file coverage-flag table (same stale claim).
3. Run `ruff format .` (not just `--check`) on the 15 currently-unformatted files and confirm
   `ruff format --check .` goes clean — a real, currently-failing CI gate component per the
   source doc's own correct observation.
4. **Ask the user** (don't decide unilaterally) whether/when to make the first git commit and
   reconcile the `master`/`main` branch-naming mismatch with CI's expectations — this is a
   one-time, consequential decision outside an autonomous session's authority.

### Phase 1 — Android DEX analysis — **DONE** (bounded factory resolution; see the status note above for what it does not cover)
Per the source doc's own "straightforward engineering" framing, independently confirmed:
Android is a major binary ecosystem with currently zero code-level crypto visibility
(`DEX_USAGE_NOT_ANALYZED` fires and stops there). Build on `androguard` (Apache-2.0,
in-process, verified above) for DEX parsing/method access, and build this project's own
crypto resolver on top — mirroring the JVM resolver's exact pattern
(`Cipher.getInstance`/`MessageDigest.getInstance`/`Signature.getInstance` call-site
resolution, Android Keystore API recognition, JNI-to-bundled-`.so` linkage reusing the
existing native-delegation-bridge pattern from `managed/native_delegation.py` and
correlator rule 4/`link.py`). This is the single highest-value phase on this list.

### Phase 2 — Mach-O support via LIEF — **DONE** (imports/libraries only, no call-site semantics)
Currently zero Mach-O parsing exists — macOS/iOS native binaries are recognized at best,
never structurally analyzed. `LIEF` (Apache-2.0, in-process, verified above) is a strong,
low-friction way to add this without hand-writing a third native-format parser from
scratch, while keeping this project's own `EvidenceRecord`-emission and API-marker/hardware-
instruction logic exactly as it is today (LIEF replaces *parsing*, not *crypto semantics*,
per this project's established "integrate the parser, keep the semantics" split).

### Phase 3 — Profile/library-fingerprint breadth expansion — **PARTIALLY DONE** (11 → 26 X1 profiles; library fingerprint set unchanged, profile compiler not built)
The source doc's "first expansion set" (RSA-PSS/RSA-OAEP, ECDSA+ECDH as operation-level
identities, P-384/P-521/X448/Ed448, more DH groups, SHA-1/384/512, ChaCha20-Poly1305,
ML-KEM-512/1024, ML-DSA-44/87, SLH-DSA) is real, concrete, and directly PQC-migration-
relevant — this is exactly the kind of "expand X1's hand-curated table with real, cited
sources" work M5/M8 already established the pattern for (real OIDs, real cutover versions,
never guessed). Also: expand M5's library-fingerprint list per the source doc's real,
concrete suggestions (LibreSSL, AWS-LC, libgcrypt, Crypto++, nettle — all real, independently
verifiable native libraries with their own version-banner formats to research the same way
M5's nine libraries were).

**Status**: X1 profile breadth is done — 15 new profiles landed (11 -> 26; see
`docs/x1-knowledge-base.md`'s "gap-closure Phase 3" section for the full list, real corpus
confirmations, and one remaining honestly-documented negative result: SHA-1's constant
marker). P-384 was already covered by the original 11, so only P-521/X448/Ed448 were new.
SLH-DSA landed as one representative profile (`SLH_DSA_SHA2_128S`) — its OID is confirmed
against a purpose-built real OpenSSL 3.5.8 fixture (the corpus's own OpenSSL build predates
SLH-DSA support), not left as an unconfirmed gap. The other 11 FIPS 205 parameter-set
variants remain a real, tracked follow-up, not silently closed out. The "ECDSA+ECDH as
operation-level identities"
item is still explicitly scoped out (see that doc section for why). **M5's library-
fingerprint expansion (LibreSSL/AWS-LC/libgcrypt/Crypto++/nettle) has not been started** —
a separate scope, deferred to its own session per the plan this phase was executed under.

### Phase 4 — Correlation quality: quantify before changing
Before acting on "correlation groups too coarsely" (Part 1's table — a *plausible but
unquantified* risk), build a small measurement pass: run the existing pipeline against a
real corpus with artifacts that have genuinely distinct same-named-algorithm uses (e.g. a
JVM jar with both a TLS certificate's RSA key and an unrelated RSA-based data-encryption
call site) and check whether `collapse.py`'s current grouping actually conflates them. If it
does, that's the evidence to design a richer grouping key (operation + containment + call
chain, per the source doc's proposal) against — don't build it speculatively first.

**Status: measured, concluded, done — no grouping-key change made.** Two real findings,
both confirmed directly (`tests/_internal/correlator/test_collapse.py`,
`tests/_internal/cbom/test_compiler.py`), not assumed:

1. **This doc's own illustrative example doesn't apply.** A certificate's RSA key becomes a
   whole `CertificateMaterial` hypothesis (name = the cert's subject DN); a JVM RSA call
   site becomes a `SpecificAlgorithm(name="RSA")` hypothesis. `collapse.py`'s key is
   `(type(hypothesis), hypothesis_name)` — different types can never share a bucket, so
   cert-vs-call-site literally cannot conflate under the current design, regardless of any
   name coincidence. Confirmed with a direct test, not argued from the code alone.
2. **The real collision case — two operationally-unrelated `SpecificAlgorithm(name="RSA")`
   `CALL_SITE` records (e.g. one encrypting user data, an unrelated one validating a
   license signature) — does conflate**, exactly as the coarse key would predict. But this
   matches architecture doc §11 rule 5's own explicit intent ("one algorithm used in fifty
   places is one asset with fifty occurrences, not fifty assets") — the goal was never "no
   merging," it's not losing the ability to tell occurrences apart. Traced the actual
   consumer path: `cbom/compiler.py` already joins `CryptographicAsset.occurrences` back to
   the original `EvidenceRecord`s and emits each one's distinct `Location`/function as a
   separate CycloneDX `occurrences[]` entry — confirmed empirically, both real occurrences
   (distinct containment paths and symbols) survive fully into the final CBOM output even
   though the intermediate `CryptographicAsset` itself discards that detail. **No
   grouping-key surgery was warranted or made** — the thing the roadmap worried about
   (silently indistinguishable merged findings) doesn't actually happen at the point a
   consumer reads the output.

**Follow-up, done**: the measurement above only checked `Location`/symbol survival, not
`evidence_type`/`producer_module` — those *were* being dropped at `compiler.py`'s
`_to_occurrence()`, so two merged occurrences could still look identical on "was this static
or dynamically observed, and which module found it" even though their location already
distinguished them. Fixed: `CbomOccurrence` now carries both fields through from the source
`EvidenceRecord`; the internal JSON view exposes them as normal typed fields, and the
CycloneDX 1.6/1.7 adapters pack them into the schema's genuine free-text `additionalContext`
field (confirmed against both vendored schemas — `occurrences[]` itself is
`additionalProperties: false`, so a custom `cbom:`-style property isn't schema-legal there
the way it is at component level; `additionalContext` is the real, schema-native answer).
Net result: merging assets by hypothesis now provably never loses a finding — every
occurrence's location, symbol, evidence type, and producer module all survive into the final
emitted CBOM.

### Phase 5 — M6 Dynamic Analysis — **FOUNDATION DONE, NOT INTEGRATED** (see ADR 0009 and its addendum)
As already discussed in this engagement before this document was written: M6.0 (the
feasibility gate — deciding per-artifact-class whether dynamic analysis is even attemptable,
per the architecture doc's own table) should be the first, small, scoped deliverable, not the
full M6 pipeline. Frida (wxWindows license, verified clean above) is the concrete
instrumentation candidate once the gate says a given artifact class is worth attempting —
but do not evaluate or integrate it before the gate itself exists and has run against real
artifacts.

### Explicitly deferred / lower priority, and why
- **unblob/capa integration** — both real, clean, license-verified candidates, but lower
  urgency than Phase 1/2's zero-coverage gaps (DEX, Mach-O). Worth doing, just not first.
- **Ghidra as an optional deep native tier** — real and useful eventually, but heavyweight and
  its own timeout enforcement has a confirmed edge-case gap; only worth the integration cost
  once N4/N5 (still unbuilt) produce enough "ambiguous, worth deep analysis" candidates to
  justify it — building the selector before N4/N5 exist would be the same "build for evidence
  that doesn't exist yet" mistake ADR 0004/0005/0007 already warn against.
- **N5 structural matching** — the architecture doc itself calls this "planned for v2";
  nothing in this session's re-verification found new evidence to pull it forward ahead of
  Android/Mach-O.
- **Full container layer-merging (whiteout-aware)** — a real, already-documented limitation,
  not a silent one; worth fixing eventually but every layer's files are still reached today
  (just not deduplicated against later overwrites), so it's a precision improvement, not a
  coverage hole.
- **Cloud/infra config scanners (Kubernetes, Terraform, KMS clients, Nginx/Envoy/HAProxy,
  SSH/IPsec/WireGuard)** — all real, valid targets the source doc names, but each needs its
  own real-format research the way M4's Stage 3 (Android/Spring) got this session, not a
  batch guess. A real follow-up phase, sequenced after Phase 1-2's zero-coverage gaps close.

## Standing rules for whoever picks this up next
Same as every phase before it in this project: plan before implementing non-trivial work
(use plan mode), verify every "we should integrate X" claim against X's real license and
real integration shape before committing to it (don't trust a gap-analysis document's tool
recommendations at face value — this document's own Part 2 is the template for how to do
that), use real fixtures over synthetic ones wherever feasible, run the full gate (`ruff
check .`, `ruff format --check .`, `python -m mypy`, `python -m pytest -q` at the 90%
coverage gate) before calling anything done, and never `git commit` unless explicitly asked.
