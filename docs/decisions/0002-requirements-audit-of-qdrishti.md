# ADR 0002 — Requirements audit of QDrishti's binary scanner

**Date:** 2026-08-27
**Status:** Accepted — feeds Phase 1's evidence schema design directly.

## Why this exists

Two documents named as required reading in the originating project directive
(`qdrishti_binary_scanner_architecture.md`, `binary_scanner_architecture_comparison.md`)
do not exist in the workspace. Rather than proceed without them, QDrishti's real code was
audited directly at
`E:\QClairVoyance\QuantShield-Code-Scanner\qdrishti\scanner\binary_scan\`. This ADR
records the findings that constrain the new package's evidence schema (Phase 1). It is a
requirements source, not a design to extend — this project does not import or depend on
any of the code described here.

## Module inventory (12 files, ~3,660 lines, 61 tests)

`scanner.py` (orchestrator/dispatch), `resolver.py` (bytecode → synthetic-source crypto
resolution), `classfile.py` (JVM `.class` parser), `native_presence.py` (ELF/PE/Mach-O
presence lens), `archive.py` (jar/war/ear walker), `container_image.py` (OCI image
extractor), `dotnet_pe.py` (ECMA-335 metadata parser), `go_buildinfo.py` (Go buildinfo
recovery), `obfuscation.py` (structural obfuscation detector), `registry.py`
(skopeo/docker wrapper), `sca.py` (dependency → capability mapping).

## Evidence-basis tiers (categorical, ranked)

```
call-site (4) > declaration+usage (3) > declaration+textual-reference (2) > declaration-only (1)
```
Two tiers held **outside** the rank order: `library-declared` (weakest — explicitly
excluded from scoring, "WEAKEST tier; excluded from scores", `core.py:329`) and
`reached-via-abstraction` (callgraph-derived, `callgraph/engine.py:225`).

No numeric confidence score exists anywhere in this code today.

## Coverage / honesty flags (~25, all `cbom:coverage:*` string keys)

Full enumeration lives in the audit transcript; categories: truncation-budget-hit,
unrecognized/unparseable format, missing optional dependency (degrades loudly, never
crashes), unsupported payload encoding, presence-only-never-usage lenses, obfuscation
detected, unresolved reflective/factory calls, per-format identification tags.

**Phase 1 exit gate:** every one of these must be constructible as a `CoverageFlag` in the
new schema, verified by a dedicated representability test — not just "the new schema
looks like it could express this."

## Finding shape (today: untyped dicts)

Common fields: `file, line, algorithm, operation, evidence_basis, code, finding_type,
detection_method/language`. Optional: `mode, library, oid, curve, crypto_type,
quantum_safe, key_size, cnsa_approved, deprecated, provider_internal, provider_library,
observed_provider, provided_by_*`. The new `EvidenceRecord` (Phase 1) must be a superset
of this field set.

## Invariants to preserve, not silently regress

- **Strict adjacency binding** (`classfile.py`): `ldc "X"` binds only to the *very next*
  instruction; any intervening instruction clears the pending binding. Proven by
  `test_strict_ldc_invoke_adjacency`. Carried forward explicitly in Phase 5.
- **Provider/consumer demotion**: a crypto library's own internal use of its own
  primitives must not be scored as "application usage" of crypto. Proven by
  `test_provider_internal_crypto_demoted_app_usage_scored` and siblings. Carried forward
  explicitly in Phase 5.
- **Obfuscation is detected, never reversed** — explicit prior decision
  (`obfuscation.py:2-5`: "We do NOT deobfuscate (arms race, fragile, legally gray)").
  Carried forward as-is.

## Known gaps this project should close, not repeat

- Hardware crypto instructions (AES-NI, ARMv8 crypto extensions) leave **no fingerprint
  at all** in the current native lens (`native_presence.py:65-66`). Phase 3 closes this.
- Zero asymmetric/curve/PQC constant matching exists today — `native_presence.py` covers
  only symmetric algorithms and hashes. Phase 4 closes this; it's the single
  highest-priority gap per both source docs.
- The 4,000-call reconstruction cap in `resolver.py` (`resolver.py:307-317`) truncates
  with only a log line, no coverage flag reaching the CBOM — a live violation of the
  module's own honesty contract. Not inherited: every bounded operation in this project
  emits a coverage flag on hitting its limit, from Phase 2 onward, by construction.

## Supported formats (baseline, not a ceiling)

`.class`, `.jar/.war/.ear/.zip/.aar` (nested, depth-bounded), compiled Go executables,
managed .NET PE, native ELF/PE/Mach-O, Docker/OCI image tars, `.nupkg`, non-container
release tar bundles, `.appx/.msix`, `.deb` (gzip/xz/bz2 only — zstd unsupported),
`.iso`/`.rpm` (optional-dependency-gated). Phase 2's routing exception table generalizes
the correct cases (e.g. `CAFEBABE` Java-class-vs-Mach-O-fat-binary disambiguation) rather
than re-deriving them from scratch.
