# ADR 0001 — Standalone greenfield build, phase order

**Date:** 2026-08-27
**Status:** Accepted

## Decision

Build a new, standalone Python package (`cbom_binary_scanner`) implementing the proposed
architecture in `cbom-binary-scanner-architecture.md`, rather than extending QDrishti's
existing binary scanner in place. Zero import-time or runtime dependency on QDrishti.
Integration back into QDrishti happens later, as one adapter, once this package is built,
tested, and documented on its own.

Development proceeds one phase at a time, each phase ending "green" (lint, strict mypy,
coverage-gated tests, docs) before the next starts. Phase order:

0. Foundations (this ADR's sibling work) — repo, CI, typing, corpus.
1. Evidence schema + confidence scorer.
2. Ingestion & format dispatch (M0 + M1).
3. Native presence tiers N2/N3.
4. Asymmetric/PQC detection — N3b + the X1 knowledge base/signature compiler.
5. Managed code (JVM + .NET) — M2.
6. Evidence correlator — M7.
7. Output — CycloneDX emission, quantum classification — M8.
8. Time-boxed spikes (cwe_checker, Ghidra throughput, Joern-vs-synthetic, eCapture fork) —
   go/no-go memos, not shipped code.
9+. N4/N5/N6 native tiers and M6 dynamic analysis — gated on Phase 8 outcomes, not planned
    in detail yet.

## Why

- Both source docs (`cbom-binary-scanner-architecture.md`,
  `cbom-scanner-development-context.md`) agree the evidence schema and the asymmetric/PQC
  detection gap are the highest-value, most foundational pieces — hence Phases 1 and 4.
- The correlator (Phase 6) is "the product" per both docs — it needs real producer
  modules (Phases 2-5) to correlate before it can be meaningfully tested, hence its
  position after them rather than before.
- N4 (heuristics)/N5 (structural)/N6 (emulation) and M6 (dynamic) all depend on
  unvalidated infrastructure bets (`cwe_checker`, Ghidra-as-a-service, eCapture fork) —
  spiking these before committing avoids designing production code around an assumption
  that might not hold (see `cbom-scanner-development-context.md` §6.3, §6.4).

## Requirements audit substitutes for two missing documents

The originating project directive named `qdrishti_binary_scanner_architecture.md` and
`binary_scanner_architecture_comparison.md` as required reading. Neither exists anywhere
in the workspace (searched at the time of this ADR). In their place, QDrishti's real
binary-scan module (`E:\QClairVoyance\QuantShield-Code-Scanner\qdrishti\scanner\binary_scan\`)
was audited directly — see `0002-requirements-audit-of-qdrishti.md`. This is treated as
authoritative and, if anything, more reliable than a design document would have been,
since it reflects what the code actually does rather than what it was intended to do.
