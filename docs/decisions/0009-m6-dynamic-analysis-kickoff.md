# ADR 0009 — M6 dynamic analysis: Phase 8 gate cleared, Phase 9 kicked off

**Date:** 2026-09-03
**Status:** Accepted

## Decision

ADR 0001 gated M6 (dynamic analysis) behind Phase 8's time-boxed spikes, explicitly as
"go/no-go memos, not shipped code," with M6 itself as "Phase 9+, gated on Phase 8 outcomes,
not planned in detail yet."

The eCapture-fork spike — the specific prerequisite for M6's native-Linux collector path —
has now been run and produced a **Go** result: see `docs/spikes/0001-ecapture-fork-spike.md`.
Live-tested against a real kernel (uprobes, BTF) and a real OpenSSL 3.0.13 process, then
verified by source inspection that the algorithm-metadata this module needs (negotiated
cipher ID, TLS version) is already resolved and already partially wired end-to-end in
eCapture's own code — the specific risk the spike existed to catch did not materialize.

Phase 9 (M6) is therefore active, starting from Phase 1 of the collector-agnostic module
design below — not the original architecture doc's M6.0-M6.11 numbering, and not the interim
"Final plan" draft as originally written, but the version produced by merging both: eBPF
(eCapture fork) stays primary for Linux native (the case Frida cannot cheaply reach — see the
spike), Frida is primary everywhere else and the Linux fallback for dynamically-linked
targets, and the full phase list (0-8, orchestration through research lanes) is recorded in
this session's plan rather than restated here.

## What actually shipped in this pass (Phase 1 only)

`src/cbom_binary_scanner/_internal/dynamic/`:

- `schema.py` — the canonical event contract (`DynamicEvent`, `DynamicParameters`,
  `RuntimeLocation`, `WorkloadSpec`). Mandatory `operation`, optional-only-when-the-API-can't-
  expose-it `algorithm`, every parameter nullable, `dedup_key()` per the
  `(process, module, location, operation, parameters)` rule. `WorkloadSpec.peer` defaults to
  `"stub-tls"`, restoring the original architecture's fake-TLS-peer component (M6.7) that an
  earlier draft of the merged plan had silently dropped.
- `redact.py` — the hard secret-removal boundary. `validate_raw_agent_event` rejects a raw
  collector payload containing a forbidden field name (key/secret/plaintext/ciphertext/iv/
  nonce/password/token/...) or a blob-shaped value (any string over 256 chars, any raw bytes
  at all), recursively, before it can become a `DynamicEvent`. Rejection messages never echo
  the offending value.
- `ports.py` — `Collector` / `SandboxRunner` / `WorkloadRunner` protocols, so eBPF and Frida
  are interchangeable `Collector` implementations for the same native target rather than two
  special-cased code paths. Nothing implements these yet.
- `coverage.py` — `DynamicCoverage` (the M6.10 fact sheet: process tree, modules loaded,
  per-hook collector attribution, event/drop counts, `truncated`) and `coverage_flags_for`,
  mapping it onto new `evidence.CoverageFlag` members rather than a parallel flag vocabulary.

`evidence.py` gained six new `CoverageFlag` members (`DYNAMIC_NOT_ATTEMPTED`,
`DYNAMIC_BLOCKED_BY_HOST_PRIVILEGE`, `DYNAMIC_STATIC_LINK_REQUIRES_EBPF`,
`DYNAMIC_ATTACH_FAILED`, `DYNAMIC_TIMEOUT_TRUNCATED`, `DYNAMIC_AGENT_CRASHED`,
`DYNAMIC_EVENT_DROPPED`) — no other schema change, per the existing "how to add a coverage
flag" procedure in `docs/evidence-schema.md`. `SpecificAlgorithmTier.RUNTIME_OBSERVED` and its
`Confidence.VERY_HIGH` scoring already existed from Phase 1 and needed no change.

Green: `ruff check` clean, `mypy --strict` clean, full suite 902 passed / 3 skipped, 92.10%
branch coverage (gate 90%).

## What is explicitly not built yet

No collector (`ebpf_native.py`, `frida_native.py`, `clr_profiler.py`, ...), no orchestrator,
no sandbox/isolation implementation, no `plan.py` (`DynamicPlanBuilder`), no `normalize.py`
mapping a `DynamicEvent` into an `EvidenceRecord`, nothing wired into `scan()`. Phase 0
(sandbox/orchestration, including the kill-tree and truncated-coverage acceptance gate) is the
next piece of shipped code, ahead of any real collector.

## Why

- Matches ADR 0001's own discipline: a phase only starts once its gate clears, and the gate
  here was specifically "prove the eCapture path retargets before designing production code
  around it" — which is now proven, not assumed.
- Building the event contract and redaction boundary first, independent of any collector,
  means Phase 0/2 target one stable interface instead of each collector inventing its own
  event shape — the same reasoning ADR 0001 gave for sequencing the (static) evidence schema
  (Phase 1) ahead of the producer modules that fill it.
