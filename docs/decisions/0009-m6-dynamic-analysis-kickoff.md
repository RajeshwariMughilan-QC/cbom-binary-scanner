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

> **Superseded in part — see the addendum at the end of this ADR.** The list in this section
> was accurate on 2026-09-03 and is kept as the dated record it is. Several items have since
> shipped; do not plan against this paragraph.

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

## Addendum — 2026-09-08

> **Superseded in part — see the second addendum below (2026-09-17).** Its
> "Still not built" list and its open acceptance criterion were accurate on
> 2026-09-08 and are kept as the dated record they are. Do not plan from them.

Recorded here rather than by editing the sections above, so the 2026-09-03 decision stays
readable as what was actually decided then.

**Since shipped**, contradicting "What is explicitly not built yet":

- `orchestrator.py` — `PosixProcessOrchestrator` and `SandboxPolicy`: launch, wall-clock
  budget, `setsid` + `killpg` kill-tree, CPU/memory/process rlimits, `BoundedEventChannel`,
  `AuditRecord`. Phase 0's acceptance gate (kill-tree, truncated coverage) is met.
- `normalize.py` — `DynamicEvent` → `EvidenceRecord`.
- `collectors/ebpf_native.py` — the first collector: stock `gojue/ecapture` in `-m keylog`
  mode. Observes the negotiated TLS **version** only; the cipher suite is resolved inside
  eCapture's Go struct but never logged, so it does not reach us. Keylog files are never
  read and are deleted.

**Still not built** (the accurate version of that list): no `plan.py`
(`DynamicPlanBuilder`), no public `observe()` API, no `WorkloadRunner` implementation, no
collector lifecycle attached to the orchestrator, no dynamic result merged into
`ScanResult`, no dynamic→static correlation path, no CycloneDX occurrence/provenance
integration, and no Frida / JVM / CLR / Windows collectors. **M6's platform exists; M6
end-to-end runtime CBOM analysis does not.**

### Corrections to this ADR's own claims

- It says `evidence.py` "gained six new `CoverageFlag` members" and then lists **seven**.
  Seven is correct.
- "`ports.py` — ... Nothing implements these yet" no longer holds:
  `PosixProcessOrchestrator` implements `SandboxRunner` and `EbpfNativeCollector`
  implements `Collector`. `WorkloadRunner` still has no implementation.
- The "Green:" line records 902 passed / 3 skipped / 92.10% as of 2026-09-03. Current
  measured state, on two platforms, is below. It is reported as **two** coverage numbers
  because `orchestrator.py` and `collectors/ebpf_native.py` are POSIX-only and are omitted
  from the portable aggregate (`[tool.coverage.run] omit`):

  | Gate | Windows | Linux (CI-equivalent, no corpus) |
  |---|---|---|
  | Full suite | 919 passed, 16 skipped, 92.13% | 912 passed, 30 skipped, 91.72% |
  | `dynamic/orchestrator.py` | not executable | 94% (gate 90%) |
  | `dynamic/collectors/ebpf_native.py` | not executable | 60% (gate 60%) |

  The eBPF collector's 60% is a structural ceiling, not slack: the remaining paths need
  root *and* a real `ecapture` binary. Treat that gate as a ratchet.

### Defects found in this substrate on 2026-09-08

Found by executing the Linux-only code rather than reading it — the portable test run
cannot reach any of it.

1. **Tests could not fork at all.** `_GENEROUS_POLICY` set `max_processes=32`, and
   `RLIMIT_NPROC` is scoped by the kernel to the *real uid* across the whole system, not to
   the launched tree (as `SandboxPolicy`'s docstring already noted). On a host whose uid
   already owned ~110 tasks the limit was pre-exceeded, so `sh` died with "Cannot fork"
   before running anything and the kill-tree acceptance test failed on a detail unrelated
   to its subject. Tests now derive the value from the live task count. The **product**
   behaviour is unchanged and still correct *provided* the §13 least-privilege worker
   account is real — nothing in code enforces that precondition, which remains a hardening
   item ahead of trusting the sandbox.
2. **Chatty workloads were misreported as timeouts.** `run_workload` called `wait()` while
   `launch()` had given the workload `stdout=PIPE`/`stderr=PIPE`, and never drained either.
   A workload exceeding the OS pipe capacity (64 KiB default on Linux) blocked in `write`
   until the wall-clock budget expired and came back `DYNAMIC_TIMEOUT` / `truncated`.
   Measured: 1 MiB of output turned a 0.04s run into a 5.01s truncated one. Now uses
   `communicate(timeout=...)`, which drains on reader threads; verified at 1 KiB, 1 MiB and
   20 MiB. The drained bytes are discarded deliberately — workload stdout is outside
   `redact.validate_raw_agent_event`'s boundary and may carry key material, so only the
   return code crosses into evidence.

### Open acceptance criterion for the integration phase

`coverage_flags_for` deliberately flags only gaps in the run's *mechanics*
(attach/timeout/crash/drop) and emits nothing for `workload_succeeded=False`, which is
carried on `DynamicCoverage` as a fact for the correlator to treat as partial coverage
(architecture doc §10); `test_failed_workload_alone_produces_no_flag_here` asserts this on
purpose. That separation is fine **only while something downstream actually consumes the
field.** When the dynamic path is wired into `scan()`, the merge site must treat a failed
workload as partial coverage explicitly — otherwise a workload that died at `execve`
yields zero events and zero flags, which reads as "observed, nothing found." Make that an
acceptance test of the integration, not an assumption.

## Addendum — 2026-09-17

Same convention as the first addendum: appended, not edited in, so each dated
record still reads as what was true when it was written.

**Since shipped**, closing most of the 2026-09-08 "Still not built" list:

- `plan.py` — `build_plan` / `DynamicPlan` / `ObservationRequest` / `HostCapabilities`.
  The feasibility gate and the sandbox-root boundary: it refuses to launch anything
  outside the extraction tree, and every refusal arrives as a `CoverageRecord` rather
  than an exception or an empty result.
- `runner.py` — `DefaultWorkloadRunner`, the first `WorkloadRunner` implementation, with
  the collector lifecycle (attach → poll → detach) attached to the orchestrator.
- `observe.py` — the public `observe()` API and `CollectorRegistry`. Collectors and the
  sandbox are injected, which is what makes the whole path testable on a host that can
  never run it.
- `summary.py` — `DynamicRunSummary`, deliberately separate from `DynamicCoverage` and
  `DynamicObservation` because it is the only one of the three small and
  collector-free enough to belong on a `ScanResult`.
- **Wired into `scan()`**: `pipeline.py::_run_dynamic_pass` runs the dynamic pass inside
  the extraction lifetime (it has to — a workload planned against a finished
  `ScanResult` would point at deleted paths), and `ScanResult.dynamic` carries the run's
  account of itself. `None` there means dynamic analysis was never requested, which is a
  different claim from a summary with `attempted=False`.
- **Dynamic → static correlation and CycloneDX provenance both work end-to-end.**
  Verified, not assumed: an observed `EVP_EncryptInit_ex` event reaches the CycloneDX
  1.6 *and* 1.7 output as an occurrence carrying
  `additionalContext: "evidence_type=runtime-observed; producer_module=M6"`, at
  `cbom:confidence: very_high`. Occurrence provenance survives `collapse.py`'s merge, so
  a consumer can still tell which occurrences of a merged asset were observed at runtime.

**Still not built** (the accurate version of that list, as of 2026-09-17): no Frida
collector, and therefore no Windows, macOS, Android or JVM target; no CLR profiler, and
therefore no .NET. **M6 is end-to-end on exactly one platform** — Linux native, via
stock eCapture in keylog mode, which still yields the TLS version only and not the
negotiated cipher suite. Nothing in code enforces the §13 least-privilege worker account
that the resource limits assume; that remains a hardening item ahead of trusting the
sandbox with hostile input.

### The open acceptance criterion is closed

The 2026-09-08 addendum left this explicitly as an assumption: `coverage_flags_for`
emits nothing for `workload_succeeded=False`, so once the dynamic path reached `scan()`,
a workload that died at `execve` would produce zero events and zero flags — "observed,
nothing found."

It is now a flag and three tests, not an assumption:

- `evidence.CoverageFlag.DYNAMIC_WORKLOAD_FAILED`, emitted by
  `observe.py::_workload_failure_flags` — at the integration seam, per workload, *not*
  in `coverage_flags_for`. That split is deliberate and unchanged: `coverage_flags_for`
  reports only gaps in the run's mechanics, and
  `test_failed_workload_alone_produces_no_flag_here` still asserts so. Emitting per
  workload inside `observe()` rather than at the `pipeline.py` merge site matters when a
  plan has several specs — `DynamicObservation.run` carries only the last one, so a
  failure in any earlier workload would otherwise be lost.
- Not emitted when the run was truncated on budget: `DYNAMIC_TIMEOUT_TRUNCATED` already
  states that cause, and one outcome gets one flag.
- Covered at both levels — `test_observe.py` at the seam, and
  `test_pipeline_dynamic.py::test_a_failed_workload_reaches_the_scan_result_as_partial_coverage`
  on the `ScanResult` itself, which is where the silent-failure would actually have
  reached a reader. A failed workload that *did* observe events is flagged too: events
  do not cancel the gap, because what the workload never reached stays unknown.

### Measured state — 2026-09-17

| Gate | Windows | Linux (WSL Ubuntu, no corpus) |
|---|---|---|
| Full suite | 1312 passed, 17 skipped, 92.78% | 1334 passed, 6 skipped, 92.82% |
| `dynamic/orchestrator.py` | not executable | 95% (gate 90%) |
| `dynamic/collectors/ebpf_native.py` | not executable | 60% (gate 60%) |

`ruff check` and `mypy --strict` (186 source files) clean. The eBPF gate still sits at
exactly its ceiling with no slack — unchanged from 2026-09-08 and still a ratchet: the
remaining paths need root *and* a real `ecapture` binary, so the number rises only when
a privileged integration job runs them for real, never by widening the gate.
