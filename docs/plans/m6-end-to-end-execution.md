# M6 end-to-end — phased execution plan

**Status:** in progress. **Started:** 2026-09-08.
**Task:** roadmap gap #1 — "Turn M6 into an end-to-end, opt-in feature."

This is a working plan, not an ADR. It records the decisions taken up front so a
later session (or a compacted context) can resume mid-phase without re-deriving
them. The ADR addendum lands in Phase F, once the code is real.

## Decisions already taken (do not re-litigate)

1. **Workload specification: caller-supplied, builder-validated.** `scan()` never
   invents a launch command for a binary it found inside an archive. The caller
   names the command; `DynamicPlanBuilder` validates and enriches it, and refuses
   with a coverage record when it cannot produce a runnable spec. Auto-derivation
   is a later strategy behind the same `build_plan` signature.
2. **API shape: `observe()` primitive + `scan(dynamic=...)`.** `observe()` is
   independently callable and independently testable; `scan(dynamic=...)` calls it
   and merges, so two-pass correlation ordering is owned by the pipeline, never by
   the caller.
3. **Run-level CBOM provenance is in scope** (Phase E). Per-occurrence provenance
   already works today — `cbom/compiler.py:_to_occurrence` stamps `evidence_type`
   and `producer_module` into CycloneDX `additionalContext`, and `normalize.py`
   already emits `RUNTIME_OBSERVED` + `detection_method="dynamic:<family>"`. Only
   the run itself (workload id, collector families, duration, truncation) is missing.

## Invariants every phase must hold

- Dynamic analysis is **off by default**; with `dynamic=None` the static path is
  byte-identical to today's, and every existing test stays valid unchanged.
- Every raw collector payload passes `redact.validate_raw_agent_event` before it
  becomes a `DynamicEvent`. No new path may bypass it.
- `kill_tree` runs in a `finally`, always; collector `detach()` likewise.
- eCapture keylog files are never read, and are deleted on detach.
- One `AuditRecord` per run (§13: who ran what artifact and workload).
- "Not observed" is never silently empty — it is a `CoverageRecord`.
- No `dict[str, Any]` at any boundary; frozen dataclasses with explicit
  `to_dict()`, tuples not lists, enums not free strings.

## Portability rule (drives where code may live)

`orchestrator.py` and `collectors/ebpf_native.py` are POSIX-only and are omitted
from the portable coverage aggregate (`pyproject.toml [tool.coverage.run] omit`),
measured instead by `.coveragerc.dynamic` in CI's `dynamic-coverage` job on
`ubuntu-latest`. The two configs must stay disjoint.

**The new modules (`runner.py`, `plan.py`, `observe.py`) are deliberately
portable** — they take `SandboxRunner`/`Collector` through `ports.py` protocols
and are fully exercisable with fakes on Windows. They therefore go in the
*portable* aggregate and must NOT be added to either omit list. Only real-eBPF
execution is Linux-only, and that lives behind the protocols.

---

## Phase A — `dynamic/runner.py` (`DefaultWorkloadRunner`)

The missing `ports.WorkloadRunner` implementation: the collector lifecycle glue.

**Flow:** `SandboxRunner.launch(spec)` -> for each collector `attach(target)`
(a `CollectorAttachError` is recorded as an attach failure and the run continues
with the remaining collectors, never aborts) -> poll loop until process exit or
wall-clock budget -> `finally:` detach every attached collector, then `kill_tree`.

**Responsibilities that belong here and nowhere else:**

- Stamp `artifact_sha256` and `workload_id` onto every event via
  `dataclasses.replace` — the hole `ebpf_native.py`'s docstring documents
  (a collector knows its PID, not the workload/artifact context).
- Deduplicate on `DynamicEvent.dedup_key()`, folding repeats into a rising
  `occurrence_count` rather than emitting unbounded duplicates.
- Feed `BoundedEventChannel` so drops are counted, never silent.
- Build the real `DynamicCoverage`: process tree, modules loaded, per-hook
  collector attribution (`collectors_attached`), event/drop counts,
  `attach_failures`, `truncated`, `workload_succeeded`, `instrumentation_version`.
  This replaces the orchestrator's current
  `"orchestrator-only (no collector attached)"` placeholder.

**Tests (portable):** fake `Collector` (yields scripted events, one that raises
`CollectorAttachError`, one that crashes mid-poll), fake `SandboxRunner`. Assert:
stamping, dedup/occurrence_count, drop counting, attach-failure isolation,
detach-always-called, truncation on budget.

## Phase B — `dynamic/plan.py` (`ObservationRequest`, `HostCapabilities`, `DynamicPlanBuilder`)

`build_plan(request, *, static_result, host) -> DynamicPlan` — pure logic, no
subprocess. `DynamicPlan = (specs, module_hints, refusals)`; empty `specs` with
populated `refusals` is a normal successful return.

`ObservationRequest` fields: `launch` (required, supports the `{artifact}`
substitution token), `timeout_seconds`, `runtime` (None = infer), `environment`,
`peer`, `collectors`, `policy`, `launched_by`.

**Five checks, each with its refusal flag:**

1. Host capability — non-POSIX host or eBPF without privilege ->
   `DYNAMIC_BLOCKED_BY_HOST_PRIVILEGE`, checked before anything launches.
2. Launch resolution — `{artifact}` substituted to the extracted path;
   `launch[0]` must exist, be executable, and lie inside the scan's extraction
   tree. Otherwise `DYNAMIC_NOT_ATTEMPTED` with the reason.
3. Runtime inference — from pass-1 routing when `request.runtime is None`; a
   collector/runtime mismatch (EBPF for a DOTNET target) is refused, not attempted.
4. Module hints — derive the `--libssl` path from M5 `LibraryFingerprint` +
   the evidence record's `location.file`/containment chain. Statically linked
   OpenSSL (no separate `.so`) -> `DYNAMIC_STATIC_LINK_REQUIRES_EBPF`.
5. Peer policy — `stub-tls` only for a server-role target; normalize to `none`
   for a client-role one rather than standing up a peer nothing connects to.

`workload_id` is minted deterministically (hash of artifact sha256 + launch +
timeout) so two identical runs are comparable and the audit record is meaningful.
`expected_modules`/`expected_processes` are populated from static evidence, which
is what `coverage.py` needs to say "we expected libssl.so.3 and it did/didn't load".

## Phase C — `dynamic/observe.py` (`observe()`, `CollectorRegistry`, `DynamicObservation`)

Preflight host capability -> `build_plan` -> construct collectors from the
registry (`CollectorFamily -> factory`, so Frida/CLR are a registration, not a
branch) -> `DefaultWorkloadRunner.run` -> return
`DynamicObservation(events, coverage, lifecycle, audit, refusals)`.

Non-POSIX or unprivileged hosts return a `DYNAMIC_NOT_ATTEMPTED` /
`DYNAMIC_BLOCKED_BY_HOST_PRIVILEGE` observation — never a silent empty one, never
an exception.

## Phase D — wiring (`result.py`, `pipeline.py`, `__init__.py`)

- `ScanResult` gains `dynamic: DynamicRunSummary | None = None` — additive with a
  default, so no existing caller or test breaks.
- `scan_artifact` gains `dynamic: ObservationRequest | None = None`:
  static analysis -> pass-1 `correlate` -> `observe` -> `normalize.to_evidence`
  (evidence ids continue the same `id_counter`) -> **pass-2 `correlate` over
  static + dynamic evidence**, dynamic coverage flags appended.
- No new correlator rule is needed: `RUNTIME_OBSERVED` already scores `VERY_HIGH`
  and `collapse` escalates by max, so "runtime outranks static" and "unobserved
  never downgrades" hold by construction (see `normalize.py`'s docstring).
- `__init__.py` exports `observe`, `ObservationRequest`, `DynamicRunSummary`.

## Phase E — run-level CBOM provenance

`cbom/compiler.py` + both CycloneDX serializers carry workload id, collector
families, duration and truncation for the run. Per-occurrence provenance needs no
change.

## Phase F — verification and docs

- Portable unit tests run on Windows (`pytest`, 90% gate).
- Real eCapture end-to-end acceptance gate runs in **WSL Ubuntu** — neither
  `orchestrator.py` nor `ebpf_native.py` executes on Windows.
- Acceptance gate: a real TLS-client run produces a CBOM whose TLS asset carries
  a `RUNTIME_OBSERVED` occurrence with the negotiated version; a timed-out run
  produces the same CBOM shape plus `DYNAMIC_TIMEOUT_TRUNCATED`.
- ADR 0009 gains a second addendum recording what shipped; `docs/pipeline.md`
  gains the dynamic pass.

## Progress log

- [x] **Phase A — `runner.py`** (done 2026-09-08)
  - `DefaultWorkloadRunner` + `WorkloadRunResult` + `_DedupIndex`; `ports.SandboxRunner`
    gained `poll()` and `release()` (a collector-driven run interleaves
    `Collector.poll_events` with waiting, so it cannot use `run_workload`'s blocking
    `communicate()`), implemented on `PosixProcessOrchestrator` with a non-blocking
    drain of both pipes.
  - Measured: `runner.py` 100% branch coverage, 21 portable tests; Windows suite
    940 passed / 92.27%; WSL 112 passed; CI's own gates re-run on Linux —
    `orchestrator.py` 94% (gate 90), `ebpf_native.py` 60% (gate 60).
  - **Finding worth keeping:** cleanup order detach -> `kill_tree` -> `release` is
    load-bearing. Releasing first drops the only `Popen` handle, so a subsequent kill
    leaves a **zombie** that `os.kill(pid, 0)` reports as alive indefinitely. Measured
    in WSL, not reasoned about; recorded in `release`'s docstring and in
    `test_release_kills_nothing_by_itself`.
- [x] **Phase B — `plan.py`** (done 2026-09-08)
  - `ObservationRequest`, `HostCapabilities` (+`detect()`), `DynamicPlan`, `build_plan`.
    Refusals are `CoverageRecord`s and **all** checks report, so a caller fixing one
    problem doesn't have to re-run to find the next.
  - Measured: 31 portable tests; `plan.py` 99% branch on Linux (100% statement, two
    partial loop-exit branches), Windows suite 970 passed / 92.44%, WSL 143 passed.
  - **Two deviations from the Phase B sketch above, both deliberate:**
    1. *Peer role is not inferred.* The sketch said "stub-tls only for a server-role
       target". Nothing in static evidence separates a TLS client from a server — both
       link OpenSSL and call `SSL_new` — so inferring it would be a guess wearing a
       decision's clothes. `_check_peer` validates the *form* of the value
       (`none` / `stub-tls` / `custom:<spec>`) and the caller declares the role.
    2. *Module hints come from the extraction tree, not from evidence.* `--libssl`
       needs a filesystem path; M5 fingerprints carry a library name and version but no
       path (composition evidence is built with an empty `Location`). `_module_hint`
       walks `sandbox_root` for a `libssl.so*`/`libcrypto.so*`, deterministically.
  - `DYNAMIC_STATIC_LINK_REQUIRES_EBPF` fires only in the condition its own docstring
    states — OpenSSL-family evidence present, no shared object to hook, *and* eBPF
    unavailable — and is advisory, never blocking.
  - **Constraint this surfaced for Phase D:** `scan_artifact` deletes its extraction
    temp dir when the `with temp_dir_factory()` block exits, so extracted paths do not
    survive the scan. The dynamic pass must therefore run **inside** that block, before
    cleanup — `observe()` cannot be handed a finished `ScanResult` and re-find the files.
- [x] **Phase C — `observe.py`** (done 2026-09-08)
  - `observe()`, `CollectorRegistry` (family -> factory, so Frida/CLR are a
    registration rather than a branch), `DynamicObservation` with an `attempted`
    property — `run is None` means no workload executed, and `coverage` always says
    which of the four reasons applied (refused plan, unregistered family, factory that
    could not build on this host, launch failure).
  - `host`/`registry`/`sandbox` are injected, following `scan()`'s
    `logger`/`temp_dir_factory` convention — and so a real `PosixProcessOrchestrator`
    is never constructed on a host already found incapable of running one.
  - Collectors are built **per spec**, not once: a `Collector` is stateful and
    `detach()` is terminal, so reuse across workloads would attach a torn-down one.
  - Measured: `observe.py` 100% branch coverage, 15 portable tests; Windows suite
    985 passed / 92.56%; WSL 158 passed.
- [x] **Phase D — wiring** (done 2026-09-08)
  - `dynamic/summary.py` (`DynamicRunSummary`) — deliberately its own module so
    `result.py` can import it without pulling in the orchestrator and the eBPF
    collector; a `ScanResult` must stay constructible on any host.
  - `ScanResult.dynamic: DynamicRunSummary | None = None`. `None` = never requested;
    `attempted=False` = requested and could not run, with `coverage` saying why.
  - `scan_artifact(..., dynamic=)` runs `_run_dynamic_pass` inside the extraction
    lifetime; `sandbox_root` is the extraction tree for extracted content and the
    artifact's own directory for a file handed directly to `scan()` (`extract.py`
    reports that one with its original path, not a copy).
  - Public surface grew from 5 names to 10 (`observe`, `ObservationRequest`,
    `DynamicObservation`, `DynamicRunSummary`, `HostCapabilities`);
    `test_foundations.py`'s surface guard updated deliberately, not silenced.
  - Measured: 10 new integration tests; whole dynamic package at 100% except
    `plan.py` 98% (Windows-skipped exec-bit branch); Windows suite 994 passed /
    92.66%; **full Linux suite 992 passed / 92.32%**.
  - **Deviation from the Phase D sketch: one correlation pass, not two.** The sketch
    said pass-1 correlate -> observe -> pass-2 correlate. `build_plan` consumes raw
    `EvidenceRecord`s (for the OpenSSL-family check), never `CryptographicAsset`s, so
    a first correlate would be computed and discarded. Correlation runs once over
    static + dynamic evidence, which is what the two-pass design was for. If a future
    planner needs correlated assets as seed targets, the first pass goes back in.
  - **Two facts about un-runnable targets, both now explicit rather than silent:**
    a container with no `ObservationRequest.target` is refused (choosing which binary
    to execute is exactly what the caller-supplied decision rules out), and an event
    that maps to no named asset is counted in `unmapped_event_count` rather than
    dropped or forced into a `CoverageFlag` that means something else.
- [ ] Phase E — CBOM run provenance
- [ ] Phase F — verification + docs
