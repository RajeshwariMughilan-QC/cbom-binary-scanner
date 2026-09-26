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

---

## Addendum — 2026-09-18: a second collector, and what "four platforms" actually costs

Same convention as the earlier addenda: appended, not edited in, so each dated record
still reads as what was true when it was written.

**Decision.** Build the Frida collector as the next M6 phase, and build it against a hook
table generated by X1 from vendored upstream sources rather than hand-written. The full
phase list (F0–F4) is `docs/plans/m6-frida-collector.md`; F0 and F1 are done.

**The claim that did not survive contact with the code.** "A Frida collector takes M6 from
one platform to four" is false as stated, and worth recording as false. `ports.SandboxRunner`
has exactly one implementation — `PosixProcessOrchestrator`, built on `os.setsid` and
`resource.setrlimit` — so a Windows *target* cannot be launched at all regardless of which
collector exists, and Android needs a device transport rather than a local process launch.
The collector is necessary for all four platforms and sufficient for two. Windows and
Android are each a new `SandboxRunner`, scoped as F2 and F3.

**What F1 genuinely delivers**, beyond a second implementation of the same thing:

- **Dynamic analysis without root.** Yama's default `ptrace_scope=1` permits attaching to a
  descendant, and the sandbox always launches the target as one. The eBPF path requires
  root *and* an eCapture build; this requires neither. Measured at 0.16s attach,
  unprivileged, on WSL Ubuntu.
- **The negotiated cipher suite**, which the 2026-09-17 addendum recorded as missing. Read
  by calling `SSL_get_current_cipher` + `SSL_CIPHER_get_name` — the identity rule applied
  through `NativeFunction` instead of a userspace NID table. `TLS_AES_256_GCM_SHA384`
  reaches CycloneDX 1.7 at `cbom:confidence: very_high`.
- **A runtime-only PQC finding**: `X25519` key agreement at 253 bits, from
  `EVP_PKEY_keygen` and `EVP_PKEY_derive`. Its identity exists only at runtime — it was
  negotiated, not written into the binary.

**Three defects the first live run exposed**, none of which reading the code would have
found, and all of which would have produced *plausible silence* rather than an error:
`Module.findExportByName` was removed in Frida 17 (every hook failed to install);
`Module.findGlobalExportByName` cannot see a libssl that was `dlopen`ed without
`RTLD_GLOBAL`, which is what CPython's `_ssl` does; and two hooks passed an `EVP_PKEY_CTX*`
where an `EVP_PKEY*` was expected, faulting on every call. This is the third consecutive
M6 phase where executing the code on Linux found what reading it did not.

It also exposed a reporting defect of our own: the collector conflated "symbol absent" with
"install failed", so a Frida API break read as *"this binary does no crypto"* — precisely
the failure mode §2.1 exists to prevent, reintroduced one layer down. Now three separate
facts: `hooks_missing`, `hooks_failed`, `identity_failures`.

**Licence change to note at review.** `APSL-2.0` was added to the permitted list in
`tests/test_vendor_snapshots.py` for the Apple CommonCrypto headers (macOS hook surface).
It is the one permitted entry carrying a copyleft, albeit a file-level one; the snapshot is
vendored verbatim, never edited, and nothing APSL-covered is compiled into the product. Two
other sources were *replaced* to avoid the question entirely — Windows CNG now comes from
`microsoft/windows-rs` (MIT) rather than mingw-w64 (ZPL-2.1), and the JCA engine list from
Conscrypt (Apache-2.0) rather than Oracle's documentation.

### Still not built (the accurate version of that list, as of 2026-09-18)

No Windows `SandboxRunner`, so Windows *targets* still cannot be launched — only Windows
*hosts* can now run a collector. No device transport, so no Android. No Java bridge, so no
JVM. No CLR profiler, so no .NET. The CNG, CommonCrypto and JCA hooks exist in the
knowledge base and are refused by name by `hooks.hooks_for` rather than attached and
observed as nothing. Spawn-gating is absent, so crypto in a target's first milliseconds can
still be missed on both collectors. §13's least-privilege worker account remains unenforced
in code.

### Measured state — 2026-09-18

| Gate | Windows | Linux (WSL Ubuntu, no corpus) |
|---|---|---|
| Full suite | 1384 passed, 18 skipped, 92.67% | 1382 passed, 31 skipped, 92.38% |
| `dynamic/orchestrator.py` | not executable | 95% (gate 90%) |
| `dynamic/collectors/ebpf_native.py` | not executable | 60% (gate 60%) |
| `dynamic/collectors/frida_native.py` | **90% (portable aggregate)** | 90% |

`ruff check` and `mypy --strict` (197 source files) clean. `frida_native.py` deliberately
stays in the *portable* aggregate rather than joining the two Linux-only modules in
`.coveragerc.dynamic`: its frida-specific surface is two lines behind an injected session
factory, so the lifecycle is genuinely exercisable on any OS. The two configs remain
disjoint.

---

## Addendum — 2026-09-18 (second): Windows targets can now be launched

Appended the same way as the others. This records phase F2 of
`docs/plans/m6-frida-collector.md`, landed the same day as F0 and F1.

**What changed.** `orchestrator_windows.py` adds `WindowsProcessOrchestrator`, the second
`ports.SandboxRunner`. Until it existed, no collector could observe a Windows *target* —
not because no collector ran on Windows (Frida does), but because nothing could launch one
under sandbox policy. The original `orchestrator.py` docstring predicted exactly this
module; it is no longer a prediction.

**Job Objects, and why the target starts suspended.** POSIX gets its kill-tree guarantee
from `setsid` + `killpg`. Windows has no equivalent — killing a parent leaves its children
running — so the job object is the primitive, and `TerminateJobObject` is the guarantee.
But assigning a process to a job *after* it starts leaves a window in which it can spawn a
grandchild outside the job, which would then survive the kill and silently break Phase 0's
acceptance gate. So the target is created `CREATE_SUSPENDED`, assigned, then resumed: the
window is closed by construction rather than made small and hoped about. A target that
cannot be assigned is killed, never resumed — running an unsandboxed workload is not a
fallback. Verified against the real Win32 API with a target that spawns a grandchild: both
processes alive before `kill_tree`, both gone after.

**The CNG identity chain, which F0 had modelled wrongly.** Every CNG entry point receives
an opaque handle, never a name: `BCryptEncrypt(hKey, …)`. The name appears exactly once, as
a string argument to `BCryptOpenAlgorithmProvider`, and reaches the operation through two
rebinds (provider handle → key handle → operation). `IdentitySource.HANDLE_LOOKUP` and two
new `IdentityProbe` fields express that chain; every CNG hook now reads argument 0
uniformly. Verified against PowerShell running .NET SHA256 and AES: `BCryptEncrypt` reports
`AES` despite never seeing a string.

**The finding worth carrying into F3.** .NET *caches* CNG algorithm providers, so a
provider opened before the agent attached leaves every later operation unnameable.
Measured: attaching three seconds in produced `alg=None` for most events; attaching before
any crypto produced `AES` and `SHA256` throughout. OpenSSL is forgiving here because it
passes the `EVP_CIPHER*` on every call — CNG binds once. **Spawn-gating is therefore
materially more valuable on Windows than on Linux**, which was not obvious before
measuring it. Until it lands, an unresolvable handle is reported as *no algorithm*, never
a guess.

**Two defects the live run exposed**, continuing the pattern:
hook installation is retried on every module load (that is how a late-`dlopen`ed library
still gets hooked), and an unresolved symbol was being reported missing *every time* — a
PowerShell target returned `hooks_missing` with 85 copies of one symbol. Now reported once,
with a symbol that installs later reconciled out of the missing list. And with `frida`
actually installed, `mypy` found `ScriptHandle.on` declared stricter than frida's own
signature; frida 17 also declares `Session`/`Script` as native-backed classes with no
methods visible to a type checker, so that boundary is now an explicit documented `cast`
rather than a protocol that only typechecks where the package is absent.

**A third coverage config.** `orchestrator_windows.py` scored 45% when measured on Linux
and cost the portable aggregate 1.1 points — the mirror image of the problem the eBPF omit
already solves. It joins `pyproject.toml`'s `omit` and is gated instead by a new
`windows-coverage` job on `windows-latest` via `.coveragerc.windows`, at 85%. All three
configs are disjoint: every module is measured by exactly one of them, which is the
property the original two-config comment already insisted on.

### Still not built (as of this addendum)

No device transport, so no Android. No Java bridge, so no JVM. No CLR profiler, so no .NET
*managed* view — though a .NET process on Windows is now observed through CNG, which is
where its crypto actually executes. CommonCrypto hooks remain in the knowledge base and
refused by name. Spawn-gating is absent on both collectors. §13's least-privilege worker
account remains unenforced in code.

### Measured state — 2026-09-18 (after F2)

| Gate | Windows | Linux (WSL Ubuntu, no corpus) |
|---|---|---|
| Full suite | 1408 passed, 17 skipped, 92.69% | 1399 passed, 37 skipped, 92.37% |
| `dynamic/orchestrator.py` | not executable | 95% (gate 90%) |
| `dynamic/collectors/ebpf_native.py` | not executable | 60% (gate 60%) |
| `dynamic/orchestrator_windows.py` | **85% (gate 85%)** | not executable |
| `dynamic/collectors/frida_native.py` | 92% (portable aggregate) | 92% |

`ruff check` and `mypy --strict` (199 source files) clean on both.

---

## Addendum — 2026-09-19: spawn-gating, and what it revealed about every prior phase

Appended, not edited in. This records phase F3 of `docs/plans/m6-frida-collector.md`.

**What changed.** `ports.SandboxRunner` gains `resume(target)`, called by
`DefaultWorkloadRunner` *between* attach and the poll loop. Both process orchestrators
implement it as an explicit no-op. `FridaDeviceRunner` — the third `SandboxRunner` — does
not: it spawns the target through a frida device and holds it at its entry point, so the
agent is installed before the target executes a single instruction.

**The measurement that reframes the earlier phases.** Same CNG workload on Windows, run
twice, differing only in when the agent arrived:

| | events | algorithm named |
|---|---|---|
| attach-after-launch (what F1 and F2 shipped) | 406 | 116 (**28.6%**) |
| spawn-gated | 934 | 909 (**97.3%**) |

`BCryptEncrypt` went from 0 of 136 named to 240 of 240. More importantly the gated run
observed operations the earlier lifecycle **never saw at all** — `SHA1` ×114 and
`BCryptVerifySignature` ×24, Authenticode checks during process startup. The attach race
was documented from F1 onward as a known limitation; it was in fact suppressing roughly
two thirds of the identity on this target and hiding whole operations. A limitation that
had been accurately *described* had not been accurately *sized*, and only running both
ways sized it.

**A trade-off that had to be resolved rather than hidden.** Spawn-gating and resource
limits were mutually exclusive: the orchestrators impose CPU/memory/process limits but
cannot hold a process at its entry point, and a frida device gates but has no `setrlimit`
equivalent. Windows escapes it — `AssignProcessToJobObject` works on an already-created
process, so `JobConstrainedDeviceRunner` spawns gated, applies the job while the target is
still frozen, and only then resumes; that is a *stronger* closure of the assignment race
than F2's `CREATE_SUSPENDED`, because the target has not run at all. POSIX does not
escape it: `setrlimit` cannot be attached to a process frida already spawned. So gating is
**opt-in** rather than the default, and a gated POSIX run emits
`DYNAMIC_SANDBOX_LIMITS_UNAVAILABLE`. Running an unconstrained workload is a choice the
caller makes explicitly, never one the scanner makes quietly on their behalf.

**Android is built but unverified on hardware, and that is stated everywhere it matters.**
`AttachTarget.device_id`, device-aware attach, runtime-first library selection, and a
Java-bridge branch in the agent all exist and are tested against a fake. No phone or
emulator was available: the USB leg has never run against real hardware and the Java
bridge has never run against ART. The code is shared with the local-device path, which is
verified on both Windows and Linux, but sharing code is not evidence and is not claimed as
such. `DYNAMIC_JAVA_BRIDGE_UNAVAILABLE` exists so that a runtime the bridge cannot enter
can never be mistaken for an app that performed no crypto.

### Still not built (as of this addendum)

No CLR profiler, so no .NET *managed* view — though .NET on Windows is now observed
through CNG, which is where its crypto actually executes, and with gating it is observed
from the first instruction. CommonCrypto hooks remain in the knowledge base, refused by
name, because the agent has no `ENUM_ARGUMENT` branch. §13's least-privilege worker
account remains unenforced in code — and now matters more, because a gated POSIX run has
no resource ceiling at all.

### Measured state — 2026-09-19

| Gate | Windows | Linux (WSL Ubuntu, no corpus) |
|---|---|---|
| Full suite | 1431 passed, 17 skipped, 92.11% | 1422 passed, 37 skipped, 91.80% |
| `dynamic/orchestrator.py` | not executable | 95% (gate 90%) |
| `dynamic/collectors/ebpf_native.py` | not executable | 60% (gate 60%) |
| `dynamic/orchestrator_windows.py` | 85% (gate 85%) | not executable |
| `dynamic/devices.py` | 90% (portable aggregate) | 90% |
| `dynamic/collectors/frida_native.py` | 90% (portable aggregate) | 90% |

`ruff check` and `mypy --strict` (201 source files) clean on both.

---

## Addendum — 2026-09-21: the F3 trade-offs were not structural

Appended, not edited in.

**Both costs F3 accepted turned out to be avoidable, and both were closed.**

*Resource limits under spawn-gating.* The apparent rule was that the
orchestrators impose limits at creation time and a frida-spawned target
therefore cannot have them. The escape is that both platforms can constrain a
process that already exists: `AssignProcessToJobObject` on Windows, and
`prlimit(2)` on POSIX — which works on a gated target because that target is
a direct child of the scanner. Measured applying CPU, address-space and
process limits to a frozen target before resuming it.
`DYNAMIC_SANDBOX_LIMITS_UNAVAILABLE` now narrows to USB and remote devices,
where a process genuinely cannot be constrained from here.

*Tree-killing.* F3 shipped `SUPPORTS_PROCESS_TREE_KILL = False` with a
rationale. The rationale was right about `killpg` — `setpgid` fails with
`EPERM` on a target frida gated *after* exec, measured — and wrong that
nothing else would do. POSIX now walks `/proc` for descendants (target
killed first so it cannot fork mid-walk, then a second pass); Windows lets
the job do it. Reproduced before: a child survived `kill_tree`. Verified
after: it does not.

**The Java bridge had never been executed, and running it found five defects
in a row.** Each was hidden behind the previous one, and two produced
*plausible wrong values* rather than failures — `Cipher.init` reporting its
algorithm as `1` (the opmode integer) and `Signature.initSign` as
`[object Object]` (the key object), both of which are short, safe-looking
strings that every validation in this project accepts. In order: frida 17
has no Java bridge at all (`Java` is `undefined`; it moved to the
`frida-java-bridge` npm package); `frida-compile` emits a framed bundle that
frida parses natively, silently discarding an appended agent; the bridge
caches "no VM" if evaluated before the runtime exists, which spawn-gating
guarantees; `Java.available` is a getter that *throws* when the runtime is
not ready, which aborted the agent at load and looked like "the Java half
does nothing" because the native hooks had already installed; and `$h` is a
JNI local reference, so instance bindings keyed on it never matched.

Working now against a real JDK 17 JVM on Linux: 1,140 events, 11 JCA hooks,
`Cipher.init` reporting `AES/GCM/NoPadding` and `Signature.initSign`
reporting `SHA256withRSA` — the transformation string captured at
`getInstance` and carried onto the operation, which is dynamic-exclusive
capability 4 doing exactly what it was specified to do.

The bridge is an **operator-supplied component** (`$FRIDA_JAVA_BRIDGE`), on
the same footing as `$ECAPTURE_BINARY`, rather than something this project
vendors. Its licence (LGPL-2.0 WITH WxWindows-exception-3.1) is the same
family as frida's own and is already cleared; shipping a compiled 440 KB
JavaScript artifact out of a Python project is a packaging decision that has
not been taken.

### Still not true, stated because it would be easy to imply otherwise

A **gated** JVM still yields nothing — the bridge works on attach-after-launch
and not under gating, reported as `DYNAMIC_JAVA_BRIDGE_UNAVAILABLE`.
**Windows HotSpot is unsupported by the bridge itself** ("Java API only
partially available", listing the JVM internals it cannot find); Linux
JDK 17 works. **Android/ART is still untested** — it is the bridge's primary
backend and the most likely to work, and no device was available, so nothing
here claims it.

### Measured state — 2026-09-21

| Gate | Windows | Linux (WSL Ubuntu, no corpus) |
|---|---|---|
| Full suite | 1445 passed, 20 skipped, 91.23% | 1439 passed, 37 skipped, 91.42% |
| `dynamic/devices.py` | 70% (portable aggregate) | 85% |
| `dynamic/orchestrator_windows.py` | 85% (gate 85%) | not executable |
| `dynamic/orchestrator.py` | not executable | 95% (gate 90%) |
| `dynamic/collectors/ebpf_native.py` | not executable | 60% (gate 60%) |

`ruff check` and `mypy --strict` (201 source files) clean on both. The split
in `devices.py` is the two constraint implementations: each is unreachable on
the other's platform, and between them the two runs cover it.

---

## Addendum — 2026-09-22: CommonCrypto removed, and the APSL exception with it

Appended, not edited in.

The four CommonCrypto hooks (`CCCrypt`, `CCCryptorCreate`, `CCHmacInit`,
`CCKeyDerivationPBKDF`) were in the knowledge base but refused by name at the
agent: their algorithm identity is an enum argument, and the agent has no
branch for it, so they would have installed, fired, and reported no algorithm
at all. They have been removed rather than left in that state — a library the
agent cannot serve has no business in the table, and "refused by name" was
only ever a holding position.

**The licence exception goes with them.** The APSL-2.0 entry added to
`tests/test_vendor_snapshots.py`'s permitted list existed solely for the
Apple headers those hooks were verified against. The hooks, the
`vendor/apple-commoncrypto` snapshot and the allowlist entry were all removed
together, so every permitted licence is plainly permissive again and the one
item this project had flagged for legal review no longer exists. That was the
main reason to do this now.

Also removed: `HookLibrary.COMMONCRYPTO` and `IdentitySource.ENUM_ARGUMENT`,
both of which existed only for those hooks. The refusal path itself is kept
and still tested — by narrowing `SUPPORTED_LIBRARIES` in the test rather than
by pointing at a permanently-unsupported member — because it is what the
*next* library added to the table will meet before its agent branch exists.

**What macOS loses: nothing that worked.** It was never observing
CommonCrypto. It is covered by the 17 OpenSSL hooks, which apply there and
remain untested for want of a host.

Hook table after this change: **37 hooks across 3 libraries** (17 OpenSSL,
9 CNG, 11 JCA), 6 identity probes, 41 CNG algorithm identifiers.

---

## Addendum — 2026-09-22 (second): CommonCrypto built properly, and verified without a Mac

Appended, not edited in. This reverses the removal recorded earlier the same
day: rather than delete hooks that could not name an algorithm, the missing
half was built.

**What was missing.** CommonCrypto passes its algorithm as a bare integer —
`CCCrypt(op, alg, ...)` where `alg` 0 is AES-128, 1 is DES. The hooks existed;
nothing turned that integer into a name, so they were refused rather than
shipped hollow. The fix is the same pattern already used for CNG's
`BCRYPT_*_ALGORITHM` strings: read the library's own published table out of
its header and generate from it. `scripts/generate_hooks.py` now parses the
`CCAlgorithm`, `CCHmacAlgorithm` and `CCPseudoRandomAlgorithm` enumerations,
resolving implicit values by counting exactly as a C compiler does.

**Why generating it is not ceremony.** `kCCHmacAlgSHA224` is the *last*
member of its enumeration, value 5, sitting after SHA512 — a hand-written
table would almost certainly have put it at 2, and every SHA-224 HMAC would
have been reported as SHA-256. The PRF enumeration genuinely does put SHA224
at 2, so the same name means different numbers in different tables; each hook
therefore names the table its argument belongs to (`HookDef.enum_table`).

**Verified without a Mac, and what that is worth.** A stand-in shared library
exporting CommonCrypto's symbols with the same argument layout, plus a driver
calling it with *declared* enum values, run under the real agent on Linux:

```
hooks installed 9/13   events 1600   identity 1600/1600 named   rejected 0
recall 8/8: (encrypt, AES128) (decrypt, 3DES) (encrypt, RC4)
            (encrypt, Blowfish) (mac, SHA224) (kdf, SHA512)
            (hash, SHA256) (hash, SHA1)
```

The four "missing" hooks are the four symbols the stand-in does not export —
honest coverage reporting, not a gap. This proves the hooks resolve, the
generated enumerations map the call-site integer to the right name, and
`kCCEncrypt`/`kCCDecrypt` selects the operation. It does **not** prove that
Apple's real dylib matches its own published header; that still needs
hardware.

**One defect the ground truth caught.** `CCCryptorCreateWithMode`'s algorithm
is argument **2**, not 3 — the list is `(op, mode, alg, padding, ...)`.
Reading argument 3 returned `padding`, which for a caller passing 0 is a
*valid* `CCAlgorithm` and resolved to "AES128". The hook fired, reported a
confident wrong answer, and nothing looked broken: the run showed
`identity: 100% named` and the bogus value hid inside an expected one. Only
the declared ground truth — expecting Blowfish and receiving AES128 — exposed
it. A test asserting "we got an algorithm" would have passed.

**The licence position, restated because it changed twice.** `APSL-2.0` is
back on the permitted list for the Apple headers, with the reasoning recorded
at the allowlist itself: vendored verbatim, never edited, never compiled into
the product, read only at generation time. It is the one permitted entry
carrying a copyleft, and a reviewer should re-confirm that reading before a
second APSL source is added.

Hook table after this change: **50 hooks across 4 libraries** (17 OpenSSL,
9 CNG, 13 CommonCrypto, 11 JCA), 6 identity probes, 41 CNG algorithm
identifiers, 3 CommonCrypto enumerations.

### Measured state — 2026-09-22

| Gate | Windows | Linux (WSL Ubuntu, no corpus) |
|---|---|---|
| Full suite | 1452 passed, 21 skipped, 91.04% | 1447 passed, 37 skipped, 91.33% |

`ruff check` and `mypy --strict` (201 source files) clean on both;
`generate_hooks.py --check` passes offline.
