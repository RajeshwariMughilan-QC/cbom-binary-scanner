# CBOM Binary Scanner — Project Status

**Date:** 2026-09-17
**Scope:** `cbom-binary-scanner` (standalone package, `E:\QClairVoyance\binary_analyzer`)

---

## 1. One-paragraph summary

The scanner takes a compiled binary, archive, container image or application package and
produces a CycloneDX CBOM listing the cryptography it found, each finding carrying a
confidence level and an explanation of the evidence behind it. The **static pipeline is
complete and green end-to-end** — ingestion, format dispatch, managed-code analysis, native
presence tiers, config/certificate parsing, library fingerprinting, evidence correlation, and
CycloneDX 1.6/1.7 emission. The newest development is **M6 (dynamic analysis), which is now
wired end-to-end** rather than sitting as an isolated module tree: an opt-in sandboxed
runtime pass whose observations flow through the same evidence schema, the same correlator,
and out to the CBOM with runtime provenance attached. That capability currently covers
**Linux native targets only**. A substantial expansion of the X1 knowledge base (the
detection-signature layer) is in flight and passing, but not yet committed.

---

## 2. How these numbers were produced

Everything below was **measured today by running the gates**, not read off previous status
docs. Two points worth knowing when reviewing the figures:

- The suite was run on **both Windows and Linux (WSL Ubuntu)**. This is not redundancy: the
  dynamic sandbox and the eBPF collector are POSIX-only by design, and a Windows `pytest` run
  cannot reach that code at all — it skips. Any claim about the dynamic module that was
  verified only on Windows would be vacuous.
- The live eBPF path was exercised against a **real kernel, real root privileges, a real
  `ecapture` binary and a real TLS handshake** — not a mock.

---

## 3. Engineering health

| Gate | Result |
|---|---|
| Windows — `ruff` / `mypy --strict` / `pytest` | clean / clean (190 files) / **1306 passed, 17 skipped, 92.77%** |
| Linux (CI-equivalent, `.[dev,all]`) — same three | clean / clean (190 files) / **1328 passed, 6 skipped, 92.81%** |
| `dynamic-coverage` job (Linux-only modules) | **158 passed, 1 skipped** |
| — gate: `dynamic/orchestrator.py` | **95%** (gate 90%) |
| — gate: `dynamic/collectors/ebpf_native.py` | **60%** (gate 60%) |
| `generated` job (X1 generators `--check`) | up to date: 194 curves, 1348 OIDs, DES tables |
| `minimal-deps` job | clean venv: optional probes report absent, `scan()` imports |
| Live eBPF end-to-end (root + real `ecapture`) | **passes**, 6.67s |

**Codebase:** 93 source files, ~28,000 lines, 78 test files. Coverage gate is 90%.

### Why there are two coverage numbers

`orchestrator.py` and `collectors/ebpf_native.py` are excluded from the portable aggregate
(`[tool.coverage.run] omit`) because they cannot execute off Linux — including them would
make the headline number swing by platform and tell you nothing. They are measured
**separately**, on Linux, with their own gates, by a dedicated CI job. Both halves must pass.

The eBPF collector's **60% gate is a structural ceiling, not slack**. The uncovered paths are
attach/poll/detach, which need root *and* a real `ecapture` binary to execute at all. It sits
at exactly 60 with no headroom: adding a line to that file without a matching test breaks CI.
It is intended as a ratchet — raise it when a privileged integration job runs those paths.

---

## 4. Module status

| Module | What it does | Status |
|---|---|---|
| **M0** Ingestion & expansion | recursive unpacking (archives, containers, packages) | Built |
| **M1** Format dispatcher | content-based identification and routing | Built |
| **M2** Managed code | JVM, .NET, DEX — call sites, reflection, native delegation | Built |
| **M3** Native tiers | N2 metadata, N3 constants, N3b bignum, OID scanning, packer/protector handling | **Partial** — N1/N4/N5/N6 (disassembly, heuristics, structural, emulation) not built |
| **M4** Artifact & config | certificates, keystores, TLS policy files | Built |
| **M5** Composition (SCA) | library fingerprinting, version→capability cutovers | Built |
| **M6** Dynamic analysis | sandboxed runtime observation | **Built, Linux native only** — see §5 |
| **M7** Correlator | 7 correlation rules: collapse, escalate, decompose, link, constrain, contradict, refuse-to-over-specify | Built |
| **M8** Output | CycloneDX 1.6 + 1.7, PQC classification | Built |
| **X1** Knowledge base | detection profiles, OIDs, constants, curves | Built — **expansion in flight**, see §6 |
| **X2** Budget scheduler | global time/memory enforcement | Not built |
| **X3** Evaluation harness | corpus exists; measurement harness | Not built |

---

## 5. M6 — Dynamic analysis (the newest work)

### What it does now

`scan(path, dynamic=ObservationRequest(...))` is opt-in. When requested, after static analysis
the scanner launches the target in a sandbox, attaches a collector, observes what
cryptography actually executes, and merges those observations into the same evidence stream
as everything else. The result surfaces two ways: `ScanResult.dynamic` (an account of how the
run itself went) and, for anything observed, evidence records that flow through the correlator
into the CBOM.

### Why this matters commercially

Static analysis answers *"what cryptography is present?"* Dynamic answers *"what actually
ran?"* — the difference between a library being bundled and its algorithms being invoked.
It also reaches three things static analysis structurally cannot: negotiated TLS parameters
(which do not exist until two systems talk), values behind obfuscation or reflection, and
cryptography in code that isn't in the file on disk.

### Design decisions worth knowing

- **Runtime observation outranks every static tier, automatically.** A runtime-observed
  finding scores highest in the confidence table and the correlator escalates by taking the
  maximum — so no special-case rule was needed. Conversely, *non*-observation never downgrades
  a static finding: crypto behind a feature flag that didn't run this time is not absent.
- **A hard secret-removal boundary.** Collector output is treated as untrusted input.
  Anything shaped like a key, secret, password, token, plaintext, ciphertext, IV or nonce — or
  any raw-byte or long-string blob — is rejected before it can become evidence. Rejection
  messages never echo the offending value.
- **The underlying tool writes TLS secrets to disk as a side effect. We never read that
  file**, point it at a throwaway path, and delete it unconditionally.
- **Sandbox guarantees:** wall-clock budget, CPU/memory/process limits, and kill-*tree*
  (not just the parent PID) on timeout. A run killed on budget is reported as truncated, never
  as a clean run that happened to find nothing.

### Verified limitations

- **One collector.** eBPF on Linux native only. No Frida, CLR profiler, JVM/Android or
  Windows collectors — so Windows, macOS, Android and managed-runtime targets get **static
  analysis only**.
- **No negotiated cipher suite yet.** The collector reports the negotiated TLS *version*. The
  cipher suite is resolved inside the upstream tool's own data structure but never logged, so
  it does not reach us; extracting it needs a patch to that tool's source, which is scoped but
  not attempted.
- **An upstream bug we work around.** The tool's own per-process filter returns zero events in
  the mode we need (reproduced four independent ways against a working control). We therefore
  run it unscoped and rely on the sandbox's one-target-per-run isolation instead. This
  assumption is documented in code and must be revisited if the collector is ever run outside
  that isolation.

---

## 6. X1 knowledge base expansion (in flight, uncommitted)

**The gap being closed:** the output layer can *name* 66 algorithms while the detection layer
could *find* 26 — and among the nameable-but-undetectable were MD5, DES, 3DES, RC4 and
Blowfish, which are exactly what a CBOM exists to flag.

**The approach:** the knowledge base becomes a *compiled artifact* rather than a hand-typed
catalog — vendored upstream snapshots (CycloneDX definitions, OpenSSL objects, IANA registries,
standard curve parameters) compiled by checked-in generator scripts into generated modules,
with CI verifying the checked-in output still matches a fresh generation.

**Landed so far:** 27 vendored snapshot files across 5 sources, 4 generator scripts, 3
generated modules (194 curves, 1348 OIDs, DES tables), 5 new test files, and a substantially
rebuilt CI. Profile count has gone from 26 to **39**. All of it passes.

**Caveat:** none of this is committed yet.

---

## 7. Risks and action items

| # | Item | Why it matters |
|---|---|---|
| 1 | **Two commits are unpushed** — including the entire dynamic integration | That work exists on one machine only. Single point of failure. |
| 2 | **X1 expansion is uncommitted** — ~40 files including vendored data and CI changes | Same exposure, larger surface. |
| 3 | **An open acceptance criterion was not closed.** A workload that launches then fails yields zero events and zero coverage flags — which reads as "observed, nothing found." The outcome *is* carried on the run summary, but no flag is emitted and no test covers it. | This was explicitly flagged during design as something to make an acceptance test "not an assumption." It is still an assumption. |
| 4 | **Sandbox hardening precondition is not enforced in code.** Resource limits assume a least-privilege worker account; nothing verifies one exists. | Documented, understood, but worth closing before the sandbox is trusted with hostile input. |
| 5 | **Two docs are stale** — ADR 0009's addendum still lists as "not built" several things that shipped the same day, and the X1 plan still says "proposed, not started." | Anyone planning from them will plan against a false picture. |
| 6 | **eBPF coverage gate has zero slack** (exactly 60%) | Next change to that file breaks CI unless tests come with it. |

**Resolution, same day.** The table above is the state that was measured; this is what
was then done about it, recorded here rather than by rewriting the rows.

- **1, 2 — closed.** The dynamic integration and the X1 Phase 0-3 expansion are committed
  and pushed to `origin/main`. No work now exists on one machine only.
- **3 — closed.** `CoverageFlag.DYNAMIC_WORKLOAD_FAILED`, emitted per workload by
  `observe._workload_failure_flags` and covered by three tests, one of them on the
  `ScanResult` itself. A workload that launches and fails no longer reads as "observed,
  nothing found." See ADR 0009's 2026-09-17 addendum.
- **5 — closed.** ADR 0009 has a second dated addendum listing what actually shipped and
  what genuinely remains; the X1 plan header now reads "Phases 0-3 done, Phases 4-7 open."
- **4 — still open.** Enforcing the least-privilege worker account in code is a change to
  the sandbox's launch path, not a documentation fix, and is the next hardening item
  before the sandbox is trusted with hostile input.
- **6 — still open, and deliberately so.** The eBPF gate stays at its measured ceiling of
  60%. It is a ratchet: it rises when a privileged integration job runs the attach/poll
  paths for real, never by widening the gate.

---

## 8. What comes next

Roughly in dependency order, not committed to dates:

1. **Close the loop on items 1–5 above** — push, commit, fix the two stale docs, add the
   failed-workload acceptance test. Low effort, removes real risk.
2. **Broaden M6 platform coverage** — a Frida collector unlocks Windows, macOS, Android and
   JVM targets; a CLR profiler unlocks .NET. This is the single biggest step change in what
   dynamic analysis is worth commercially, since today it covers one platform.
3. **The cipher-suite patch** — turns "TLS 1.3 was negotiated" into "TLS 1.3 negotiated
   `TLS_AES_256_GCM_SHA384` with X25519," which is the finding PQC migration actually needs.
4. **Finish the X1 expansion** and land the detection profiles for the classically-weak
   algorithms currently nameable but undetectable.
5. **X2 budget scheduler and X3 evaluation harness** — the harness in particular, because
   without it we report that the scanner works rather than measuring how well.

---

## 9. Honest framing for stakeholders

What is defensible to claim today: a complete, tested static CBOM pipeline with genuine
evidence correlation and honest confidence scoring, plus runtime verification on Linux native
targets that no purely-static tool can match.

What is not: dynamic analysis is **not** general-platform yet, and the project has **no
measured accuracy figures** of its own — X3 (the evaluation harness) is unbuilt, so quality
claims rest on the test suite and the published research ceilings the design was built
against, not on our own benchmark numbers. That gap is worth closing before any external
accuracy claim is made.
