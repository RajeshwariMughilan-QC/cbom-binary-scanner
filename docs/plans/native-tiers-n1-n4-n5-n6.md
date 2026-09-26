# Native tiers N1/N4/N5/N6 

**Status:** planned, not started. **Written:** 2026-09-25.
**Amended:** 2026-09-25 by `docs/research/0001-native-tier-crypto-identification.md`,
which verified the prior art and licences this plan named on trust. Passages it corrected
are marked **[amended 0001]** below; read the dossier before acting on any of them.
**Scope:** the four unbuilt native tiers from `cbom-binary-scanner-architecture.md` §7 —
N1 (disassembly/CFG recovery), N4 (code heuristics), N5 (structural matching),
N6 (behavioural emulation).

This is a plan, not a commitment to build. ADR 0001 gates all four on Phase 8 spike
outcomes and `docs/roadmap-v2-gap-closure.md` warns specifically against integrating
Ghidra "before N4/N5 exist" — building the deep tier for evidence that does not yet
exist is the mistake ADR 0004/0005/0007 already name. The plan below is written so that
each phase produces the evidence the next one needs, and so that stopping after any
phase leaves something defensible rather than a half-built pipeline.

## What exists already, and what does not

| Piece | State |
|---|---|
| `FamilyOnlyTier.N5_STRUCTURAL` | **Exists.** The schema already forbids N5 from naming a specific algorithm. |
| `SpecificAlgorithmTier` native members | **Exist.** Enum names are reserved; no producer emits them. |
| `native/elf.py`, `pe_imports.py`, `macho.py` | **Exist.** Structural parsing only — sections, imports, `.dynsym`. No instruction decoding anywhere. |
| LIEF (Apache-2.0) | **Already a dependency** (`macho` extra). Parses containers; **does not disassemble**. |
| A firmware/embedded classifier | **Does not exist.** Grepped: nothing in `_internal/` classifies a target as firmware. |
| Any disassembler | **Does not exist.** |

## The dependency problem, and how this plan breaks it

The architecture doc has N4, N5 and N6 all consuming N1's output. The roadmap says N1
(Ghidra) is only justified once N4/N5 produce candidates worth the cost. Taken together
that is circular, and it is the reason this work has never started.

It resolves once you notice N4 does not actually need Ghidra. N4 as specified is
*statistical*: bit-manipulation instruction ratio, loop density, large-multiply
sequences. That needs instruction decoding, not function-boundary recovery or P-code.
A linear-sweep disassembler over the executable sections gives it, in-process, at a tiny
fraction of Ghidra's cost.

```
N4-lite (Capstone, linear sweep)  ──produces──>  candidate functions/regions
        │                                                   │
        │ evidence that deep analysis is worth paying for   │
        v                                                   v
      N1 (Ghidra, subprocess, bounded)  ──P-code + CFG──>  N5, N6
```

So: **N4 first on a lightweight disassembler, N1 only once N4's candidate rate is
measured.** If N4 flags 60% of every binary, N1 is not justified and the plan should
stop — that is a real possible outcome and a kill criterion below, not a formality.

## Hard prerequisites, each of which blocks a specific phase

1. **A firmware/embedded classifier blocks N4.** The architecture doc makes suppression
   on firmware/embedded targets a *safeguard*, not a tuning option: "device-driver code
   that manipulates hardware registers has the same statistical profile as
   cryptography, and this is a documented cause of severe false positives." No such
   classifier exists. Shipping N4 without one ships the documented failure mode.
2. **A bounded subprocess host blocks N1.** Ghidra is a JVM CLI, and its own
   `-analysisTimeoutPerFile` is confirmed not to reliably stop infinite loops during
   auto-analysis. It needs a hard external wall-clock and process kill. M6's
   `orchestrator.py` / `orchestrator_windows.py` already implement exactly that
   (CPU/memory/process limits, kill-tree) and are the natural host — this is reuse, not
   new machinery.
3. **A candidate-rate measurement blocks N5 and N6.** Both are expensive and both
   consume N1. Neither should start before N4's precision is known.
4. **Licence re-verification blocks every integration. [amended 0001 — done, and one
   result is a blocker.]** Capstone is **cleared**: BSD, v5.0.9, wheels for `win_amd64`,
   manylinux, musllinux and macOS, installable in this environment. `cwe_checker` is
   LGPL-3.0 but is no longer relevant (see Phase N6). **BinCrypto — the actual N6
   technique — is CC-BY-NC-SA-4.0 and is unusable in a commercial product.** The original
   text of this item, retained because the rule still governs every future integration:
   these tools were named on the basis of general knowledge, *not* verified against their
   own `LICENSE` files in that pass. The project's standing rule is to verify before
   committing — do that at the start of the phase that needs each one, exactly as
   `docs/roadmap-v2-gap-closure.md` Part 2 did for LIEF/capa/Ghidra/Frida.

## Phase N4a — the firmware/embedded classifier

**Goal:** the safeguard N4 cannot ship without.

**[amended 0001]** Use the published four-type firmware taxonomy from Helmke et al.
(NDSS 2025) as the output vocabulary rather than a general-purpose/embedded boolean:
Type-0 conventional desktop/server, Type-I retrofitted general-purpose (stripped Linux
plus BusyBox — routers, Android), Type-II special-purpose (VxWorks), Type-III bare-metal.
N4b runs on Type-0 and Type-I; it is suppressed on Type-II and Type-III. Type-I is the
case that matters and the reason a boolean is not enough: an OpenWRT binary is ARM and
stripped but still has libc and a dynamic loader. The taxonomy is borrowed and citable;
the classifier and its accuracy remain ours to build and measure, so the hand-checked
truth table below is the only accuracy evidence there will be.

Classify a native artifact as general-purpose or firmware/embedded from evidence already
being parsed: ELF machine type (ARM/MIPS/RISC-V/Xtensa/AVR weigh toward embedded),
absence of a dynamic loader segment, static linking, missing libc imports, a
`.text`-dominated section layout with no `.dynamic`, and known firmware container
provenance from the ingestion chain (`containment_chain` already records it).

**Acceptance gate:** classification is reported as a `CoverageFlag`, never silently
applied; every corpus artifact is classified and the whole set hand-checked, since the
corpus is small enough that a per-artifact truth table is honest ground truth rather
than a guess. Ambiguous classifies as embedded — the safe direction, because the cost of
a wrong "general-purpose" is the documented false-positive flood.
**Size:** small-medium. **Risk:** low.

## Phase N4b — code heuristics

**Goal:** flag "this region looks cryptographic" — never an algorithm name.

Linear-sweep disassembly of executable sections; per-region instruction histograms;
score on bit-manipulation ratio (XOR/ROL/ROR/SHL/SHR/AND/OR density), loop density, and
wide-multiply sequences (`MUL`/`UMULH`/`MULX`) that indicate bignum arithmetic.

**[amended 0001]** The canonical threshold for this heuristic — 55% bitwise-arithmetic
instructions, from Gröbert et al. (RAID 2011) — was measured over a *dynamic instruction
trace*, not a static disassembly. It does not transfer to a static counter unchanged. Two
consequences: score **per detected loop body**, which is the nearest static analogue to
the population the number was measured over; and treat 55% as a prior to be re-derived on
our corpus, never as a shipped constant. Where's Crypto (USENIX Sec 2021) independently
confirms this heuristic class is "highly prone to false positives, especially on embedded
systems where heavy bitwise arithmetic is typically present as part of memory-mapped
register operations" — which is the citation for why Phase N4a gates this one.

Emits **candidate regions only**, at family-level-or-weaker confidence. This tier is
structurally incapable of naming an algorithm and the type system should say so — add an
`N4_HEURISTIC` member to `FamilyOnlyTier`, not to `SpecificAlgorithmTier`, so the
restriction is a compile-time fact the way N5's already is.

Suppressed outright when Phase N4a classifies the target as firmware/embedded.

**Acceptance gate:** measured precision against the corpus — known-crypto regions
(libsodium's `crypto_*`, OpenSSL's `EVP_*`) should score above the threshold, and
the *rate across whole binaries* must be reported. **Kill criterion: if N4 flags more
than ~25% of a general-purpose binary's code, it is not a selector and the plan stops
here** rather than using it to justify N1.
**Size:** medium. **Risk:** medium — this is the tier with a documented history of false
positives, which is why the gate is a measured rate and not a demo.

## Phase N1 — disassembly and structure recovery (Ghidra)

**Goal:** function boundaries, CFG and P-code for the small set N4b selected.

Ghidra headless (`analyzeHeadless`, Apache-2.0, confirmed) as a **bounded subprocess**
under the M6 orchestrator, never on the default per-file path — only for N4b candidates.
Carries the architecture doc's **disassembly confidence flag** so later tiers know when
their input is unreliable. Go binaries additionally get function-name recovery from Go's
embedded metadata.

**Acceptance gate:** a hostile-input timeout test that proves the *external* kill works
when Ghidra's own timeout does not (this is the documented gap and the reason the
subprocess bound is mandatory); throughput measured per artifact class and reported
against the Phase 7 scorecard.
**Size:** large. **Risk:** high — heavyweight, JVM, subprocess, and the timeout gap.
Mitigated by never being a default path.

## Phase N5 — structural matching

**Goal:** identify *unknown or proprietary* crypto by structural class — the only
technique that can.

Match CFG/P-code shape against Feistel networks, SPNs, Montgomery ladders and NTTs.
**Family-level only, enforced by the existing `FamilyOnlyTier.N5_STRUCTURAL`** — the
schema is already built for this. The restriction is not caution, it is a published
failure mode: CAST, ARIA and SM4 reliably misidentify as AES.

**Acceptance gate:** **[amended 0001 — the original gate named the wrong failure.]**
Published results (Where's Crypto, USENIX Sec 2021) show structural matching classifies
CAST, SM4, SEED, Camellia, Blowfish and DES correctly as *Feistel*; they are Feistel
ciphers, and it is signature/heuristic matching, not structural matching, that mistakes
them for AES. Reproduce the paper's actual results instead: CAST, SM4, SEED and Camellia
must each yield a Feistel *family* claim; **the AES key schedule must not be reported as a
cipher** (it matches the Feistel signature — the paper's own false positive); RC2, SHA512
and Twofish are expected misses and their absence is not a failure. **Write no
stream-cipher signature** — the paper: "the defining property of stream ciphers is two
data streams being XOR-ed together [...] identifying instances of XOR results in an
overwhelming number of false positives." Cost anchor: that paper needed 39m47s for a
1.7 MB `libcrypto.so.1.1` on a Ryzen 3600. Note also that its results are footnoted with
functions IDA misclassified as integer arrays — direct evidence that N1 must genuinely
precede N5. Cross-checked against X1: an N5 SPN claim on a region where N3 already
found the AES S-box is corroboration; an N5 claim with no X1 support anywhere is the
interesting case and should be reported as such.
**Size:** large. **Risk:** high. The architecture doc labels this "planned for v2" and
nothing found in this research pulls it forward.

## Phase N6 — behavioural emulation

**Goal:** the technique that survives compiler optimisation best.

**[amended 0001 — attribution corrected and the integration path is closed.]** The 2025
result is **BinCrypto** (Hu et al., PACMPL/OOPSLA 2025): path-insensitive emulation with
values represented as intervals, so every basic block is analysed exactly once — complete
block coverage at bounded cost, 83.2% average accuracy, roughly twice Where's Crypto. It
is **not** built on `cwe_checker`; `cwe_checker` is a real Ghidra-backed
abstract-interpretation framework (LGPL-3.0) but it is a vulnerability-pattern checker and
is not the source of this result. That reference is struck.

**BinCrypto's own code is CC-BY-NC-SA-4.0 (verified against its `LICENSE.txt`) —
non-commercial, and ShareAlike on top.** It cannot be used, vendored, linked or derived
from in this product. The technique is published and free to reimplement; the
implementation is not available to us. That turns this phase from "integrate an external
framework" into "reimplement an OOPSLA paper from scratch", which is a materially larger
and riskier piece of work than this plan priced. Further: BinCrypto preprocesses with
IDA Pro 7.7 (those scripts unreleased) or Ghidra, is evaluated on x64 only, takes over an
hour on a full `libcrypto`, and needs **300+ GB of memory** on obfuscated variants.

**Acceptance gate:** **[amended 0001]** the reproduction gate is now the whole of the
phase, because there is nothing left to integrate afterwards. Recommendation: **downgrade
N6 from a planned phase to a watch item** — revisit if the authors relicense or a
permissive reimplementation appears. If it is nonetheless pursued, the artifact must
reproduce first (budget the 300 GB memory case explicitly as a hardware decision), and it
must be measured against N5 on the same candidate set, since two expensive tiers that
agree on everything means one of them is redundant.
**Size:** largest in the plan. **Risk:** highest — depends on N1, on an external
framework, and on a research result reproducing.

## Sequencing, and where to stop

```
N4a (classifier) -> N4b (heuristics) -> [MEASURE] -> N1 -> N5 -> N6
                                            |
                                            +-- stop here if the candidate rate is poor
```

N4a and N4b are worth doing on their own: a measured "this region looks cryptographic"
signal has value in the correlator even if no deep tier is ever built. Everything from
N1 onward is justified only by N4b's measured output. N5 and N6 both being built is a
decision to make *after* N5, not now.

## Open questions for the owner

1. **Is a family-level-only signal worth the build?** N4 and N5 can never name an
   algorithm. If the product's value is specific algorithm identification for a CBOM,
   these tiers contribute candidate selection and unknown-crypto discovery, not names.
2. **Is unknown/proprietary crypto discovery in scope?** It is the one thing only N5
   provides. If the answer is no, N5 and N6 are both hard to justify and the plan should
   end at N4b.
3. **Ghidra as a runtime dependency** — a JVM install becomes a deployment requirement
   for the deep path. Acceptable, or should N1 be an offline enrichment step instead?

## Sources

- `cbom-binary-scanner-architecture.md` §7, Tiers N1/N4/N5/N6 (definitions, the
  firmware-suppression safeguard, the CAST/ARIA/SM4 failure mode, the range-tracking
  approach)
- `docs/decisions/0001-phase-plan.md` — phase 9+ gating on Phase 8 spike outcomes
- `docs/roadmap-v2-gap-closure.md` Part 2 — verified licences and integration shapes for
  Ghidra, LIEF, capa, Androguard, Frida; the "don't build the selector before N4/N5
  exist" warning
- `src/cbom_binary_scanner/_internal/evidence.py` — `FamilyOnlyTier.N5_STRUCTURAL`
- `docs/research/0001-native-tier-crypto-identification.md` — **[amended 0001]** the
  prior-art and licence verification for every tier above, with the papers, their measured
  numbers and their stated failure modes. It supersedes the "unverified at time of
  writing" list that stood here, and adds one finding this plan does not cover at all:
  NTT-constant-table fingerprinting detects ML-KEM/ML-DSA in stripped binaries at 128/128
  recall with zero false positives, needs none of N1/N4/N5/N6, and belongs in X1.
