# 0018 — Call-graph reachability: Capstone against Ghidra, scored against execution

**Written:** 2026-10-27. **For:** the reachability step that follows the output work of
2026-10-27 (`cbom/compiler.py`'s `usage`): turning `usage=linked` into *called from the
application* or *linked, not reached*, starting with Go binaries.

## Why

Every Go 1.24+ binary links the FIPS 140 module (`crypto/internal/fips140/...`), so a program
that only hashes with SHA-256 reports AES, SHA-512, SHA-3, HMAC and a DRBG at `very_high`
confidence. The findings are true -- the code is in the file -- but the program never uses it.
The scanner can now say *where* each finding is and that it is `linked`; it cannot yet say
whether anything the application runs reaches it. That needs a call graph, and the question
this dossier answers is which engine builds it, and with which rules.

## Prior art

- **Pang et al., "SoK: All You Ever Wanted to Know About x86/x64 Binary Disassembly But Were
  Afraid to Ask", IEEE S&P 2021** ([arXiv 2007.14266](https://arxiv.org/abs/2007.14266),
  code at github.com/junxzm1990/x86-sok). Nine open-source tools, 3,788 binaries with
  compiler-derived ground truth (C/C++, Linux and Windows). Table XIII, Ghidra 9.0.4 on Linux,
  direct call graph: precision 99.99% at every level, recall 96.66% (O0), 88.91% (O2), 88.59%
  (O3). Indirect calls are where all tools fail: "GHIDRA finds an incomplete set of targets for
  88,078 indirect calls (only one target for 87,947 cases)"; ANGR resolves 43 cases. Function
  starts are the other source of loss: "tools cannot recognize many tail calls and hence, miss
  the functions indicated by their targets". Both failure modes are about *recovering*
  functions and edges in C/C++ -- which Go's `pclntab` makes moot (below), and which remain the
  real problem for stripped native code.
- **Pang et al., "Towards Optimal Use of Exception Handling Information for Function
  Detection"** ([arXiv 2104.03168](https://arxiv.org/abs/2104.03168), 2021): "recursive
  disassembly with call frames can maximize coverage, and using extra heuristic-based
  approaches does not improve coverage and actually hurts accuracy". Relevant to stripped
  native code, not to Go.
- **The Go linker's dead-code pass**, `cmd/link/internal/ld/deadcode.go` (BSD-3-Clause, The
  Go Authors), defines what "linked" means for a Go binary: a flood fill from the entry, with
  interface methods kept by matching reachable interface method signatures against methods of
  reachable types -- "extremely conservative, but easy and correct" -- and, when a function
  calls `reflect.Value.Method`/`MethodByName`, "we give up on static analysis, and mark all
  exported methods of all reachable types as reachable". So a function surviving into a Go
  binary is evidence the linker *could not prove it dead*, nothing more; and the FIPS module
  survives because its package `init`s reference it.
- **Rapid Type Analysis** (Bacon & Sweeney, OOPSLA '96, doi 10.1145/236337.236371), as
  implemented in `golang.org/x/tools/go/callgraph/rta` (BSD-3-Clause): pairs address-taken
  functions with dynamic call sites, and runtime types with interface invoke sites, to a fixed
  point. Its own stated limits: the graph "does not include edges for calls made via
  reflection"; reflection handling "isn't perfect". This is the principled form of the
  data-edge rules measured below, and the model for the one imprecision left (stored closures).
- **GoReSym** (Mandiant, MIT, verified in dossier 0017 and `vendor/goresym-licence`) recovers
  the same `pclntab` functions our reader does; it builds no call graph.

## Licences, read from the files

- **Capstone 5.0.6** -- BSD-3-Clause style, `LICENSE.TXT` shipped in the installed wheel:
  "Copyright (c) 2013, COSEINC. All rights reserved. Redistribution and use in source and
  binary forms, with or without modification, are permitted...". Already a dependency
  (`capstone>=5.0.6,<6`, the `disasm` extra). Commercial use permitted with notice.
- **Ghidra 12.2** -- Apache License 2.0, `LICENSE` at the repository root ("Apache License,
  Version 2.0, January 2004"). Commercial use permitted with notice. Needs a JDK 21 runtime.

## Measurement

**Corpus** (scratch harness, 2026-10-27; built with Go 1.24.6 unless noted, `CGO_ENABLED=0`):
four programs -- P1 `sha256.Sum256` (direct call), P2 SHA-256 through a `hash.Hash` interface
(itab dispatch), P3 `crypto.SHA256.New()` (a function value stored in a table by
`crypto/sha256`'s `init`), P4 ECDSA P-256 keygen, sign and verify with `crypto/rand` (curve
and randomness through interfaces) -- as ten binaries: P1–P4 linux/amd64, P1 and P4 stripped
(`-s -w`), P1 windows/amd64 PE, P1 and P4 linux/arm64, and P1 with Go 1.22.2 (no FIPS module).

**Ground truth.** Each program built again with `go build -cover -coverpkg=all`, run once,
and read with `go tool covdata func`: per function, did it execute. A package counts as *used*
when a **non-init** function of it executed. Counting `init` was the first mistake made: in
P1, `fips140/sha512`, `hmac`, `aes`, `drbg`, `sha3`, `aes/gcm` and `check` all "executed" --
but only `init` (CAST self-test *registration* in `cast.go`, CPU feature checks in
`*_asm.go`); no algorithm code ran. Truth is per package; Go assembly functions are not
instrumented, but every package scored also has Go functions.

**The two engines.** *Capstone*: function boundaries from `pclntab` (our reader), every
function disassembled with Capstone 5.0.6 (x86-64; arm64 with ADRP+ADD/LDR pairing), edges
from immediate call/jump targets and RIP-relative / page-relative references. *Ghidra*: 12.2
headless auto-analysis, then a GhidraScript over Ghidra's own call graph
(`getCalledFunctions`) and reference manager. Same root and edge policies in both:

| | meaning |
|---|---|
| R1 | roots: `main.main` |
| R2 | roots: `main.main` and every `pkg.init` / `pkg.init.N` (the runtime runs them before `main`) |
| E1 | edges: calls, and code references to a function entry |
| E2 | E1 + function pointers found in any data a function references (256-byte window, 2 levels) |
| E3 | E1 + Go layouts instead of a window: a funcval is one code pointer; an itab's method table has `len(inter.Methods)` entries (read at interfacetype+64); a global holding a func value points to a funcval |
| E4 | E3 + two Go-toolchain rules: a closure an `init` hands to `fips140.CAST`/`PCT` is a self-test, and `fips140/check.init.0` is the module integrity check -- both run only in FIPS mode |

E3/E4 were built in the Capstone harness only; they are Go knowledge, not disassembler
capability, and would port to a GhidraScript unchanged.

### Results

**Agreement.** On the four policies both implement, Capstone and Ghidra made the same
reached/not-reached decision for 1,162 of 1,168 (package, policy, binary) cases. The six
differences are all `crypto/internal/impl` under R1E2, where the Capstone window picked up an
adjacent pointer -- an artifact of the 256-byte window, not of the disassembler. Graph sizes
agree within 2% for code edges (P4 amd64: 10,474 vs 10,588); Ghidra counts ~30 more functions
per binary (thunks).

**Cost.**

| binary | size | Capstone (graph + 8 policies) | Ghidra (auto-analysis, `Total Time`) | Ghidra wall |
|---|--:|--:|--:|--:|
| P1 amd64 | 2.5 MB | 6.4 s | 62 s | 78 s |
| P4 amd64 | 3.7 MB | 9.0 s | 154 s | 171 s |
| P1 stripped | 1.7 MB | 7.3 s | 56 s | 69 s |
| P1 windows PE | 2.6 MB | 8.7 s | 119 s | 146 s |
| P1 arm64 | 2.5 MB | 9.0 s | 126 s | 181 s |
| P4 arm64 | 3.5 MB | 12.6 s | 584 s | 611 s |
| P1 Go 1.22 | 1.9 MB | 6.0 s | 42 s | 54 s |

Ghidra's own call-graph walk takes 2–9 s; the rest is auto-analysis, which is spent on
decompiler-grade facts (types, DWARF, data typing) reachability does not use. The bare
Capstone graph (no data edges, one policy) measured 2.2–5.2 s on the same binaries.

**Soundness and precision**, summed over the nine binaries with ground truth (93 used
packages, 99 linked-but-unused). A *miss* is a used package not reached: it would label crypto
the program uses as linked-only, which is the one error the label must not make. *Real* misses
exclude three verified inlining artifacts (below). *Linked-only found* is how many of the 99
unused packages the policy correctly leaves unreached -- the false positives it removes.

| policy | misses | real misses | over-reached | linked-only found |
|---|--:|--:|--:|--:|
| R1E1 (both engines) | 37 | 26 | 9 | 90 |
| R2E1 (both engines) | 26 | 15 | 15 | 84 |
| R2E2 (both engines) | 8 | **0** | 75 | 24 |
| R2E3 (Capstone) | 8 | **0** | 75 | 24 |
| R2E4 (Capstone) | 8 | **0** | 48 | **51** |
| R1E3 (Capstone) | 24 | 12 | 15 | 84 |

What the rows say:

1. **Code edges alone are unsound** (R2E1: 15 real misses). P2's SHA-256 behind `hash.Hash`
   and P4's elliptic-curve, SHA-512 and `crypto/rand` code are reached only through itabs and
   function values. This is the C++ virtual-call problem the SoK measured, in Go form, and
   neither engine resolves it by default.
2. **`main.main` alone is unsound** (R1E3: 12 real misses). P3's SHA-256 is fetched from a
   table `crypto/sha256`'s `init` fills at run time; without `init` roots it is invisible.
   Every package `init` must be a root -- which is also what the runtime does.
3. **Sound policies over-reach through Go's FIPS module**, and the window/layout distinction
   barely matters (R2E2 = R2E3). The paths, printed from the graph: `fips140/check.init.0 ->
   hmac.(*HMAC).Sum -> sha512.(*Digest).Write` (the integrity check, which returns at once
   unless FIPS mode is on -- coverage 8.3%), and each package's CAST closure. E4's two rules
   remove them: 24 -> 51 of 99 unused packages correctly labelled, still no real miss.
4. **What E4 still over-reaches** in P1: `fips140/aes`, `fips140/drbg`, `sysrand`, `entropy`,
   `fips140/subtle`. The path is `drbg.init -> drbg.init.func1 (funcval) -> NewCounter ->
   aes.(*CTR).XORKeyStream`: `drbg.init` stores a closure in a global (`sync.Pool.New`) that
   runs only if something calls the pool -- which only FIPS-mode `crypto/rand` does. "Stored
   for later" and "called" are the same edge to a reference-following graph; RTA's pairing of
   address-taken values with reachable load/call sites is the technique that separates them.
5. **The remaining eight misses are not misses.** `crypto.RegisterHash` (every binary) and
   `crypto/rand.(*reader).Read` (P4) executed only as inlined copies inside reached callers;
   neither has a standalone function in the binary, verified against `functab`. `pclntab`'s
   inline tree (`FUNCDATA_InlTree`) records exactly which callees were inlined where, so
   crediting them is a reader feature, not an analysis.
6. **Format and architecture do not change the answer**: stripped, PE and arm64 builds score
   identically to linux/amd64 for both engines.

## Capability comparison

| | Capstone (+ our `pclntab` reader) | Ghidra 12.2 headless |
|---|---|---|
| Function boundaries, Go | exact, from `pclntab` | exact, from `pclntab` (its Go analyzer) |
| Function boundaries, stripped C/C++ | none -- needs a function-start detector | recursive descent + patterns + EH frames; SoK recall 88.6–96.7% |
| Direct call edges | yes | yes; SoK precision 99.99% on C/C++ |
| Interface / function-value dispatch | not by itself; Go layout rules (E3) are ~60 lines | not by itself; same rules needed as a script |
| Jump tables, tail calls, non-returning calls | not handled | handled (VSA, constant propagation); SoK's main recall drivers |
| Architectures | per-arch decoding code (x86-64, arm64 done here) | all SLEIGH processors, no per-arch code |
| Types, decompilation, data typing | none | yes -- unused by reachability |
| Cost per Go binary here | 6–13 s, in process | 42–584 s, a JVM subprocess, JDK 21, external kill required (plan N1) |
| Licence | BSD-3-Clause; already a dependency | Apache-2.0; not a dependency |

## What we adopt

1. **Capstone over `pclntab`, in process, for Go binaries.** It reaches the same answer as
   Ghidra on every case measured, at 5–45x less time, with no new dependency. Ghidra's extra
   capability is all in recovering functions and edges that Go binaries hand us for free.
2. **Roots: `main.main` plus every package `init`** (R2). Anything less misses registry
   dispatch (finding 2).
3. **Edges: calls, code references, and Go data layouts** (E3): funcval, itab with its
   interface's method count, pointer to funcval. Not a byte window: it reached the same set
   here but has no defined meaning, and over-reached on the one policy where they differed.
4. **The two FIPS-mode rules** (E4), each named in the output when it cuts an edge, gated on
   the binary's GODEBUG `fips140` default from `buildinfo` (dossier 0003 already reads it):
   with `fips140=on` the self-tests run and the edges stay.
5. **Credit inlined callees from `pclntab`'s inline tree** before calling a package unreached.
6. **The output stays inventory.** A package reached gets `usage=called` with one root-to-
   function path as its basis; one not reached gets `usage=linked-only` with the reason
   ("reached only from the FIPS 140 self-test, which runs only with GODEBUG=fips140=on").
   Nothing is removed from the CBOM.

## What we reject, for now

- **Ghidra on the default path.** Same answer, 5–45x the time, a JVM. It stays the plan-N1
  enrichment for **stripped C/C++**, where function recovery is the actual problem and
  Capstone has nothing to offer -- and the offline oracle for checking our graph on new Go
  versions (the harness used here is that check).
- **The 256-byte data window** (E2), replaced by E3.
- **`main.main`-only roots** (R1).

## Open problems, honestly

- **Stored closures** (finding 4): ~half the remaining over-reach. Needs RTA-style pairing:
  a function stored into a global becomes reachable only when a reachable function loads that
  global and makes an indirect call. Worth a follow-up measurement before building.
- **Reflection** (`reflect.Value.Call`, `MethodByName`) and `//go:linkname` defeat any static
  graph; the linker itself gives up on the former. Where the binary calls them, the honest
  label for unreached crypto is *not proven unreachable*, and the output must say so.
- **Ground truth is one run per program.** A package that runs only on an error path or a
  flag would be "unused" in truth and correctly "reached" here; the corpus is too small to
  show that case. Scale-up target: the crypto-bench Go set (`go-fips140-module` tag), with
  coverage builds as truth.
- **Native (C/C++) binaries are not measured here.** Their direct-call graph is Capstone +
  symbols/relocations for unstripped code; for stripped code the SoK numbers above are the
  expectation and Ghidra the tool.

## Amendments to the plan

- The reachability step is **Go first**, with the rules above; native follows separately.
- `usage` gains `linked-only`, emitted only from a completed, sound-policy analysis, with
  the cutting rule or the missing path as its basis.
- Plan N1 (Ghidra) keeps its scope -- stripped native only -- now backed by measurement for
  the Go case as well.
