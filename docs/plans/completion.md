# Completion plan

**Written:** 2026-09-26. **Purpose:** the shortest defensible path from where the project
actually is to done. One page, because the risk at this stage is not under-planning.

## Where it actually is

Phases 0–8 of ADR 0001 are complete: schema, ingestion, native presence tiers, PQC/X1,
managed code, correlator, CycloneDX output, spikes. M6 dynamic is built (Linux native,
Frida in flight). 108 source files, ~43,000 lines, 1,848 tests.

Three things are unbuilt: **X3** (evaluation harness), **X2** (budget scheduler), and the
deep native tiers **N1/N4** — with **N5/N6 written off** (N6 on a verified non-commercial
licence, N5 because its published capability is symmetric-only and so does not serve
migration).

## The ordering insight

The instinct is to finish the feature list: build N1, build N4, then measure. That is
backwards, and the same mistake Phase M just corrected for N1.

**X3 comes first, because X3 tells us which of the remaining features is worth building.**
The project currently has no measured accuracy of any kind. Every quality claim rests on
the test suite and on published research ceilings. Until there is a recall number, a
decision to build N4 is a guess about where the misses are — and the two most recent
measurements both overturned the prior assumption (Phase M shrank N1 to stripped-binaries-
only; D14 showed six confident detections were noise). There is no reason to expect the
next guess to do better.

X3 also converts work already done into visible results, which is the honest answer to
"a lot of implementation without much to show".

## The ground-truth problem, and the way through it

`scripts/scorecard.py` states why recall was never measured: *"no such list exists as
citable ground truth — a library's documentation describes its API surface, not which
constants survive `-O2` into a stripped archive."* That is correct, and it is why the
scorecard measures baseline *diffs* rather than accuracy.

The way through is to stop looking for an external list and **derive ground truth from the
artifact**:

> For an **unstripped** build, the symbol table is an authoritative inventory of what was
> compiled in. `AES_encrypt` present means AES is there. No `mlkem`/`kyber` symbol among
> 8,075 means ML-KEM is not — which is exactly the argument that proved D14's six PQC
> detections false, and it held up.

That gives a denominator that is auditable, derived from the binary rather than from prose,
and already validated in anger. Then:

> The corpus builds every library **stripped and unstripped from identical source**. Take
> ground truth from the unstripped member; run detection against the **stripped** twin.

That is a controlled experiment: same code, same compiler, same flags, symbols removed.
Recall on the stripped twin is the number that matters, because it is the artifact class a
customer actually ships.

**Known limits, stated up front so the number is not over-read.** Symbol-derived truth
undercounts inlined or fully-internal primitives that leave no symbol, so recall against it
is a *lower bound on what is present* and can be pessimistic. It cannot speak for stripped-
only artifacts with no unstripped twin. And it says what is *compiled in*, not what is
reachable — a different question, which M6 answers.

## Phases

### C1 — X3 evaluation harness · size: medium · the gate for everything after

Derive per-artifact ground truth from unstripped symbol tables via a symbol→algorithm map
(reuse `harvest_symbols.matched_algorithms`, now that D1–D4 are fixed). Measure recall and
precision per artifact class, per tier, and per algorithm. Report the **misses by name** —
an aggregate percentage hides which algorithms are invisible, and the list of misses is the
actual work queue for C3.

Acceptance: a recall number per artifact class with its denominator shown; the miss list;
and the harness wired so a change that loses recall fails loudly, as the scorecard already
does for identities.

### C2 — PE and Mach-O symbol tables · size: small

`symbols.py` reads ELF `.symtab` only, so Phase M could not measure PE or Mach-O and
`docker.exe` gets function names solely from Go metadata. PE exports and the Mach-O symbol
table are the same shape of work as L2 and close the measurement gap C1 would otherwise
report as unknown rather than as a miss.

### C3 — Act on the miss list · size: unknown until C1 runs, and that is the point

Whatever C1 names. If the misses are constants X1 does not carry, that is a profile
expansion. If they are algorithms with no constant signature at all, that is the case for
N4a/N4b. If they are concentrated in stripped binaries with no symbols, that is the case
for N1 — already scoped by Phase M to exactly that class.

**Do not pre-commit to N1 or N4 before this.**

### C4 — M6 platform breadth · size: medium, partly in flight

Finish the Frida collector. Today dynamic analysis covers Linux native only; Frida reaches
Windows, macOS, Android and JVM. Independent of C1–C3 and can run in parallel.

### C5 — Close the small debts · size: small

- **D8** — move `N4_HEURISTIC` from `SpecificAlgorithmTier` to `FamilyOnlyTier`, so the
  restriction is a compile-time fact. Two lines, must land before any N4 work.
- **D9** — `gnutls` and `nss` have corpus directories but no recipe at all.
- **D10** — Go `buildinfo` pre-1.18 pointer encoding, now cheap because L1 supplies the
  address map it needs.
- **Scorecard baseline** — currently red: 8 identities lost (all verified false positives,
  see D14) and 32 gained (new profiles plus botan/libtomcrypt entering the corpus). Needs
  one owner to review both halves and re-baseline.

### X2 — budget scheduler · genuinely optional

A global time/memory ceiling. Nothing else depends on it, and the M6 orchestrator already
bounds the one unbounded thing.

## Sequence

```
C1 (X3)  ──> C3 (act on the miss list)
   ^              ^
   └── C2 (PE/Mach-O symbols, so C1 can see those classes)
C4 (Frida) and C5 (small debts) run in parallel, no dependency
```

## What "done" means

- **Defensible static CBOM product, ELF/Linux** — already true today.
- **Defensible with numbers attached** — C1. This is the gate for any external claim.
- **Everything in the architecture doc** — C1–C5, with N5/N6 written off and X2 optional.
