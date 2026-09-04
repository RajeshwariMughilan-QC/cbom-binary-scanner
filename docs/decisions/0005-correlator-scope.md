# ADR 0005 — Evidence correlator (M7) scope: four rules now, two deferred

**Date:** 2026-08-29
**Status:** Accepted — rule 1 superseded by
[ADR 0007](0007-composition-fingerprinting-scope.md), which wires it once M5 existed to
supply the version-scoped constraint this ADR describes below as missing; rule 3
superseded, in a **narrower form**, by
[ADR 0008](0008-artifact-config-scanner-scope.md), which wires it once M4 existed to supply
a real, explicit conflicting claim (a `java.security` disabled-algorithms directive vs. an
independently-found usage claim) — the broader, N5-dependent form this ADR originally
envisioned for rule 3 (see below) is still deferred.

## Decision

Phase 6 implements four of the architecture doc's seven correlation rules (§11) — rule 5
(collapse occurrences), rule 2 (escalate on corroboration), rule 6 (decompose composites),
and rule 4 (resolve cross-module references, the JVM-native bridge) — plus verifies rule 7
(refuse to over-specify) survives correlation intact. Rules 1 (constrain by library
version) and 3 (downgrade on contradiction) are explicitly not implemented this phase.

## Why rules 1 and 3 are deferred, not stubbed

Both need a real, present-day input this project hasn't built:

- Rule 1 needs M4 (SCA/library identification) and M5 (library-to-algorithm mapping) to
  supply a version-scoped constraint ("this is OpenSSL 3.0.2, which doesn't support X") for
  the correlator to narrow M3's hypotheses against. **Update (ADR 0007): M5 now exists —
  rule 1 is implemented in `correlator/constrain.py`.**
- Rule 3 needs a genuinely *conflicting* claim — from N5 (structural matching) or from
  M4/M5 — to downgrade a structural finding against. Nothing this project has built
  produces a conflicting claim about the same finding today. **Still true after ADR 0007**
  — M5 produces a *constraining* claim (rule 1), not a *conflicting* one against N5's own
  structural output, so rule 3 remains deferred at that point. **Update (ADR 0008): M4 now
  exists and does produce a real conflicting claim** — a `java.security` disabled-algorithms
  directive vs. an independently-found usage claim for that same name — so rule 3 is
  implemented in `correlator/contradict.py`, in exactly that narrow form. The broader,
  N5-dependent form (a structural finding vs. a library-capability fact) this ADR originally
  described is still deferred; see ADR 0008 for the full reasoning.

Writing correlation logic for inputs that don't exist yet would be exactly the
over-scoping mistake this project's own standards exist to catch — the same reasoning ADR
0004 used to ground the Phase 5 resolver in real evidence rather than an assumed design,
and the same reasoning the Phase 5 plan used to defer Joern pending real evidence of need.
A no-op or synthetic implementation of rules 1/3 would be worse than an honest gap: it
would look complete without being exercisable by anything real, and would need to be
rewritten anyway once M4/M5/N5 actually exist and reveal what shape their real output
takes. The correlator package (`_internal/correlator/`) is structured so adding rule 1 or 3
later is a new module (`constrain.py`, `contradict.py`), not a redesign of `collapse.py`/
`decompose.py`/`link.py`.

## What was built, grounded in real evidence

- **`collapse.py`** (rules 5 + 2): groups `EvidenceRecord`s by `(hypothesis type,
  hypothesis name)` within one `ScanResult`, computing confidence via `confidence.py`'s
  existing `score`/`escalate` — no new confidence math, reusing Phase 1's exhaustively
  tested table exactly.
- **`decompose.py`** (rule 6): a real table of standard JCA `Signature` composite algorithm
  names, the exact ones found in the real BouncyCastle jar (`SHA256withRSA`,
  `SHA256withECDSA`, `SHA512withRSA`, `SHA512withECDSA` — same jar, same pinned version, as
  ADR 0004's Step 2 validation). Merges a decomposed half into any independently-found
  asset for that component algorithm rather than duplicating it — a real bug (a discarded
  synthetic asset id left dangling in the sibling half's cross-reference) was caught by a
  test built specifically for this merge case before it shipped.
- **`link.py`** (rule 4): closes a real, concrete gap found while designing this phase —
  `pipeline.py`'s native-delegation matching only ever emitted a record for the *not
  found* case; the success case (a `.so`/`.dll` sibling present and already scanned)
  produced nothing a correlator could link against. Added
  `CoverageFlag.NATIVE_DELEGATION_RESOLVED` to close that gap, then built `link.py` to
  connect the JVM-side and M3-side `EvidenceRecord`s it makes discoverable. Verified
  end-to-end against real bytecode (`CryptoUsage.class`) and a real corpus binary
  (`libsodium.a`, bundled into the test jar under the name the delegation resolves to) —
  not just hand-built fixtures.

## What stays additive, not a replacement

`ScanResult` gained one field, `assets: tuple[CryptographicAsset, ...]` — `evidence` and
`coverage` are untouched. Every `EvidenceRecord` a producer module wrote is still there in
full; `assets` is a correlated *view* over that same data, so nothing is hidden or lost by
correlating.
