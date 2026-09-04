"""M7 — the Evidence Correlator (architecture doc §11): "This is the core of
the product. Everything before it is a supplier; everything after it is
formatting." Turns the flat, unmerged `EvidenceRecord`/`CoverageRecord` list
every producer module (M2, M3, X1) writes into a small set of
`CryptographicAsset`s — one per real algorithm/family found, each carrying
every occurrence that supports it, an honestly-escalated confidence, and
(where a composite name warrants it) links to the components it decomposes
into.

**Correlation rules implemented here** (architecture doc §11), and why —
see `docs/decisions/0005-correlator-scope.md` for the full reasoning:

- Rule 2 (escalate on corroboration) + Rule 5 (collapse occurrences) —
  `collapse.py`, applied together as one grouping operation.
- Rule 6 (decompose composites) — `decompose.py`.
- Rule 4 (resolve cross-module references — the JVM-native bridge) —
  `link.py`.
- Rule 1 (constrain by library version) — `constrain.py`, added once M5
  (`_internal/composition/`) existed to supply a real, version-scoped claim
  about what a fingerprinted library actually implements (see
  docs/decisions/0007-composition-fingerprinting-scope.md). Downgrades a
  contradicted PQC-family asset's confidence by one step
  (`confidence.py`'s new `downgrade`) rather than removing it.
- Rule 7 (refuse to over-specify) — already enforced at the type level by
  `evidence.py`'s `FamilyOnlyTier`/`SpecificAlgorithmTier` split; this
  package's job is to not undo that guarantee while collapsing, not to
  re-implement it.
- Rule 3 (downgrade on contradiction) — `contradict.py`, added once M4
  (`_internal/artifact_config/`) existed to supply a real, explicit
  conflicting claim: a `java.security` `jdk.tls.disabledAlgorithms`/
  `jdk.certpath.disabledAlgorithms` directive vs. an independently-found
  usage claim for that same disabled name. See
  `docs/decisions/0008-artifact-config-scanner-scope.md`.

**This is narrower than ADR 0005's original rule 3 envisioning.** That ADR
imagined rule 3 needing a genuinely *conflicting* claim from N5 (structural
matching), which still doesn't exist. M4 supplies a different, real
conflicting-claim shape instead — policy-file-disabled vs. claimed-used —
so `contradict.py` implements exactly that narrow form, not the broader
N5-dependent one. Writing correlation logic for an input that doesn't exist
(N5's structural-vs-library case) would still be the over-scoping mistake
this project's own standards exist to catch (see ADR 0004, and the Joern
go/no-go reasoning in the Phase 5 plan); the broader form stays a
deliberately deferred capability with a clear trigger for revisiting it —
once N5 exists and produces its own real conflicting claim, add a second
module here for it, not a redesign of what's here.
"""

from __future__ import annotations
