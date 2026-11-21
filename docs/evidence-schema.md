# Evidence schema (Phase 1)

The typed contract every producer module (Phases 2-5) emits into, and the correlator
(Phase 6) consumes from. Source: `src/cbom_binary_scanner/_internal/evidence.py` and
`confidence.py`. This doc explains the shape and the two procedures every future
contributor needs; it does not restate the docstrings, which are the field-by-field
reference.

## Why this exists

Both source design docs describe an evidence record informally (architecture doc §11's
M7 unified schema; QDrishti's dict-shaped findings, audited in
`docs/decisions/0002-requirements-audit-of-qdrishti.md`). Phase 1 makes this concrete,
typed, and testable before any producer module is built, so every later module targets
one contract instead of each inventing its own shape.

## The core types

- **`EvidenceRecord`** — one piece of evidence about cryptography in an artifact. Frozen
  dataclass, serializes via explicit `to_dict()` (never `dataclasses.asdict` reflection).
- **`Hypothesis`** — either `AlgorithmFamily` ("SPN-block-cipher, 128-bit block") or
  `SpecificAlgorithm` ("AES-256-GCM"). Never a bare string — the distinction is what makes
  "refuse to over-specify" enforceable.
- **`ProducerTier`** — `FamilyOnlyTier | SpecificAlgorithmTier`, two *distinct* enum
  classes, not one enum with a "family-only" flag. This is what makes the over-specification
  guard a type error rather than a runtime check — see below.
- **`EvidenceType`** — coarse category (`STATIC` / `RUNTIME_OBSERVED` / `ML_HEURISTIC`),
  used only for the two correlator rules stated at that granularity (runtime always
  outranks static; ML is never a sole basis). Finer-grained distinctions live in
  `ProducerTier`, not duplicated here.
- **`Confidence`** — one of five literal levels, never a raw float. Produced only by
  `confidence.score()`.
- **`CoverageFlag` / `CoverageRecord`** — the honesty-contract signal. Every flag
  QDrishti's binary scanner emits today has a member here (see the requirements audit).

## The over-specification guard

`FamilyOnlyTier` (currently just `N5_STRUCTURAL`) and `SpecificAlgorithmTier` are separate
enum types. `build_family_evidence()` accepts only a `FamilyOnlyTier` and only an
`AlgorithmFamily`; `build_algorithm_evidence()` accepts only a `SpecificAlgorithmTier` and
only a `SpecificAlgorithm`. A future N5 implementation that tries to call
`build_algorithm_evidence(..., producer_tier=FamilyOnlyTier.N5_STRUCTURAL, ...)` gets a
`mypy --strict` `arg-type` error — proven by `tests/typing/test_family_only_guard.py`,
which runs mypy against `tests/typing/fixtures/family_only_violation.py` (a file that must
fail type-checking) and asserts it does. That fixture is excluded from the project's own
`mypy` gate (`pyproject.toml`'s `[tool.mypy] exclude`) since it can't be both "must fail"
and "part of a clean gate".

`EvidenceRecord` itself stays directly constructible (not hidden behind the builders) —
the correlator (Phase 6) legitimately needs to build derived records (e.g. a downgraded
copy of an existing finding), and tests need to construct arbitrary combinations. The
guard lives at the *producer* boundary, where it matters: a tier's own code only ever has
access to the builder matching its tier type.

## The confidence table

`confidence.py`'s `_TABLE` maps `(ProducerTier, corroboration_bucket)` to `Confidence`,
where `corroboration_bucket` is `min(corroboration_count, 2)` — 0/1/2+. It's a literal
dict, not a formula with weights, per the explicit design rule (handoff doc, open question
#2): explainability over calibration for a compliance artifact. Every entry has a stated
rationale in the module docstring, sourced from either the architecture doc's tier summary
table (§7) or a measured ceiling from the handoff doc (§3) — nothing is invented.
`tests/_internal/test_confidence.py` is exhaustive over the table's full input space (39
entries — small enough that this is the right bar, not sampling).

Two functions, and only two: `score(tier, corroboration_count) -> Confidence` (table
lookup) and `escalate(current, candidate) -> Confidence` (max of the two — corroboration
only ever raises confidence; a *downgrade* on contradiction is a distinct, explicit
correlator decision in Phase 6, not a side effect of this function).

### The confidence a finding reports

The tier table above is the correlator's internal evidence strength. The `confidence` a
CBOM component and each of its occurrences *report* comes from a second literal table,
`confidence.py`'s `_USAGE_TABLE`, keyed by usage and the number of independent lanes:

| usage | 1 lane | 2 lanes | 3+ lanes |
|---|---|---|---|
| observed | very_high | very_high | very_high |
| called | high | very_high | very_high |
| configured | high | very_high | very_high |
| referenced | medium | high | high |
| linked | medium | medium | high |
| instruction | low | medium | medium |
| library-internal, present, declared | low | low | medium |
| runtime-provided | low | low | low |

Usage (`cbom/compiler.py: usage_of`) sets the starting point and the ceiling; each further
independent lane raises it one step toward the ceiling. Corroboration counts, but piling up
weak evidence cannot reach the top: only a call, a runtime observation or parsed
configuration reaches very_high, and instruction context in `.text` (CPU crypto
instructions, constants as instruction operands) never rises above medium. Lanes are the
distinct producer tiers behind the asset, not counting `library_declared` and
`reflection_unverified`, which corroborate nothing. A correlator contradiction then lowers
the result one step. An occurrence is one lane, so it reports its usage's 1-lane value.
`cbom:confidence_basis` states all of it, e.g.
`usage=linked, 3 independent lanes (n2_metadata, n3_constants, n3c_instruction_constants) -> high`.

## How to add a new coverage flag

Add a member to `CoverageFlag` in `evidence.py`, named for what fires it (matches
QDrishti's `cbom:coverage:*` naming convention, without the prefix — the prefix is an
output-format concern for Phase 7, not a schema concern). No other change is required;
`CoverageRecord` and its `to_dict()` are already generic over the enum.

## How to add a new evidence tier

Decide first: can this tier ever justify a specific algorithm, or only a family/class of
algorithm? (See architecture doc §7 for precedent — N5 is family-only because CAST/ARIA/SM4
reliably misidentify as AES under structural matching alone.) Add the member to
`SpecificAlgorithmTier` or `FamilyOnlyTier` accordingly — not both. Then add three rows to
`confidence.py`'s `_TABLE` (buckets 0/1/2), with a one-line rationale comment citing either
a measured number or the architecture doc's tier table. `test_confidence.py`'s
"every tier and bucket combination has a table entry" test will fail until you do.
