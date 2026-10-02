"""The confidence scoring table — literal data, not a learned model.

"Start with a transparent rule table, not a learned model — explainability
matters more than calibration in a compliance artifact." (Open question #2,
cbom-scanner-development-context.md §11). Every entry below is independently
testable (see tests/_internal/test_confidence.py, which is exhaustive over
the table's full input space — small enough that sampling would be a
regression, not an optimisation).

Base confidence per producer tier reflects the measured ceilings and
precision/recall characteristics documented in the architecture doc (§7
tier summary table) and the handoff doc (§3) — nothing here is invented:
N2 (metadata) is "very high precision", so it starts at HIGH uncorroborated.
N3/N3b (constants/bignum) are capped below N2 because the measured ceiling
for constant scanning is 20/48 clean, 1/48 under light obfuscation.
N4 (heuristics) "cannot stand alone" per the architecture's own tier table,
so it never exceeds LOW without corroboration.
N6 (behavioural emulation) is capped at HIGH, never VERY_HIGH, reflecting
its published ~83% clean-recall ceiling — never claim more than measured.
RUNTIME_OBSERVED is always VERY_HIGH: "an observed execution with observed
arguments beats any inference" (architecture doc §10).
LIBRARY_DECLARED never escalates with corroboration — QDrishti explicitly
excludes it from scoring ("WEAKEST tier"); it stays at its floor regardless
of how many times the same weak signal repeats.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.evidence import (
    CONFIDENCE_ORDER,
    Confidence,
    FamilyOnlyTier,
    MaterialTier,
    ProducerTier,
    SpecificAlgorithmTier,
)

# Corroboration is bucketed, not used as a raw count: 0 = uncorroborated,
# 1 = one corroborating piece of evidence, 2 = two or more. This keeps the
# table small enough to author and test exhaustively while still expressing
# "more corroboration never hurts, and matters most going from 0 to 1".
_MAX_BUCKET = 2


def _bucket(corroboration_count: int) -> int:
    if corroboration_count < 0:
        msg = f"corroboration_count must be >= 0, got {corroboration_count}"
        raise ValueError(msg)
    return min(corroboration_count, _MAX_BUCKET)


# (producer_tier, corroboration_bucket) -> Confidence
_TABLE: dict[tuple[ProducerTier, int], Confidence] = {
    # Managed-code (JVM/.NET) evidence bases — QDrishti's ranking, made numeric.
    (SpecificAlgorithmTier.CALL_SITE, 0): Confidence.HIGH,
    (SpecificAlgorithmTier.CALL_SITE, 1): Confidence.VERY_HIGH,
    (SpecificAlgorithmTier.CALL_SITE, 2): Confidence.VERY_HIGH,
    (SpecificAlgorithmTier.DECLARATION_USAGE, 0): Confidence.MEDIUM,
    (SpecificAlgorithmTier.DECLARATION_USAGE, 1): Confidence.HIGH,
    (SpecificAlgorithmTier.DECLARATION_USAGE, 2): Confidence.VERY_HIGH,
    (SpecificAlgorithmTier.DECLARATION_TEXTUAL_REFERENCE, 0): Confidence.LOW,
    (SpecificAlgorithmTier.DECLARATION_TEXTUAL_REFERENCE, 1): Confidence.MEDIUM,
    (SpecificAlgorithmTier.DECLARATION_TEXTUAL_REFERENCE, 2): Confidence.HIGH,
    (SpecificAlgorithmTier.DECLARATION_ONLY, 0): Confidence.LOW,
    (SpecificAlgorithmTier.DECLARATION_ONLY, 1): Confidence.LOW,
    (SpecificAlgorithmTier.DECLARATION_ONLY, 2): Confidence.MEDIUM,
    # Never scored (QDrishti: "WEAKEST tier; excluded from scores") — floor,
    # no escalation regardless of corroboration count.
    (SpecificAlgorithmTier.LIBRARY_DECLARED, 0): Confidence.LOW,
    (SpecificAlgorithmTier.LIBRARY_DECLARED, 1): Confidence.LOW,
    (SpecificAlgorithmTier.LIBRARY_DECLARED, 2): Confidence.LOW,
    (SpecificAlgorithmTier.REACHED_VIA_ABSTRACTION, 0): Confidence.LOW,
    (SpecificAlgorithmTier.REACHED_VIA_ABSTRACTION, 1): Confidence.MEDIUM,
    (SpecificAlgorithmTier.REACHED_VIA_ABSTRACTION, 2): Confidence.MEDIUM,
    # Native tiers (architecture §7 tier summary table).
    (SpecificAlgorithmTier.N2_METADATA, 0): Confidence.HIGH,
    (SpecificAlgorithmTier.N2_METADATA, 1): Confidence.VERY_HIGH,
    (SpecificAlgorithmTier.N2_METADATA, 2): Confidence.VERY_HIGH,
    (SpecificAlgorithmTier.N3_CONSTANTS, 0): Confidence.MEDIUM,
    (SpecificAlgorithmTier.N3_CONSTANTS, 1): Confidence.HIGH,
    (SpecificAlgorithmTier.N3_CONSTANTS, 2): Confidence.HIGH,
    # Same standing as N3: constants naming an algorithm, found as instruction
    # operands inside one function instead of as a contiguous table.
    (SpecificAlgorithmTier.N3C_INSTRUCTION_CONSTANTS, 0): Confidence.MEDIUM,
    (SpecificAlgorithmTier.N3C_INSTRUCTION_CONSTANTS, 1): Confidence.HIGH,
    (SpecificAlgorithmTier.N3C_INSTRUCTION_CONSTANTS, 2): Confidence.HIGH,
    (SpecificAlgorithmTier.N3B_BIGNUM, 0): Confidence.MEDIUM,
    (SpecificAlgorithmTier.N3B_BIGNUM, 1): Confidence.HIGH,
    (SpecificAlgorithmTier.N3B_BIGNUM, 2): Confidence.HIGH,
    # "Can stand alone? No" (architecture §7 tier table) — never above LOW alone.
    (SpecificAlgorithmTier.N4_HEURISTIC, 0): Confidence.LOW,
    (SpecificAlgorithmTier.N4_HEURISTIC, 1): Confidence.LOW,
    (SpecificAlgorithmTier.N4_HEURISTIC, 2): Confidence.MEDIUM,
    # Capped at HIGH, never VERY_HIGH — measured ~83% clean-recall ceiling.
    (SpecificAlgorithmTier.N6_BEHAVIORAL, 0): Confidence.MEDIUM,
    (SpecificAlgorithmTier.N6_BEHAVIORAL, 1): Confidence.HIGH,
    (SpecificAlgorithmTier.N6_BEHAVIORAL, 2): Confidence.HIGH,
    # Always top confidence — "observed execution beats any inference".
    (SpecificAlgorithmTier.RUNTIME_OBSERVED, 0): Confidence.VERY_HIGH,
    (SpecificAlgorithmTier.RUNTIME_OBSERVED, 1): Confidence.VERY_HIGH,
    (SpecificAlgorithmTier.RUNTIME_OBSERVED, 2): Confidence.VERY_HIGH,
    # Family-only (architecture §7, Tier N5) — "Medium precision, Medium recall".
    (FamilyOnlyTier.N5_STRUCTURAL, 0): Confidence.LOW,
    (FamilyOnlyTier.N5_STRUCTURAL, 1): Confidence.MEDIUM,
    (FamilyOnlyTier.N5_STRUCTURAL, 2): Confidence.MEDIUM,
    # An unresolvable reflective class load — we don't know what was loaded,
    # so this never rises above LOW no matter how many other unresolvable
    # reflective calls corroborate it (unlike N5, more instances of "we don't
    # know" isn't stronger evidence of anything specific).
    (FamilyOnlyTier.REFLECTION_UNVERIFIED, 0): Confidence.LOW,
    (FamilyOnlyTier.REFLECTION_UNVERIFIED, 1): Confidence.LOW,
    (FamilyOnlyTier.REFLECTION_UNVERIFIED, 2): Confidence.LOW,
    # M4 (certs/keystores/config) — "inherently high-confidence: a parsed
    # cert's expiry date is a fact, not an inference" (the plan's own
    # reasoning). Always VERY_HIGH regardless of corroboration bucket.
    (MaterialTier.M4_MATERIAL, 0): Confidence.VERY_HIGH,
    (MaterialTier.M4_MATERIAL, 1): Confidence.VERY_HIGH,
    (MaterialTier.M4_MATERIAL, 2): Confidence.VERY_HIGH,
}


def score(producer_tier: ProducerTier, corroboration_count: int) -> Confidence:
    """The one function every producer module calls to turn (tier,
    corroboration count) into a :class:`Confidence`. Never computes a number
    from weights — every possible input maps to a literal table entry."""
    return _TABLE[(producer_tier, _bucket(corroboration_count))]


def escalate(current: Confidence, candidate: Confidence) -> Confidence:
    """Corroboration-driven escalation (architecture §11, correlation rule
    2): confidence only ever moves up when independent evidence agrees,
    never down by this function — downgrades are a distinct, explicit
    correlator decision (rule 3), not a side effect of this one."""
    current_index = CONFIDENCE_ORDER.index(current)
    candidate_index = CONFIDENCE_ORDER.index(candidate)
    return CONFIDENCE_ORDER[max(current_index, candidate_index)]


def downgrade(current: Confidence) -> Confidence:
    """Contradiction-driven downgrade (architecture §11, correlation rule 3;
    first real caller is `correlator/constrain.py`'s rule 1 — a resolved
    library fingerprint proving the artifact predates an algorithm an asset
    claims). Steps exactly one ordinal position down `CONFIDENCE_ORDER`,
    the same table-driven ordinal `escalate` already uses, floored at
    `Confidence.NONE` — never removes an asset outright, and never drops
    more than one step for a single contradicting fact, mirroring
    `escalate`'s "one step of real, cited evidence" philosophy rather than
    computing a magnitude from how strong the contradiction is."""
    current_index = CONFIDENCE_ORDER.index(current)
    return CONFIDENCE_ORDER[max(current_index - 1, 0)]
