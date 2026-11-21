"""Confidence scoring table: literal data, not a learned model.

Explainability matters more than calibration. Tests cover every input
(tests/_internal/test_confidence.py).

Base confidence per tier (architecture doc §7, §10):
- N2 metadata: HIGH uncorroborated (very high precision).
- N3/N3b constants: below N2 (measured 20/48 clean, 1/48 obfuscated).
- N4 heuristics: at most LOW alone.
- N6 emulation: at most HIGH (~83% clean recall).
- RUNTIME_OBSERVED: always VERY_HIGH.
- LIBRARY_DECLARED: never escalates.

That tier score is the correlator's internal evidence strength. The confidence
a finding *reports* is `usage_confidence`: usage first, lanes second.
"""

from __future__ import annotations

from collections.abc import Iterable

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


_VH, _H, _M, _L = Confidence.VERY_HIGH, Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW

# A finding's reported confidence: (usage, lanes) -> Confidence, by 1 / 2 / 3+ lanes.
#
# `usage` (what the evidence shows about use, `cbom/compiler.py: usage_of`)
# sets where a finding starts and how high it can go; each further
# independent lane that found it raises it one step toward that ceiling. So
# corroboration counts, but piling up weak evidence cannot reach the top:
# only a call, a runtime observation or parsed configuration reaches
# very_high, and instruction context in `.text` never rises above medium.
# The tier table above stays the correlator's internal evidence score.
_USAGE_TABLE: dict[str, tuple[Confidence, Confidence, Confidence]] = {
    "observed": (_VH, _VH, _VH),
    "called": (_H, _VH, _VH),
    "configured": (_H, _VH, _VH),
    "referenced": (_M, _H, _H),
    "linked": (_M, _M, _H),
    "instruction": (_L, _M, _M),
    "library-internal": (_L, _L, _M),
    "present": (_L, _L, _M),
    "declared": (_L, _L, _M),
    # The bundled runtime ships it; more lanes finding the runtime's copy say
    # nothing more about the application using it.
    "runtime-provided": (_L, _L, _L),
}

# Tiers that never escalated in the tier table either: a dependency
# declaration and an unresolved reflective load corroborate nothing.
_NON_CORROBORATING: frozenset[ProducerTier] = frozenset(
    {SpecificAlgorithmTier.LIBRARY_DECLARED, FamilyOnlyTier.REFLECTION_UNVERIFIED}
)


def count_lanes(tiers: Iterable[ProducerTier]) -> int:
    """Independent lanes among `tiers`; at least 1."""
    return max(1, len(set(tiers) - _NON_CORROBORATING))


def usage_confidence(usage: str, lanes: int) -> Confidence:
    """Reported confidence for a finding's `usage` found by `lanes` independent lanes."""
    if lanes < 1:
        msg = f"lanes must be >= 1, got {lanes}"
        raise ValueError(msg)
    return _USAGE_TABLE[usage][min(lanes, 3) - 1]


def score(producer_tier: ProducerTier, corroboration_count: int) -> Confidence:
    """Confidence for `(tier, corroboration count)`, looked up in the table."""
    return _TABLE[(producer_tier, _bucket(corroboration_count))]


def escalate(current: Confidence, candidate: Confidence) -> Confidence:
    """Raise confidence when independent evidence agrees (rule 2). Never lowers it."""
    current_index = CONFIDENCE_ORDER.index(current)
    candidate_index = CONFIDENCE_ORDER.index(candidate)
    return CONFIDENCE_ORDER[max(current_index, candidate_index)]


def downgrade(current: Confidence) -> Confidence:
    """Lower confidence by exactly one step, floored at `NONE` (rule 3).

    Never removes an asset. Used by `correlator/constrain.py` and `contradict.py`."""
    current_index = CONFIDENCE_ORDER.index(current)
    return CONFIDENCE_ORDER[max(current_index - 1, 0)]
