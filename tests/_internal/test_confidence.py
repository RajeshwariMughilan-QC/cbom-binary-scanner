"""Exhaustive tests over the confidence rule table (confidence.py).

The table is small enough (14 tiers x 3 corroboration buckets = 42 entries)
that exhaustive coverage is the right bar, not sampling — every combination
is tested individually below rather than via a handful of representative
cases, so a future edit that silently drops an entry fails loudly.
"""

from __future__ import annotations

import pytest

from cbom_binary_scanner._internal.confidence import _MAX_BUCKET, _TABLE, downgrade, escalate, score
from cbom_binary_scanner._internal.evidence import (
    CONFIDENCE_ORDER,
    Confidence,
    FamilyOnlyTier,
    MaterialTier,
    ProducerTier,
    SpecificAlgorithmTier,
)

ALL_TIERS: tuple[ProducerTier, ...] = (*FamilyOnlyTier, *SpecificAlgorithmTier, *MaterialTier)


@pytest.mark.parametrize("tier", ALL_TIERS)
@pytest.mark.parametrize("bucket", [0, 1, 2])
def test_every_tier_and_bucket_combination_has_a_table_entry(
    tier: ProducerTier, bucket: int
) -> None:
    assert (tier, bucket) in _TABLE


def test_table_has_no_entries_outside_the_known_tiers_and_buckets() -> None:
    known_keys = {(tier, bucket) for tier in ALL_TIERS for bucket in (0, 1, 2)}
    assert set(_TABLE.keys()) == known_keys


@pytest.mark.parametrize("tier", ALL_TIERS)
def test_score_matches_table_directly(tier: ProducerTier) -> None:
    for bucket in (0, 1, 2):
        assert score(tier, bucket) == _TABLE[(tier, bucket)]


@pytest.mark.parametrize("tier", ALL_TIERS)
def test_score_clamps_corroboration_counts_above_max_bucket(tier: ProducerTier) -> None:
    assert score(tier, _MAX_BUCKET) == score(tier, _MAX_BUCKET + 5)


def test_score_rejects_negative_corroboration_count() -> None:
    with pytest.raises(ValueError, match="corroboration_count must be >= 0"):
        score(SpecificAlgorithmTier.CALL_SITE, -1)


@pytest.mark.parametrize("tier", ALL_TIERS)
def test_more_corroboration_never_decreases_confidence(tier: ProducerTier) -> None:
    scores = [CONFIDENCE_ORDER.index(score(tier, bucket)) for bucket in (0, 1, 2)]
    assert scores == sorted(scores)


def test_library_declared_never_escalates_with_corroboration() -> None:
    """QDrishti excludes library-declared from scoring entirely ('WEAKEST
    tier') — it must stay at its floor regardless of corroboration count."""
    tier = SpecificAlgorithmTier.LIBRARY_DECLARED
    assert score(tier, 0) == score(tier, 1) == score(tier, 2) == Confidence.LOW


def test_runtime_observed_is_always_top_confidence() -> None:
    """'An observed execution with observed arguments beats any inference'
    — architecture doc §10. No corroboration is needed to reach the ceiling."""
    tier = SpecificAlgorithmTier.RUNTIME_OBSERVED
    assert score(tier, 0) == score(tier, 1) == score(tier, 2) == Confidence.VERY_HIGH


def test_n6_behavioral_never_reaches_very_high() -> None:
    """Measured ~83% clean-recall ceiling (handoff §3) — never claim more
    than measured, even fully corroborated."""
    tier = SpecificAlgorithmTier.N6_BEHAVIORAL
    assert score(tier, 0) != Confidence.VERY_HIGH
    assert score(tier, 1) != Confidence.VERY_HIGH
    assert score(tier, 2) != Confidence.VERY_HIGH


def test_n4_heuristic_never_stands_alone() -> None:
    """Architecture §7 tier table: N4 'Can stand alone? No' — uncorroborated
    confidence must stay at the floor."""
    assert score(SpecificAlgorithmTier.N4_HEURISTIC, 0) == Confidence.LOW


# --- escalate() --------------------------------------------------------


@pytest.mark.parametrize("current", list(Confidence))
@pytest.mark.parametrize("candidate", list(Confidence))
def test_escalate_never_decreases(current: Confidence, candidate: Confidence) -> None:
    result = escalate(current, candidate)
    assert CONFIDENCE_ORDER.index(result) >= CONFIDENCE_ORDER.index(current)
    assert CONFIDENCE_ORDER.index(result) >= CONFIDENCE_ORDER.index(candidate)


def test_escalate_is_the_max_of_both() -> None:
    assert escalate(Confidence.LOW, Confidence.HIGH) == Confidence.HIGH
    assert escalate(Confidence.HIGH, Confidence.LOW) == Confidence.HIGH
    assert escalate(Confidence.MEDIUM, Confidence.MEDIUM) == Confidence.MEDIUM


# --- downgrade() ---------------------------------------------------------


@pytest.mark.parametrize("current", list(Confidence))
def test_downgrade_never_increases(current: Confidence) -> None:
    result = downgrade(current)
    assert CONFIDENCE_ORDER.index(result) <= CONFIDENCE_ORDER.index(current)


def test_downgrade_steps_down_exactly_one_ordinal_position() -> None:
    assert downgrade(Confidence.VERY_HIGH) == Confidence.HIGH
    assert downgrade(Confidence.HIGH) == Confidence.MEDIUM
    assert downgrade(Confidence.MEDIUM) == Confidence.LOW
    assert downgrade(Confidence.LOW) == Confidence.NONE


def test_downgrade_floors_at_none_never_negative() -> None:
    assert downgrade(Confidence.NONE) == Confidence.NONE
