"""Exhaustive tests of the confidence table (14 tiers x 3 corroboration buckets)."""

from __future__ import annotations

import pytest

from cbom_binary_scanner._internal.confidence import (
    _MAX_BUCKET,
    _TABLE,
    _USAGE_TABLE,
    count_lanes,
    downgrade,
    escalate,
    score,
    usage_confidence,
)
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
    """LIBRARY_DECLARED never escalates."""
    tier = SpecificAlgorithmTier.LIBRARY_DECLARED
    assert score(tier, 0) == score(tier, 1) == score(tier, 2) == Confidence.LOW


def test_runtime_observed_is_always_top_confidence() -> None:
    """RUNTIME_OBSERVED is always VERY_HIGH (architecture doc §10)."""
    tier = SpecificAlgorithmTier.RUNTIME_OBSERVED
    assert score(tier, 0) == score(tier, 1) == score(tier, 2) == Confidence.VERY_HIGH


def test_n6_behavioral_never_reaches_very_high() -> None:
    """N6 never reaches VERY_HIGH (~83% recall ceiling)."""
    tier = SpecificAlgorithmTier.N6_BEHAVIORAL
    assert score(tier, 0) != Confidence.VERY_HIGH
    assert score(tier, 1) != Confidence.VERY_HIGH
    assert score(tier, 2) != Confidence.VERY_HIGH


def test_n4_heuristic_never_stands_alone() -> None:
    """N4 alone stays at the floor."""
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


# --- Reported confidence: usage x lanes (`usage_confidence`) ---

_O = CONFIDENCE_ORDER.index


def test_usage_table_covers_exactly_the_usage_vocabulary() -> None:
    from cbom_binary_scanner._internal.cbom.compiler import USAGE_ORDER

    assert set(_USAGE_TABLE) == set(USAGE_ORDER)


@pytest.mark.parametrize("usage", sorted(_USAGE_TABLE))
def test_more_lanes_never_lower_reported_confidence(usage: str) -> None:
    levels = [_O(usage_confidence(usage, lanes)) for lanes in (1, 2, 3, 4, 10)]
    assert levels == sorted(levels)


@pytest.mark.parametrize("lanes", [1, 2, 3])
def test_code_usage_ladder_holds_at_every_lane_count(lanes: int) -> None:
    # observed >= called >= referenced >= linked >= instruction, whatever the corroboration.
    ladder = ["observed", "called", "referenced", "linked", "instruction"]
    levels = [_O(usage_confidence(u, lanes)) for u in ladder]
    assert levels == sorted(levels, reverse=True)


def test_called_reaches_very_high_with_one_corroborating_lane() -> None:
    assert usage_confidence("called", 1) is Confidence.HIGH
    assert usage_confidence("called", 2) is Confidence.VERY_HIGH


def test_only_a_call_an_observation_or_configuration_reaches_very_high() -> None:
    top = {u for u in _USAGE_TABLE if usage_confidence(u, 99) is Confidence.VERY_HIGH}
    assert top == {"observed", "called", "configured"}


def test_instruction_context_never_rises_above_medium() -> None:
    assert usage_confidence("instruction", 1) is Confidence.LOW
    assert usage_confidence("instruction", 99) is Confidence.MEDIUM


def test_linked_tops_out_at_high() -> None:
    assert [usage_confidence("linked", n) for n in (1, 2, 3)] == [
        Confidence.MEDIUM,
        Confidence.MEDIUM,
        Confidence.HIGH,
    ]


def test_usage_confidence_rejects_zero_lanes() -> None:
    with pytest.raises(ValueError, match="lanes"):
        usage_confidence("called", 0)


def test_declarations_and_unresolved_reflection_are_not_lanes() -> None:
    assert (
        count_lanes([SpecificAlgorithmTier.CALL_SITE, SpecificAlgorithmTier.LIBRARY_DECLARED]) == 1
    )
    assert count_lanes([FamilyOnlyTier.REFLECTION_UNVERIFIED]) == 1
    assert count_lanes([SpecificAlgorithmTier.N2_METADATA, SpecificAlgorithmTier.N3_CONSTANTS]) == 2
