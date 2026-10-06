"""Tests for benchmark metrics calculation according to specification §8.2."""

import pytest
from scorer.matcher import MatchResult
from scorer.metrics import calc_f1, calculate_metrics, BenchmarkMetrics


def test_f1_calculation_standard():
    # TP=2, FP=1, FN=2
    # P = 2 / (2 + 1) = 0.6667
    # R = 2 / (2 + 2) = 0.5000
    # F1 = 2 * (2/3 * 1/2) / (2/3 + 1/2) = (2/3) / (7/6) = 4/7 ≈ 0.5714
    score = calc_f1(tp=2, fp=1, fn=2)
    assert score.precision == pytest.approx(0.6667, abs=1e-3)
    assert score.recall == pytest.approx(0.5000, abs=1e-3)
    assert score.f1 == pytest.approx(0.5714, abs=1e-3)


def test_f1_edge_cases():
    # 1. True negative: 0 expected, 0 found
    tn_score = calc_f1(tp=0, fp=0, fn=0)
    assert tn_score.precision == 1.0
    assert tn_score.recall == 1.0
    assert tn_score.f1 == 1.0

    # 2. Pure false positive: 0 expected, 1 found
    fp_score = calc_f1(tp=0, fp=1, fn=0)
    assert fp_score.precision == 0.0
    assert fp_score.recall == 0.0
    assert fp_score.f1 == 0.0

    # 3. Pure false negative: 1 expected, 0 found
    fn_score = calc_f1(tp=0, fp=0, fn=1)
    assert fn_score.precision == 0.0
    assert fn_score.recall == 0.0
    assert fn_score.f1 == 0.0


def test_aggregate_metrics():
    r1 = MatchResult(
        input_id="in1",
        tp_family=1, fp_family=0, fn_family=0,
        tp_algorithm=1, fp_algorithm=0, fn_algorithm=0,
        tp_params=1, fp_params=0, fn_params=0,
        usage_correct=1, usage_total=1,
        decoy_hits=0,
    )
    r2 = MatchResult(
        input_id="in2",
        tp_family=0, fp_family=1, fn_family=1,
        tp_algorithm=0, fp_algorithm=1, fn_algorithm=1,
        tp_params=0, fp_params=1, fn_params=1,
        usage_correct=0, usage_total=1,
        decoy_hits=2,
    )

    metrics = calculate_metrics(
        tool_name="test_tool",
        category="all",
        match_results=[r1, r2],
        total_inputs=2,
    )

    assert metrics.coverage_pct == 100.0
    assert metrics.decoy_hits == 2
    assert metrics.usage_accuracy_pct == 50.0  # 1 out of 2 correct
    assert metrics.family.tp == 1
    assert metrics.family.fp == 1
    assert metrics.family.fn == 1
    assert metrics.family.f1 == pytest.approx(0.5, abs=1e-3)
