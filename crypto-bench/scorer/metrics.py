"""Benchmark metrics calculations according to specification §8.2."""

from dataclasses import dataclass, field
from typing import Dict, List, Optional
from .matcher import MatchResult


@dataclass
class MetricScore:
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0
    tp: int = 0
    fp: int = 0
    fn: int = 0


@dataclass
class BenchmarkMetrics:
    tool_name: str
    category: str
    total_inputs: int = 0
    processed_inputs: int = 0
    error_inputs: int = 0
    timeout_inputs: int = 0
    coverage_pct: float = 0.0

    # Scores at 3 levels (§8.1)
    family: MetricScore = field(default_factory=MetricScore)
    algorithm: MetricScore = field(default_factory=MetricScore)
    parameters: MetricScore = field(default_factory=MetricScore)

    # Decoy hits (§8.1 & §8.2)
    decoy_hits: int = 0

    # Usage accuracy (§8.2)
    usage_correct: int = 0
    usage_total: int = 0
    usage_accuracy_pct: float = 0.0

    # Parameter accuracy (§8.2)
    param_correct: int = 0
    param_total: int = 0
    param_accuracy_pct: float = 0.0

    # Determinism
    is_deterministic: bool = True
    non_deterministic_inputs: List[str] = field(default_factory=list)


def calc_f1(tp: int, fp: int, fn: int) -> MetricScore:
    if tp + fp == 0 and tp + fn == 0:
        # Both expected and detected are empty (correct negative)
        return MetricScore(precision=1.0, recall=1.0, f1=1.0, tp=0, fp=0, fn=0)

    p = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    r = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * p * r) / (p + r) if (p + r) > 0 else 0.0

    return MetricScore(
        precision=round(p, 4),
        recall=round(r, 4),
        f1=round(f1, 4),
        tp=tp,
        fp=fp,
        fn=fn,
    )


def calculate_metrics(
    tool_name: str,
    category: str,
    match_results: List[MatchResult],
    total_inputs: int,
    error_inputs: int = 0,
    timeout_inputs: int = 0,
) -> BenchmarkMetrics:
    metrics = BenchmarkMetrics(
        tool_name=tool_name,
        category=category,
        total_inputs=total_inputs,
        processed_inputs=len(match_results),
        error_inputs=error_inputs,
        timeout_inputs=timeout_inputs,
        coverage_pct=round(
            (len(match_results) / total_inputs * 100.0) if total_inputs > 0 else 0.0,
            2,
        ),
    )

    tot_tp_fam = sum(r.tp_family for r in match_results)
    tot_fp_fam = sum(r.fp_family for r in match_results)
    tot_fn_fam = sum(r.fn_family for r in match_results)
    metrics.family = calc_f1(tot_tp_fam, tot_fp_fam, tot_fn_fam)

    tot_tp_alg = sum(r.tp_algorithm for r in match_results)
    tot_fp_alg = sum(r.fp_algorithm for r in match_results)
    tot_fn_alg = sum(r.fn_algorithm for r in match_results)
    metrics.algorithm = calc_f1(tot_tp_alg, tot_fp_alg, tot_fn_alg)

    tot_tp_param = sum(r.tp_params for r in match_results)
    tot_fp_param = sum(r.fp_params for r in match_results)
    tot_fn_param = sum(r.fn_params for r in match_results)
    metrics.parameters = calc_f1(tot_tp_param, tot_fp_param, tot_fn_param)

    metrics.decoy_hits = sum(r.decoy_hits for r in match_results)

    metrics.usage_correct = sum(r.usage_correct for r in match_results)
    metrics.usage_total = sum(r.usage_total for r in match_results)
    metrics.usage_accuracy_pct = round(
        (metrics.usage_correct / metrics.usage_total * 100.0)
        if metrics.usage_total > 0
        else 0.0,
        2,
    )

    metrics.param_correct = sum(r.param_correct for r in match_results)
    metrics.param_total = sum(r.param_total for r in match_results)
    metrics.param_accuracy_pct = round(
        (metrics.param_correct / metrics.param_total * 100.0)
        if metrics.param_total > 0
        else 0.0,
        2,
    )

    return metrics
