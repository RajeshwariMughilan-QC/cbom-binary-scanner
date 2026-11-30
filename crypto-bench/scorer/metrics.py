"""Metrics (spec 8.2) aggregated from per-input MatchResults.

Micro-averaged: counts are summed over inputs before the ratios are taken.  A ratio whose denominator is zero is
None ("not measurable"), never 1.0 - a tool that reports nothing on a negative-only slice has no precision, and
the report shows that as a dash rather than a perfect score.
"""
from __future__ import annotations

import statistics
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional

from .matcher import MatchResult


def ratio(a: float, b: float) -> Optional[float]:
    return round(a / b, 4) if b else None


def prf(tp: int, fp: int, fn: int) -> Dict[str, Any]:
    return {
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "tp": tp, "fp": fp, "fn": fn,
    }


def percentile(xs: List[float], q: float) -> Optional[float]:
    if not xs:
        return None
    xs = sorted(xs)
    k = max(0, min(len(xs) - 1, int(round(q * (len(xs) - 1)))))
    return round(xs[k], 3)


@dataclass
class InputOutcome:
    """What happened when one tool was run on one input (ground truth in scope)."""
    input_id: str
    status: str                       # ok | error | timeout | skipped
    match: Optional[MatchResult] = None
    duration_s: Optional[float] = None
    peak_rss_kb: Optional[int] = None
    nondeterministic: bool = False
    message: str = ""


def aggregate(outcomes: Iterable[InputOutcome]) -> Dict[str, Any]:
    outs = list(outcomes)
    ok = [o for o in outs if o.status == "ok" and o.match]
    m = [o.match for o in ok]
    n = len(outs)
    d = {
        "inputs": n,
        "processed": len(ok),
        "errors": sum(o.status == "error" for o in outs),
        "timeouts": sum(o.status == "timeout" for o in outs),
        "skipped": sum(o.status == "skipped" for o in outs),
        "coverage": ratio(len(ok), n),
        "family": prf(sum(x.tp_family for x in m), sum(x.fp_family for x in m), sum(x.fn_family for x in m)),
        "algorithm": prf(sum(x.tp_algorithm for x in m), sum(x.fp_algorithm for x in m), sum(x.fn_algorithm for x in m)),
        "parameters": prf(sum(x.tp_params for x in m), sum(x.fp_params for x in m), sum(x.fn_params for x in m)),
        "decoy_hits": sum(x.decoy_hits for x in m),
        "decoy_penalty": sum(x.decoy_penalty for x in m),
        "usage": {"correct": sum(x.usage_correct for x in m), "reported": sum(x.usage_reported for x in m), "total": sum(x.usage_total for x in m),
                  "accuracy": ratio(sum(x.usage_correct for x in m), sum(x.usage_total for x in m)),
                  "accuracy_when_reported": ratio(sum(x.usage_correct for x in m), sum(x.usage_reported for x in m))},
        "param_accuracy": {"correct": sum(x.param_correct for x in m), "reported": sum(x.param_reported for x in m),
                           "accuracy": ratio(sum(x.param_correct for x in m), sum(x.param_reported for x in m))},
        "library": {"expected": sum(x.lib_expected for x in m), "name_ok": sum(x.lib_name_ok for x in m), "version_ok": sum(x.lib_version_ok for x in m),
                    "name_accuracy": ratio(sum(x.lib_name_ok for x in m), sum(x.lib_expected for x in m)),
                    "version_accuracy": ratio(sum(x.lib_version_ok for x in m), sum(x.lib_expected for x in m))},
        "weakness": prf(sum(x.weak_tp for x in m), sum(x.weak_fp for x in m), sum(x.weak_fn for x in m)),
        "unmapped_findings": sum(len(x.unmapped) for x in m),
        "non_crypto_findings": sum(1 for x in m for u in x.out_of_scope if u.startswith("non-crypto:")),
        "crypto_no_algorithm_findings": sum(1 for x in m for u in x.out_of_scope if u.startswith("crypto-no-algorithm:")),
        "ignored_findings": sum(len(x.ignored) for x in m),
        "runtime_median_s": percentile([o.duration_s for o in outs if o.duration_s is not None], 0.5),
        "runtime_p95_s": percentile([o.duration_s for o in outs if o.duration_s is not None], 0.95),
        "peak_rss_median_mb": (lambda xs: round(statistics.median(xs) / 1024, 1) if xs else None)([o.peak_rss_kb for o in outs if o.peak_rss_kb]),
        "peak_rss_max_mb": (lambda xs: round(max(xs) / 1024, 1) if xs else None)([o.peak_rss_kb for o in outs if o.peak_rss_kb]),
        "nondeterministic_inputs": sorted(o.input_id for o in outs if o.nondeterministic),
    }
    return d
