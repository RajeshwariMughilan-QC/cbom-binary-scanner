"""Hierarchical matching engine for crypto detection findings against ground truth."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set
from .vocabulary import Vocabulary
from .ground_truth import GroundTruthRecord, Finding


@dataclass
class ToolFindingItem:
    algorithm: str
    family: Optional[str] = None
    params: Dict[str, Any] = field(default_factory=dict)
    usage: Optional[str] = None
    confidence: Optional[str] = None
    raw_text: Optional[str] = None


@dataclass
class MatchResult:
    input_id: str
    # Level 1: Family
    tp_family: int = 0
    fp_family: int = 0
    fn_family: int = 0

    # Level 2: Algorithm
    tp_algorithm: int = 0
    fp_algorithm: int = 0
    fn_algorithm: int = 0

    # Level 3: Parameters
    tp_params: int = 0
    fp_params: int = 0
    fn_params: int = 0

    # Decoys / Must Not Report
    decoy_hits: int = 0
    decoy_details: List[str] = field(default_factory=list)

    # Usage accuracy (distinguishing called vs linked_only)
    usage_correct: int = 0
    usage_total: int = 0

    # Parameter accuracy
    param_correct: int = 0
    param_total: int = 0


class Matcher:
    def __init__(self, vocab: Vocabulary):
        self.vocab = vocab

    def match(
        self,
        ground_truth: GroundTruthRecord,
        tool_findings: List[ToolFindingItem],
    ) -> MatchResult:
        res = MatchResult(input_id=ground_truth.input_id)
        expected = ground_truth.findings
        must_not_report = [m.strip().lower() for m in ground_truth.must_not_report]

        # Normalise tool findings with vocabulary
        norm_tool: List[Dict[str, Any]] = []
        for tf in tool_findings:
            canonical_id = self.vocab.canonical_id(tf.algorithm) or tf.algorithm
            family = tf.family or self.vocab.get_family(tf.algorithm) or canonical_id
            norm_tool.append(
                {
                    "raw": tf,
                    "canonical_id": canonical_id,
                    "family": family,
                    "params": tf.params or {},
                    "usage": tf.usage,
                }
            )

        # 1. Check Decoy hits
        for item in norm_tool:
            tf = item["raw"]
            raw_terms = {
                (tf.algorithm or "").lower(),
                item["canonical_id"].lower(),
                item["family"].lower(),
            }
            if tf.raw_text:
                raw_terms.add(tf.raw_text.lower())

            for decoy in must_not_report:
                if decoy in raw_terms or any(decoy in term for term in raw_terms):
                    res.decoy_hits += 1
                    res.decoy_details.append(
                        f"Reported decoy '{decoy}' via '{tf.algorithm}'"
                    )
                    break

        # If ground truth has no expected findings (pure negative/decoy input)
        if not expected:
            res.fp_family = len(norm_tool)
            res.fp_algorithm = len(norm_tool)
            res.fp_params = len(norm_tool)
            return res

        # 2. Level 1: Family matching
        exp_families = [e.family for e in expected]
        tool_families = [t["family"] for t in norm_tool]

        matched_exp_fam: Set[int] = set()
        matched_tool_fam: Set[int] = set()

        for t_idx, t_fam in enumerate(tool_families):
            for e_idx, e_fam in enumerate(exp_families):
                if e_idx not in matched_exp_fam and t_fam.lower() == e_fam.lower():
                    matched_exp_fam.add(e_idx)
                    matched_tool_fam.add(t_idx)
                    break

        res.tp_family = len(matched_exp_fam)
        res.fn_family = len(exp_families) - len(matched_exp_fam)
        res.fp_family = len(tool_families) - len(matched_tool_fam)

        # 3. Level 2: Algorithm matching
        exp_algs = [e.algorithm for e in expected]
        tool_algs = [t["canonical_id"] for t in norm_tool]

        matched_exp_alg: Set[int] = set()
        matched_tool_alg: Set[int] = set()

        for t_idx, t_alg in enumerate(tool_algs):
            for e_idx, e_alg in enumerate(exp_algs):
                if e_idx not in matched_exp_alg and t_alg.lower() == e_alg.lower():
                    matched_exp_alg.add(e_idx)
                    matched_tool_alg.add(t_idx)
                    break

        res.tp_algorithm = len(matched_exp_alg)
        res.fn_algorithm = len(exp_algs) - len(matched_exp_alg)
        res.fp_algorithm = len(tool_algs) - len(matched_tool_alg)

        # 4. Level 3: Parameter matching & Usage evaluation
        matched_exp_params: Set[int] = set()
        matched_tool_params: Set[int] = set()

        for t_idx, t_item in enumerate(norm_tool):
            for e_idx, e_item in enumerate(expected):
                if e_idx in matched_exp_params:
                    continue

                # Must match algorithm ID first
                if t_item["canonical_id"].lower() == e_item.algorithm.lower():
                    # Evaluate parameters
                    exp_params = e_item.params or {}
                    tool_params = t_item["params"] or {}

                    res.param_total += len(exp_params)
                    params_match = True

                    if exp_params:
                        for k, v in exp_params.items():
                            if k in tool_params and str(tool_params[k]).lower() == str(v).lower():
                                res.param_correct += 1
                            else:
                                params_match = False

                    if params_match:
                        matched_exp_params.add(e_idx)
                        matched_tool_params.add(t_idx)

                        # Evaluate usage accuracy for matched findings
                        if e_item.usage:
                            res.usage_total += 1
                            if t_item["usage"] and t_item["usage"].lower() == e_item.usage.lower():
                                res.usage_correct += 1
                        break

        res.tp_params = len(matched_exp_params)
        res.fn_params = len(expected) - len(matched_exp_params)
        res.fp_params = len(norm_tool) - len(matched_tool_params)

        return res
