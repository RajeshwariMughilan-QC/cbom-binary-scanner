"""Score a results directory against ground truth.

Results layout (written by runner.py):
    results/<run_id>/meta.json
    results/<run_id>/<tool>/<safe_input_id>.raw.json      the tool's own words + timing/memory
    results/<run_id>/<tool>/<safe_input_id>.norm.json     normalised findings (re-derived at scoring time)

Scoring never trusts a stored normalisation: it re-runs adapter.normalise on the raw result, so a fixed mapping
can be re-scored without re-running the tool, and every number traces back to raw output.
"""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .ground_truth import GroundTruthRecord
from .matcher import Matcher, ToolOutput
from .metrics import InputOutcome, aggregate
from .vocabulary import Vocabulary

HARD_TAGS = ["stripped", "static-link", "dynamic-link", "packed", "obfuscated", "custom-implementation", "ambiguous-pair", "lto", "hw-crypto-off",
             "linked-only-variant", "decoy", "inlined-constants", "xor-encoded", "O0", "O2", "O3", "Os", "unstripped"]


def safe(input_id: str) -> str:
    import re
    return re.sub(r"[^A-Za-z0-9._-]+", "__", input_id)


def load_ground_truth(base: Path, splits: Iterable[str] = ("public", "holdout")) -> Dict[str, GroundTruthRecord]:
    import json as _j
    out = {}
    for sp in splits:
        for f in sorted((base / "ground_truth" / sp).glob("*.json")):
            r = GroundTruthRecord.from_dict(_j.loads(f.read_text(encoding="utf-8")))
            out[r.input_id] = r
    return out


def in_scope(adapter, gt: GroundTruthRecord) -> bool:
    cats = set(adapter.categories)
    if not (cats & set(gt.categories)):
        return False
    if adapter.accepts and gt.type not in adapter.accepts:
        return False
    req = getattr(adapter, "tags_required", ())
    if req and not (set(req) & set(gt.tags)):
        return False
    flt = getattr(adapter, "input_filter", None)   # finer scope than type/tags, e.g. the file names a tool documents it reads
    if flt and not flt(gt):
        return False
    return True


def tool_output_from_json(d: Dict[str, Any]) -> ToolOutput:
    from .matcher import ToolFinding
    return ToolOutput(findings=[ToolFinding(**f) for f in d.get("findings", [])], libraries=[tuple(x) for x in d.get("libraries", [])],
                      weaknesses=d.get("weaknesses", []), protocols=[tuple(x) for x in d.get("protocols", [])])


def tool_output_to_json(o: ToolOutput) -> Dict[str, Any]:
    return {"findings": [f.__dict__ for f in o.findings], "libraries": o.libraries, "weaknesses": o.weaknesses, "protocols": o.protocols}


def outcome_for(adapter, gt: GroundTruthRecord, run_dir: Path, matcher: Matcher, vocab: Vocabulary) -> Optional[InputOutcome]:
    from adapters.base import RawResult
    p = run_dir / adapter.name / (safe(gt.input_id) + ".raw.json")
    if not p.exists():
        return None
    try:
        rd = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        # a damaged stored result is that tool's error on that input, never a reason to lose the whole report
        return InputOutcome(gt.input_id, "error", message=f"stored raw result unreadable: {e}"[:200])
    raw = RawResult(**{k: v for k, v in rd.items() if k in RawResult.__dataclass_fields__})
    nd = bool(rd.get("extra", {}).get("nondeterministic"))
    if raw.skipped:
        return InputOutcome(gt.input_id, "skipped", message=raw.skipped)
    if raw.timeout:
        return InputOutcome(gt.input_id, "timeout", duration_s=raw.duration_s, peak_rss_kb=raw.peak_rss_kb, nondeterministic=nd)
    if raw.error:
        return InputOutcome(gt.input_id, "error", duration_s=raw.duration_s, peak_rss_kb=raw.peak_rss_kb, message=raw.error[:200], nondeterministic=nd)
    try:
        out = adapter.normalise(raw, vocab)
    except Exception as e:      # the tool printed something its adapter cannot read: an adapter/tool error, counted, not fatal
        return InputOutcome(gt.input_id, "error", duration_s=raw.duration_s, peak_rss_kb=raw.peak_rss_kb,
                            message=f"output not readable by the {adapter.name} adapter: {type(e).__name__}: {e}"[:200], nondeterministic=nd)
    m = matcher.match(gt, out)
    cls = getattr(adapter, "classify_unmapped", None)   # tool labels for things that are not an algorithm (none of the two scanners needs one today)
    if cls:
        kept = []
        for u in m.unmapped:
            c = cls(u)
            (m.out_of_scope.append(f"{c}: {u}") if c else kept.append(u))
        m.unmapped = kept
    (run_dir / adapter.name / (safe(gt.input_id) + ".norm.json")).write_text(json.dumps(tool_output_to_json(out), indent=1), encoding="utf-8")
    return InputOutcome(gt.input_id, "ok", match=m, duration_s=raw.duration_s, peak_rss_kb=raw.peak_rss_kb, nondeterministic=nd)


def score_run(base: Path, run_dir: Path, adapters: List[Any], vocab: Vocabulary, splits=("public", "holdout"), non_security: str = "include", only=None) -> Dict[str, Any]:
    gts = load_ground_truth(base, splits)
    if only is not None:
        gts = {i: g for i, g in gts.items() if i in only}
    matcher = Matcher(vocab, non_security=non_security)
    result: Dict[str, Any] = {"non_security": non_security, "tools": {}, "coverage_matrix": {}, "inputs_total": len(gts)}
    cat_totals: Dict[str, int] = defaultdict(int)
    for g in gts.values():
        for c in g.categories:
            cat_totals[c] += 1
    result["category_totals"] = dict(cat_totals)
    per_input: List[Dict[str, Any]] = []
    for ad in adapters:
        outcomes: Dict[str, InputOutcome] = {}
        for gt in gts.values():
            if not in_scope(ad, gt):
                continue
            oc = outcome_for(ad, gt, run_dir, matcher, vocab)
            if oc is not None:
                outcomes[gt.input_id] = oc
        for iid, oc in outcomes.items():
            g = gts[iid]
            row = {"tool": ad.name, "input": iid, "type": g.type, "split": g.split, "tags": g.tags, "negative": g.negative, "status": oc.status,
                   "duration_s": oc.duration_s, "rss_kb": oc.peak_rss_kb, "nondeterministic": oc.nondeterministic, "message": oc.message}
            if oc.match:
                m = oc.match
                row.update(alg=[m.tp_algorithm, m.fp_algorithm, m.fn_algorithm], par=[m.tp_params, m.fp_params, m.fn_params], fam=[m.tp_family, m.fp_family, m.fn_family],
                           expected=m.expected, reported=m.reported, missed=m.missed, false_positives=m.false_positives, unmapped=m.unmapped, out_of_scope=m.out_of_scope, decoys=m.decoy_details,
                           usage=[m.usage_correct, m.usage_reported, m.usage_total])
            per_input.append(row)
        scoped_ids = [i for i, g in gts.items() if in_scope(ad, g)]
        by_cat: Dict[str, List[InputOutcome]] = defaultdict(list)
        by_type: Dict[str, List[InputOutcome]] = defaultdict(list)
        by_tag: Dict[str, List[InputOutcome]] = defaultdict(list)
        by_split: Dict[str, List[InputOutcome]] = defaultdict(list)
        for iid, oc in outcomes.items():
            g = gts[iid]
            for c in g.categories:
                if c in ad.categories:
                    by_cat[c].append(oc)
            by_type[g.type].append(oc)
            by_split[g.split].append(oc)
            for t in g.tags:
                by_tag[t].append(oc)
            if g.negative:
                by_tag["decoy"].append(oc)
        tool = {
            "version": getattr(ad, "version", "?"),
            "categories": ad.categories,
            "inputs_in_scope": len(scoped_ids),
            "inputs_run": len(outcomes),
            "overall": aggregate(outcomes.values()),
            "by_category": {k: aggregate(v) for k, v in sorted(by_cat.items())},
            "by_type": {k: aggregate(v) for k, v in sorted(by_type.items())},
            "by_split": {k: aggregate(v) for k, v in sorted(by_split.items())},
            "by_tag": {k: aggregate(v) for k, v in sorted(by_tag.items()) if k in HARD_TAGS},
        }
        if not getattr(ad, "reports_algorithms", True):
            # library/SBOM tools never name algorithms: their algorithm-level recall is not measurable, not zero
            tool["reports_algorithms"] = False
            for agg in [tool["overall"]] + [a for k in ("by_category", "by_type", "by_split", "by_tag") for a in tool[k].values()]:
                for lvl in ("family", "algorithm", "parameters"):
                    agg[lvl] = {"precision": None, "recall": None, "f1": None, "tp": 0, "fp": 0, "fn": 0}
        result["tools"][ad.name] = tool
        # coverage matrix row: for every category: how many inputs exist, how many the tool claims, how many it processed
        row = {}
        for c in sorted(cat_totals):
            claimed = c in ad.categories
            in_c = [i for i, g in gts.items() if c in g.categories and in_scope(ad, g)] if claimed else []
            done = [i for i in in_c if i in outcomes and outcomes[i].status == "ok"]
            row[c] = {"claims": claimed, "inputs": cat_totals[c], "in_scope": len(in_c), "processed": len(done)}
        result["coverage_matrix"][ad.name] = row
    result["_per_input"] = per_input
    return result
