"""Metric aggregation and the fairness/coverage rules (spec 8.2 and 8.3), with hand-computed numbers."""
import json
from pathlib import Path

import pytest
from conftest import gt, out

from scorer.matcher import Matcher
from scorer.metrics import InputOutcome, aggregate, prf, percentile
from scorer.scoring import in_scope, score_run, safe


def test_prf_hand_computed():
    d = prf(3, 1, 2)
    assert d["precision"] == 0.75 and d["recall"] == 0.6 and d["f1"] == round(2 * 3 / (2 * 3 + 1 + 2), 4)   # 0.6667


def test_prf_undefined_is_none_not_one():
    d = prf(0, 0, 0)
    assert d["precision"] is None and d["recall"] is None and d["f1"] is None
    d = prf(0, 2, 0)                       # reported only wrong things on an input with nothing to find
    assert d["precision"] == 0.0 and d["recall"] is None and d["f1"] == 0.0
    d = prf(0, 0, 3)                       # found nothing of 3
    assert d["precision"] is None and d["recall"] == 0.0 and d["f1"] == 0.0


def test_percentile():
    assert percentile([1, 2, 3, 4, 5], 0.5) == 3 and percentile([], 0.5) is None
    assert percentile(list(range(1, 101)), 0.95) == 95 or percentile(list(range(1, 101)), 0.95) == 96


def test_micro_average_over_three_inputs(matcher):
    # input A: expected AES-256-GCM, SHA-256 ; tool finds both                 -> alg tp2 fp0 fn0
    # input B: expected RSA 2048          ; tool finds RSA 1024 + MD5            -> alg tp1 fp1 fn0 (RSA right, MD5 extra); params tp0 fp2 fn1
    # input C: negative with decoy CRC32  ; tool reports CRC32                   -> alg tp0 fp1 fn0, decoy 1
    ms = [
        matcher.match(gt(["AES-256-GCM", "SHA-256"], iid="A"), out("AES-256-GCM", "SHA-256")),
        matcher.match(gt([("RSA", "called", {"key_bits": 2048})], iid="B"), out(("RSA", {"key_bits": 1024}), "MD5")),
        matcher.match(gt([], must_not_report=["CRC32"], iid="C"), out("CRC32")),
    ]
    agg = aggregate(InputOutcome(m.input_id, "ok", match=m, duration_s=d, peak_rss_kb=k) for m, d, k in zip(ms, (1.0, 2.0, 4.0), (1024, 2048, 3072)))
    assert agg["algorithm"]["tp"] == 3 and agg["algorithm"]["fp"] == 2 and agg["algorithm"]["fn"] == 0
    assert agg["algorithm"]["precision"] == 0.6 and agg["algorithm"]["recall"] == 1.0 and agg["algorithm"]["f1"] == round(6 / 8, 4)
    assert agg["parameters"]["tp"] == 2 and agg["parameters"]["fp"] == 3 and agg["parameters"]["fn"] == 1
    assert agg["family"]["tp"] == 3 and agg["family"]["fp"] == 2 and agg["family"]["fn"] == 0
    assert agg["decoy_hits"] == 1 and agg["decoy_penalty"] == 2
    assert agg["runtime_median_s"] == 2.0 and agg["peak_rss_median_mb"] == 2.0 and agg["peak_rss_max_mb"] == 3.0
    assert agg["coverage"] == 1.0


def test_errors_timeouts_and_skips_are_their_own_metric_not_zero_findings(matcher):
    ok = InputOutcome("A", "ok", match=matcher.match(gt(["SHA-256"], iid="A"), out("SHA-256")), duration_s=1.0)
    agg = aggregate([ok, InputOutcome("B", "error", message="boom"), InputOutcome("C", "timeout", duration_s=180.0), InputOutcome("D", "skipped")])
    assert (agg["inputs"], agg["processed"], agg["errors"], agg["timeouts"], agg["skipped"]) == (4, 1, 1, 1, 1)
    assert agg["coverage"] == 0.25
    assert agg["algorithm"]["tp"] == 1 and agg["algorithm"]["fn"] == 0       # failed inputs add no false negatives
    assert agg["runtime_p95_s"] == 180.0


# ---------------------------------------------------------------- fairness: scope, coverage matrix, determinism ----------------------
class FakeAdapter:
    def __init__(self, name, categories, accepts=(), table=None):
        self.name, self.categories, self.accepts, self.version, self.table = name, categories, accepts, "0", table or {}

    def normalise(self, raw, vocab):
        from scorer.scoring import tool_output_from_json
        return tool_output_from_json(json.loads(raw.stdout))


def _write_run(tmp_path, tool, iid, findings, status="ok", nondeterministic=False, duration=0.5):
    d = tmp_path / "run" / tool
    d.mkdir(parents=True, exist_ok=True)
    raw = {"input_path": iid, "cmd": "", "exit_code": 0, "stdout": json.dumps({"findings": [{"name": n, "params": p} for n, p in findings]}), "stderr": "",
           "duration_s": duration, "peak_rss_kb": 2048, "error": "boom" if status == "error" else None, "timeout": status == "timeout", "skipped": None,
           "extra": {"nondeterministic": nondeterministic}}
    (d / (safe(iid) + ".raw.json")).write_text(json.dumps(raw))


def _write_gt(base, rec):
    d = base / "ground_truth" / rec.split
    d.mkdir(parents=True, exist_ok=True)
    (d / (safe(rec.input_id) + ".json")).write_text(json.dumps({
        "input_id": rec.input_id, "sha256": "0" * 64, "type": rec.type, "split": rec.split, "libraries": rec.libraries, "derivation": "synthetic test input",
        "findings": [{"algorithm": f.algorithm, "family": f.family, "usage": f.usage, "confidence": "certain", "evidence": "test", "category": f.category, "params": f.params} for f in rec.findings],
        "must_not_report": rec.must_not_report, "categories": rec.categories, "group": rec.group, "negative": rec.negative, "weaknesses": rec.weaknesses}))


def test_tools_are_scored_only_on_claimed_categories_and_matrix_shows_it(tmp_path, vocab):
    consts = gt(["AES-256-GCM"], categories=("native-constants",), iid="elf1")
    cfg = gt([("TLS-1.2", "config_enabled")], categories=("config-tls",), typ="config", iid="cfg1")
    for r in (consts, cfg):
        _write_gt(tmp_path, r)
    yara = FakeAdapter("yara", ["native-constants"])
    everything = FakeAdapter("generalist", ["native-constants", "config-tls"])
    _write_run(tmp_path, "yara", "elf1", [("AES-256-GCM", {})])
    _write_run(tmp_path, "generalist", "elf1", [("AES-256-GCM", {})])
    _write_run(tmp_path, "generalist", "cfg1", [("TLS-1.2", {}), ("RC4", {})])
    sc = score_run(tmp_path, tmp_path / "run", [yara, everything], vocab)
    # yara never sees the config input and is not penalised for it
    assert sc["tools"]["yara"]["inputs_in_scope"] == 1
    assert sc["coverage_matrix"]["yara"]["config-tls"] == {"claims": False, "inputs": 1, "in_scope": 0, "processed": 0}
    assert sc["coverage_matrix"]["generalist"]["config-tls"]["processed"] == 1
    assert sc["tools"]["yara"]["overall"]["algorithm"]["f1"] == 1.0
    g = sc["tools"]["generalist"]
    assert g["by_category"]["native-constants"]["algorithm"]["f1"] == 1.0
    assert g["by_category"]["config-tls"]["family"]["precision"] == 0.5     # TLS right, RC4 extra


def test_accepts_restricts_by_input_type(tmp_path, vocab):
    a = gt(["AES-256-GCM"], categories=("native-constants",), typ="native-elf", iid="n1")
    b = gt(["AES-256-GCM"], categories=("native-constants",), typ="jvm", iid="j1")
    ad = FakeAdapter("elfonly", ["native-constants"], accepts=("native-elf",))
    assert in_scope(ad, a) and not in_scope(ad, b)


def test_tool_error_and_timeout_are_not_scored_as_misses(tmp_path, vocab):
    recs = [gt(["SHA-256"], iid=f"i{n}") for n in range(3)]
    for r in recs:
        _write_gt(tmp_path, r)
    ad = FakeAdapter("t", ["native-constants"])
    _write_run(tmp_path, "t", "i0", [("SHA-256", {})])
    _write_run(tmp_path, "t", "i1", [], status="error")
    _write_run(tmp_path, "t", "i2", [], status="timeout", duration=180)
    sc = score_run(tmp_path, tmp_path / "run", [ad], vocab)
    o = sc["tools"]["t"]["overall"]
    assert (o["processed"], o["errors"], o["timeouts"], o["coverage"]) == (1, 1, 1, round(1 / 3, 4))
    assert o["algorithm"]["recall"] == 1.0


def test_determinism_flag_is_reported(tmp_path, vocab):
    r = gt(["SHA-256"], iid="d1")
    _write_gt(tmp_path, r)
    ad = FakeAdapter("t", ["native-constants"])
    _write_run(tmp_path, "t", "d1", [("SHA-256", {})], nondeterministic=True)
    sc = score_run(tmp_path, tmp_path / "run", [ad], vocab)
    assert sc["tools"]["t"]["overall"]["nondeterministic_inputs"] == ["d1"]


def test_public_and_holdout_are_reported_side_by_side(tmp_path, vocab):
    pub = gt(["SHA-256"], iid="p1", split="public")
    hold = gt(["SHA-256"], iid="h1", split="holdout")
    for r in (pub, hold):
        _write_gt(tmp_path, r)
    ad = FakeAdapter("t", ["native-constants"])
    _write_run(tmp_path, "t", "p1", [("SHA-256", {})])
    _write_run(tmp_path, "t", "h1", [("SHA-512", {})])
    sc = score_run(tmp_path, tmp_path / "run", [ad], vocab)
    s = sc["tools"]["t"]["by_split"]
    assert s["public"]["algorithm"]["f1"] == 1.0 and s["holdout"]["algorithm"]["f1"] == 0.0
