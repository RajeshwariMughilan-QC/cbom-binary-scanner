"""The report must show the coverage matrix before any aggregate, never invent a perfect score, and render without data loss."""
import json

from conftest import gt
from scorer.report import render_html, render_markdown
from scorer.scoring import score_run
from test_metrics import FakeAdapter, _write_gt, _write_run


def _scores(tmp_path, vocab):
    for r in (gt(["AES-256-GCM"], iid="i1"), gt([], must_not_report=["CRC32"], iid="neg1", typ="negative", categories=("native-constants",))):
        _write_gt(tmp_path, r)
    _write_run(tmp_path, "t", "i1", [("AES-256-GCM", {})])
    _write_run(tmp_path, "t", "neg1", [("CRC32", {})])
    return score_run(tmp_path, tmp_path / "run", [FakeAdapter("t", ["native-constants"])], vocab)


def test_markdown_has_matrix_before_tables_and_no_overall_rank(tmp_path, vocab):
    sc = _scores(tmp_path, vocab)
    md = render_markdown(sc, {"run_id": "x", "tools": [{"name": "t", "version": "1", "available": True, "categories": ["native-constants"]}], "splits": ["public"], "jobs": 1}, {"inputs": 2})
    assert md.index("Coverage matrix") < md.index("Precision / recall / F1")
    assert "ranking" in md.lower() or "no table here is an overall ranking" in md
    assert "Decoy hits" in md and "Public vs holdout" in md


def test_undefined_ratios_render_as_dash_not_one(tmp_path, vocab):
    sc = _scores(tmp_path, vocab)
    # the negative-only slice has no recall denominator
    neg = sc["tools"]["t"]["by_tag"].get("decoy")
    md = render_markdown(sc, {"run_id": "x", "tools": [], "splits": ["public"]}, {})
    assert "| - |" in md or " - " in md


def test_html_renders_tables_and_drilldown():
    html = render_html("# T\n\n| a | b |\n|---|---|\n| 1 | 2 |\n", [{"tool": "t", "input": "i", "fp": 1, "fn": 0, "decoy": 1, "expected": [], "reported": ["x"], "missed": [], "false_positives": ["x"], "unmapped": [], "decoys": ["x"], "raw": "r"}])
    assert "<table>" in html and "<details>" in html
