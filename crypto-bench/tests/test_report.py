"""Tests for report generation module producing index.html and summary.md (§10)."""

from pathlib import Path
import pytest
from scorer.metrics import BenchmarkMetrics, MetricScore
from scorer.report import generate_report


def test_report_generation(tmp_path: Path):
    metrics = BenchmarkMetrics(
        tool_name="cbom-scan",
        category="all",
        total_inputs=10,
        processed_inputs=10,
        coverage_pct=100.0,
        family=MetricScore(precision=0.9, recall=0.85, f1=0.87, tp=9, fp=1, fn=1),
        algorithm=MetricScore(precision=0.8, recall=0.75, f1=0.77, tp=8, fp=2, fn=2),
        parameters=MetricScore(precision=0.7, recall=0.7, f1=0.7, tp=7, fp=3, fn=3),
        decoy_hits=0,
        usage_accuracy_pct=90.0,
    )

    metrics_by_tool = {"cbom-scan": {"all": metrics}}
    out = generate_report(metrics_by_tool, tmp_path)

    summary_file = out["summary_md"]
    html_file = out["index_html"]

    assert summary_file.exists()
    assert html_file.exists()

    summary_text = summary_file.read_text(encoding="utf-8")
    assert "Tool Coverage Matrix" in summary_text
    assert "cbom-scan" in summary_text
    assert "100.0%" in summary_text
    assert "Hierarchical Performance" in summary_text

    html_text = html_file.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html_text
    assert "cbom-scan" in html_text
    assert "100.0%" in html_text
