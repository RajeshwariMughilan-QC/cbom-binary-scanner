"""Tests for strict compliance with the benchmark rules defined in Section 2 & 13."""

import json
from pathlib import Path
import pytest
from scorer.ground_truth import GroundTruthRecord


def test_rule_1_changelog_and_decisions_exist(base_dir: Path):
    """Section 2 Rule 1: Changelog and decisions documentation must exist."""
    changelog = base_dir / "ground_truth" / "CHANGELOG.md"
    decisions = base_dir / "DECISIONS.md"

    assert changelog.exists(), "ground_truth/CHANGELOG.md is missing"
    assert decisions.exists(), "DECISIONS.md is missing"
    assert len(changelog.read_text(encoding="utf-8")) > 50
    assert len(decisions.read_text(encoding="utf-8")) > 50


def test_rule_2_manifest_integrity(base_dir: Path):
    """Section 2 Rule 2: Every input has a recipe and recorded SHA-256."""
    manifest_path = base_dir / "manifest.json"
    assert manifest_path.exists(), "manifest.json missing"

    with open(manifest_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    inputs = data.get("inputs", [])
    assert len(inputs) >= 40, f"Expected at least 40 inputs, got {len(inputs)}"

    for item in inputs:
        assert item.get("id"), "Input missing ID"
        assert item.get("sha256") and len(item["sha256"]) == 64, "Invalid or missing sha256"
        assert item.get("recipe"), "Input missing recipe"
        assert item.get("licences"), "Input missing licences record"


def test_rule_5_negatives_ratio(all_gt_records: list[GroundTruthRecord]):
    """Section 2 Rule 5: Negatives are mandatory. At least 15% of inputs must contain no crypto or decoys."""
    total = len(all_gt_records)
    negatives = sum(1 for r in all_gt_records if r.type == "negative")
    ratio = negatives / total

    assert ratio >= 0.15, (
        f"Negatives ratio ({ratio:.2%}) is below the mandatory 15% threshold ({negatives}/{total})"
    )


def test_rule_7_holdout_split(all_gt_records: list[GroundTruthRecord]):
    """Section 2 Rule 7: Hold out 20% of inputs."""
    total = len(all_gt_records)
    holdout = sum(1 for r in all_gt_records if r.split == "holdout")
    ratio = holdout / total

    # Tolerance within 5% of 20%
    assert 0.15 <= ratio <= 0.25, (
        f"Holdout split ({ratio:.2%}) deviates from the required 20% ({holdout}/{total})"
    )


def test_breadth_of_input_types(all_gt_records: list[GroundTruthRecord]):
    """Section 1 Goal 1: Broad coverage across input types."""
    types = set(r.type for r in all_gt_records)
    expected_types = {
        "native-elf", "native-pe", "small-app", "go", "rust",
        "jvm", "android", "dotnet", "python", "config",
        "cert", "key", "negative", "container", "adversarial"
    }
    missing = expected_types - types
    assert not missing, f"Missing input types: {missing}"
