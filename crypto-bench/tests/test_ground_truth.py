"""Tests for ground truth validation, schema compliance, and evidence tracking."""

from pathlib import Path
import pytest
from scorer.ground_truth import validate_ground_truth, load_ground_truth, GroundTruthRecord
from scorer.vocabulary import Vocabulary


def test_schema_validator_catches_invalid_payload(schema_path: Path):
    invalid_data = {
        "input_id": "test/input",
        "sha256": "abcdef",
        # missing "type"
        "split": "public",
        "libraries": [],
        "derivation": "test",
        "findings": [],
        "must_not_report": [],
    }
    errors = validate_ground_truth(invalid_data, schema_path=schema_path)
    assert len(errors) > 0
    assert any("type" in err for err in errors)


def test_schema_validator_catches_missing_evidence(schema_path: Path):
    invalid_data = {
        "input_id": "test/input",
        "sha256": "abcdef",
        "type": "native-elf",
        "split": "public",
        "libraries": [],
        "derivation": "Valid derivation description",
        "findings": [
            {
                "algorithm": "AES-256-GCM",
                "family": "AES",
                "usage": "called",
                "confidence": "certain",
                # missing "evidence"
                "category": "native-api",
            }
        ],
        "must_not_report": [],
    }
    errors = validate_ground_truth(invalid_data, schema_path=schema_path)
    assert len(errors) > 0
    assert any("evidence" in err for err in errors)


def test_all_public_files_validate(public_gt_files: list[Path], schema_path: Path):
    assert len(public_gt_files) > 0, "No public ground truth files found"
    for f in public_gt_files:
        errors = validate_ground_truth(load_ground_truth(f).to_dict(), schema_path=schema_path)
        assert not errors, f"Validation failed for {f.name}: {errors}"


def test_all_holdout_files_validate(holdout_gt_files: list[Path], schema_path: Path):
    assert len(holdout_gt_files) > 0, "No holdout ground truth files found"
    for f in holdout_gt_files:
        errors = validate_ground_truth(load_ground_truth(f).to_dict(), schema_path=schema_path)
        assert not errors, f"Validation failed for {f.name}: {errors}"


def test_all_findings_algorithms_in_vocabulary(all_gt_records: list[GroundTruthRecord], vocab: Vocabulary):
    for rec in all_gt_records:
        for finding in rec.findings:
            canonical = vocab.canonical_id(finding.algorithm)
            assert canonical is not None, f"Input {rec.input_id} contains unknown algorithm: '{finding.algorithm}'"
            assert finding.evidence and len(finding.evidence) >= 3, f"Input {rec.input_id} has insufficient evidence for {finding.algorithm}"


def test_derivation_is_substantive(all_gt_records: list[GroundTruthRecord]):
    """Ensure derivation comes from source/recipe, adhering to Section 2 Rule 1."""
    for rec in all_gt_records:
        assert rec.derivation and len(rec.derivation) >= 10, f"Input {rec.input_id} has trivial derivation"


def test_negative_records_structure(all_gt_records: list[GroundTruthRecord]):
    """Negatives must have empty findings or non_security usage, and populated must_not_report."""
    negative_records = [r for r in all_gt_records if r.type == "negative"]
    assert len(negative_records) >= 5, "Expected at least 5 negative records"

    for r in negative_records:
        assert len(r.must_not_report) > 0, f"Negative input {r.input_id} lacks must_not_report decoys"
        for f in r.findings:
            # Any finding in a negative file must be non_security usage (§5.12)
            assert f.usage == "non_security", f"Negative input {r.input_id} has unexpected security finding: {f.algorithm}"


def test_split_directory_consistency(base_dir: Path):
    pub_dir = base_dir / "ground_truth" / "public"
    hold_dir = base_dir / "ground_truth" / "holdout"

    for f in pub_dir.glob("*.json"):
        rec = load_ground_truth(f)
        assert rec.split == "public", f"{f.name} in public/ has split={rec.split}"

    for f in hold_dir.glob("*.json"):
        rec = load_ground_truth(f)
        assert rec.split == "holdout", f"{f.name} in holdout/ has split={rec.split}"
