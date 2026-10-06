"""Pytest fixtures for crypto detection benchmark test suite."""

import json
from pathlib import Path
import pytest
from scorer.vocabulary import Vocabulary
from scorer.ground_truth import load_ground_truth, GroundTruthRecord


@pytest.fixture(scope="session")
def base_dir() -> Path:
    return Path(__file__).resolve().parent.parent


@pytest.fixture(scope="session")
def vocab(base_dir: Path) -> Vocabulary:
    return Vocabulary(
        algorithms_path=base_dir / "vocabulary" / "algorithms.yaml",
        categories_path=base_dir / "vocabulary" / "categories.yaml",
    )


@pytest.fixture(scope="session")
def schema_path(base_dir: Path) -> Path:
    return base_dir / "ground_truth" / "schema.json"


@pytest.fixture(scope="session")
def public_gt_files(base_dir: Path) -> list[Path]:
    return sorted(list((base_dir / "ground_truth" / "public").glob("*.json")))


@pytest.fixture(scope="session")
def holdout_gt_files(base_dir: Path) -> list[Path]:
    return sorted(list((base_dir / "ground_truth" / "holdout").glob("*.json")))


@pytest.fixture(scope="session")
def all_gt_records(
    public_gt_files: list[Path], holdout_gt_files: list[Path]
) -> list[GroundTruthRecord]:
    records = []
    for f in public_gt_files + holdout_gt_files:
        records.append(load_ground_truth(f))
    return records
