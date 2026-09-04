"""NOT a normal source file — deliberately type-invalid.

Exercised only by tests/typing/test_family_only_guard.py, which runs mypy
against this file specifically and asserts it fails. Excluded from the
project's own `mypy` gate via pyproject.toml's [tool.mypy] `exclude`, since a
file that must fail type-checking cannot be part of a "mypy --strict clean"
gate.

This is the executable proof behind evidence.py's claim that passing a
family-only tier to the specific-algorithm builder is a type error, not a
runtime check.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.evidence import (
    Confidence,
    EvidenceType,
    FamilyOnlyTier,
    Location,
    SpecificAlgorithm,
    build_algorithm_evidence,
)

# FamilyOnlyTier.N5_STRUCTURAL is not a SpecificAlgorithmTier — this line
# must be a mypy error (arg-type), proving N5 cannot claim a specific
# algorithm even if a future contributor tries to.
build_algorithm_evidence(
    evidence_id="violation",
    artifact_path="x",
    containment_chain=("x",),
    location=Location(),
    algorithm=SpecificAlgorithm(name="AES"),
    evidence_type=EvidenceType.STATIC,
    producer_module="M3",
    producer_tier=FamilyOnlyTier.N5_STRUCTURAL,
    confidence=Confidence.LOW,
)
