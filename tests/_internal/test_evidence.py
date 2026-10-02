"""Phase 1 exit-gate tests for the evidence schema.

The load-bearing test here is representability: every coverage flag and
every evidence-basis tier QDrishti's binary scanner emits today
(docs/decisions/0002-requirements-audit-of-qdrishti.md) must be constructible
in the new schema and survive a JSON round trip with no data loss. This is
the literal "verify this explicitly" instruction from the integration
contract — not a nice-to-have.
"""

from __future__ import annotations

import json

import pytest

from cbom_binary_scanner._internal.evidence import (
    AlgorithmFamily,
    Confidence,
    CoverageFlag,
    CoverageRecord,
    EvidenceType,
    FamilyOnlyTier,
    Location,
    ProvidedBy,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    build_algorithm_evidence,
    build_family_evidence,
)

# --- Representability: every QDrishti coverage flag ------------------------


@pytest.mark.parametrize("flag", list(CoverageFlag))
def test_every_qdrishti_coverage_flag_is_representable(flag: CoverageFlag) -> None:
    record = CoverageRecord(flag=flag, detail="example detail")
    round_tripped = json.loads(json.dumps(record.to_dict()))
    assert round_tripped == {"flag": flag.value, "detail": "example detail"}


def test_coverage_record_detail_is_optional_not_required() -> None:
    record = CoverageRecord(flag=CoverageFlag.UNRECOGNIZED_FORMAT)
    assert record.to_dict() == {"flag": "unrecognizedFormat", "detail": ""}


# --- Representability: every QDrishti evidence-basis tier ------------------


@pytest.mark.parametrize("tier", list(SpecificAlgorithmTier))
def test_every_specific_algorithm_tier_constructs_a_record(tier: SpecificAlgorithmTier) -> None:
    record = build_algorithm_evidence(
        evidence_id="ev-1",
        artifact_path="app.jar",
        containment_chain=("app.jar",),
        location=Location(file="Foo.java", line=42),
        algorithm=SpecificAlgorithm(name="AES-256-GCM"),
        evidence_type=EvidenceType.STATIC,
        producer_module="M2",
        producer_tier=tier,
        confidence=Confidence.MEDIUM,
    )
    round_tripped = json.loads(json.dumps(record.to_dict()))
    assert round_tripped["producer_tier"] == tier.value
    assert round_tripped["hypothesis"] == {
        "kind": "algorithm",
        "name": "AES-256-GCM",
        "registry_ref": None,
    }


def test_family_only_tier_constructs_a_family_record() -> None:
    record = build_family_evidence(
        evidence_id="ev-2",
        artifact_path="libcustom.so",
        containment_chain=("libcustom.so",),
        location=Location(function="sub_401a30", address=0x401A30),
        family=AlgorithmFamily(name="SPN-block-cipher", block_size_bits=128),
        producer_module="M3",
        producer_tier=FamilyOnlyTier.N5_STRUCTURAL,
        confidence=Confidence.LOW,
    )
    assert record.hypothesis.to_dict() == {
        "kind": "family",
        "name": "SPN-block-cipher",
        "block_size_bits": 128,
    }


# --- Representability: QDrishti's optional dict fields ---------------------


def test_provider_internal_demotion_fields_are_representable() -> None:
    """QDrishti's provider/consumer demotion (resolver.py) sets
    provider_internal / observed_provider — must round-trip losslessly."""
    record = build_algorithm_evidence(
        evidence_id="ev-3",
        artifact_path="bcprov.jar",
        containment_chain=("app.jar", "bcprov.jar"),
        location=Location(file="AESEngine.java", line=88),
        algorithm=SpecificAlgorithm(name="AES"),
        evidence_type=EvidenceType.STATIC,
        producer_module="M2",
        producer_tier=SpecificAlgorithmTier.LIBRARY_DECLARED,
        confidence=Confidence.LOW,
        provider_internal=True,
        observed_provider="BouncyCastle",
        library="BouncyCastle",
    )
    d = record.to_dict()
    assert d["provider_internal"] is True
    assert d["observed_provider"] == "BouncyCastle"
    assert d["library"] == "BouncyCastle"


def test_provided_by_fields_are_representable() -> None:
    """QDrishti's 'library-declared' presence findings carry provided_by_*
    fields (scanner.py native lens) — must be representable as ProvidedBy."""
    record = build_algorithm_evidence(
        evidence_id="ev-4",
        artifact_path="libssl.so",
        containment_chain=("app.apk", "lib/arm64-v8a/libssl.so"),
        location=Location(),
        algorithm=SpecificAlgorithm(name="AES-256"),
        evidence_type=EvidenceType.STATIC,
        producer_module="M3",
        producer_tier=SpecificAlgorithmTier.N2_METADATA,
        confidence=Confidence.HIGH,
        provided_by=ProvidedBy(name="openssl", ecosystem="native", version="3.0.2", scope="direct"),
    )
    assert record.to_dict()["provided_by"] == {
        "name": "openssl",
        "ecosystem": "native",
        "version": "3.0.2",
        "purl": "",
        "scope": "direct",
    }


def test_known_limitations_carries_coverage_flags_on_a_finding() -> None:
    record = build_algorithm_evidence(
        evidence_id="ev-5",
        artifact_path="app.tar.gz",
        containment_chain=("app.tar.gz",),
        location=Location(),
        algorithm=SpecificAlgorithm(name="AES"),
        evidence_type=EvidenceType.STATIC,
        producer_module="M3",
        producer_tier=SpecificAlgorithmTier.N3_CONSTANTS,
        confidence=Confidence.MEDIUM,
        known_limitations=(CoverageFlag.TRUNCATED, CoverageFlag.PACKER),
    )
    assert record.to_dict()["known_limitations"] == ["truncated", "packer"]


def test_every_coverage_flag_is_classified_as_exactly_one_of_gap_or_informational() -> None:
    """A CBOM's completeness verdict reads this classification, so a new flag
    that is neither would silently count as informational."""
    from cbom_binary_scanner._internal.evidence import (
        COVERAGE_GAPS,
        COVERAGE_INFORMATIONAL,
        CoverageFlag,
    )

    assert not COVERAGE_GAPS & COVERAGE_INFORMATIONAL
    assert set(CoverageFlag) == COVERAGE_GAPS | COVERAGE_INFORMATIONAL
