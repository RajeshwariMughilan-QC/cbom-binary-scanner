"""Integration test for `correlate()`: collapse, decompose, link and constrain together."""

from __future__ import annotations

from cbom_binary_scanner._internal.composition.scanner import LibraryFingerprint
from cbom_binary_scanner._internal.correlator.correlate import correlate
from cbom_binary_scanner._internal.evidence import (
    Confidence,
    CoverageFlag,
    CoverageRecord,
    EvidenceType,
    Location,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    build_algorithm_evidence,
    hypothesis_name,
)


def test_composite_algorithm_decomposes_and_merges_with_independent_findings() -> None:
    # Two SHA256withRSA call sites (should collapse to one composite first),
    # plus an independently-found "RSA" KeyPairGenerator call site (should
    # absorb the composite's RSA half after decomposition).
    evidence = (
        build_algorithm_evidence(
            evidence_id="e1",
            artifact_path="app.jar",
            containment_chain=(),
            location=Location(file="SignerA", function="sign"),
            algorithm=SpecificAlgorithm(name="SHA256withRSA"),
            evidence_type=EvidenceType.STATIC,
            producer_module="M2",
            producer_tier=SpecificAlgorithmTier.CALL_SITE,
            confidence=Confidence.HIGH,
        ),
        build_algorithm_evidence(
            evidence_id="e2",
            artifact_path="app.jar",
            containment_chain=(),
            location=Location(file="SignerB", function="sign"),
            algorithm=SpecificAlgorithm(name="SHA256withRSA"),
            evidence_type=EvidenceType.STATIC,
            producer_module="M2",
            producer_tier=SpecificAlgorithmTier.CALL_SITE,
            confidence=Confidence.HIGH,
        ),
        build_algorithm_evidence(
            evidence_id="e3",
            artifact_path="app.jar",
            containment_chain=(),
            location=Location(file="KeyGen", function="generate"),
            algorithm=SpecificAlgorithm(name="RSA"),
            evidence_type=EvidenceType.STATIC,
            producer_module="M2",
            producer_tier=SpecificAlgorithmTier.LIBRARY_DECLARED,
            confidence=Confidence.LOW,
        ),
    )

    assets = correlate(evidence, ())

    names = {hypothesis_name(a.hypothesis) for a in assets}
    assert names == {"SHA-256", "RSA"}
    assert "SHA256withRSA" not in names

    rsa_asset = next(a for a in assets if hypothesis_name(a.hypothesis) == "RSA")
    assert set(rsa_asset.occurrences) == {"e1", "e2", "e3"}

    hash_asset = next(a for a in assets if hypothesis_name(a.hypothesis) == "SHA-256")
    assert hash_asset.composite_with == (rsa_asset.asset_id,)
    assert rsa_asset.composite_with == (hash_asset.asset_id,)


def test_native_delegation_resolved_flag_produces_a_cross_module_link() -> None:
    jvm_finding = build_algorithm_evidence(
        evidence_id="e1",
        artifact_path="app.jar",
        containment_chain=(),
        location=Location(file="CryptoUsage", function=None),
        algorithm=SpecificAlgorithm(name="unspecified-native-delegation"),
        evidence_type=EvidenceType.STATIC,
        producer_module="M2",
        producer_tier=SpecificAlgorithmTier.CALL_SITE,
        confidence=Confidence.LOW,
    )
    native_finding = build_algorithm_evidence(
        evidence_id="e2",
        artifact_path="app.jar",
        containment_chain=("app.jar", "libnativecrypto.so"),
        location=Location(),
        algorithm=SpecificAlgorithm(name="AES"),
        evidence_type=EvidenceType.STATIC,
        producer_module="M3",
        producer_tier=SpecificAlgorithmTier.N2_METADATA,
        confidence=Confidence.HIGH,
    )
    coverage = (
        CoverageRecord(
            CoverageFlag.NATIVE_DELEGATION_RESOLVED,
            detail="CryptoUsage -> app.jar!/libnativecrypto.so",
        ),
    )

    assets = correlate((jvm_finding, native_finding), coverage)

    jvm_asset = next(
        a for a in assets if hypothesis_name(a.hypothesis) == "unspecified-native-delegation"
    )
    aes_asset = next(a for a in assets if hypothesis_name(a.hypothesis) == "AES")
    assert jvm_asset.corroborating_evidence_ids == ("e2",)
    assert aes_asset.corroborating_evidence_ids == ("e1",)


def test_default_correlate_call_needs_no_fingerprints_argument() -> None:
    """`fingerprints` defaults to `()`, so two-argument calls still work."""
    evidence = (
        build_algorithm_evidence(
            evidence_id="e1",
            artifact_path="app.bin",
            containment_chain=(),
            location=Location(),
            algorithm=SpecificAlgorithm(name="AES"),
            evidence_type=EvidenceType.STATIC,
            producer_module="M3",
            producer_tier=SpecificAlgorithmTier.N2_METADATA,
            confidence=Confidence.HIGH,
        ),
    )
    assets = correlate(evidence, ())
    assert {hypothesis_name(a.hypothesis) for a in assets} == {"AES"}


def test_correlate_wires_rule_1_constrain_after_the_other_three_rules() -> None:
    """A fingerprint predating ML-KEM downgrades the asset through the full `correlate()`."""
    evidence = (
        build_algorithm_evidence(
            evidence_id="e1",
            artifact_path="app.bin",
            containment_chain=("app.bin",),
            location=Location(offset=0),
            algorithm=SpecificAlgorithm(name="ml-kem-768"),
            evidence_type=EvidenceType.STATIC,
            producer_module="X1",
            producer_tier=SpecificAlgorithmTier.N3_CONSTANTS,
            confidence=Confidence.HIGH,
        ),
    )
    fingerprints = (
        LibraryFingerprint(
            name="OpenSSL",
            ecosystem="native",
            version="3.3.2",  # below the real 3.5.0 ML-KEM cutover
            confidence=Confidence.HIGH,
            source="version_string",
        ),
    )

    assets = correlate(evidence, (), fingerprints)

    ml_kem_asset = next(a for a in assets if hypothesis_name(a.hypothesis) == "ml-kem-768")
    assert ml_kem_asset.confidence != Confidence.HIGH
