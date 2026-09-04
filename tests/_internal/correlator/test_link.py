"""Tests for `link.py` (rule 4, the JVM-native bridge)."""

from __future__ import annotations

from cbom_binary_scanner._internal.correlator.link import link_native_delegations
from cbom_binary_scanner._internal.correlator.schema import CryptographicAsset
from cbom_binary_scanner._internal.evidence import (
    Confidence,
    CoverageFlag,
    CoverageRecord,
    EvidenceRecord,
    EvidenceType,
    Location,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
)


def _evidence(
    evidence_id: str, name: str, *, file: str, containment: tuple[str, ...]
) -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=evidence_id,
        artifact_path="app.jar",
        containment_chain=containment,
        location=Location(file=file),
        hypothesis=SpecificAlgorithm(name=name),
        evidence_type=EvidenceType.STATIC,
        producer_module="M2",
        producer_tier=SpecificAlgorithmTier.CALL_SITE,
        confidence=Confidence.HIGH,
    )


def _asset(asset_id: str, name: str, occurrences: tuple[str, ...]) -> CryptographicAsset:
    return CryptographicAsset(
        asset_id=asset_id,
        hypothesis=SpecificAlgorithm(name=name),
        confidence=Confidence.HIGH,
        producer_tiers=(SpecificAlgorithmTier.CALL_SITE,),
        occurrences=occurrences,
    )


def test_no_resolved_delegations_leaves_assets_unchanged() -> None:
    assets = (_asset("asset-1", "AES", ("e1",)),)
    result = link_native_delegations((), (), assets)
    assert result == assets


def test_resolved_delegation_links_jvm_and_native_evidence() -> None:
    jvm_record = _evidence(
        "e1", "unspecified-native-delegation", file="CryptoUsage", containment=()
    )
    native_record = _evidence("e2", "AES", file="", containment=("app.jar", "libnativecrypto.so"))
    coverage = (
        CoverageRecord(
            CoverageFlag.NATIVE_DELEGATION_RESOLVED,
            detail="CryptoUsage -> app.jar!/libnativecrypto.so",
        ),
    )
    jvm_asset = _asset("asset-jvm", "unspecified-native-delegation", ("e1",))
    native_asset = _asset("asset-native", "AES", ("e2",))
    result = link_native_delegations(
        (jvm_record, native_record), coverage, (jvm_asset, native_asset)
    )

    result_by_id = {a.asset_id: a for a in result}
    assert result_by_id["asset-jvm"].corroborating_evidence_ids == ("e2",)
    assert result_by_id["asset-native"].corroborating_evidence_ids == ("e1",)


def test_unmatched_delegation_detail_leaves_assets_unchanged() -> None:
    coverage = (
        CoverageRecord(
            CoverageFlag.NATIVE_DELEGATION_RESOLVED,
            detail="SomeClass -> app.jar!/nowhere.so",  # no evidence at this containment path
        ),
    )
    assets = (_asset("asset-1", "AES", ("e1",)),)
    result = link_native_delegations((), coverage, assets)
    assert result == assets


def test_malformed_detail_is_skipped_not_a_crash() -> None:
    coverage = (
        CoverageRecord(CoverageFlag.NATIVE_DELEGATION_RESOLVED, detail="no separator here"),
    )
    assets = (_asset("asset-1", "AES", ("e1",)),)
    result = link_native_delegations((), coverage, assets)
    assert result == assets


def test_unrelated_asset_passes_through_unchanged_when_others_are_linked() -> None:
    jvm_record = _evidence("e1", "AES", file="CryptoUsage", containment=())
    native_record = _evidence("e2", "AES", file="", containment=("app.jar", "libnativecrypto.so"))
    coverage = (
        CoverageRecord(
            CoverageFlag.NATIVE_DELEGATION_RESOLVED,
            detail="CryptoUsage -> app.jar!/libnativecrypto.so",
        ),
    )
    jvm_asset = _asset("asset-jvm", "AES", ("e1",))
    native_asset = _asset("asset-native", "AES", ("e2",))
    unrelated_asset = _asset("asset-unrelated", "RSA", ("e9",))
    result = link_native_delegations(
        (jvm_record, native_record), coverage, (jvm_asset, native_asset, unrelated_asset)
    )
    result_by_id = {a.asset_id: a for a in result}
    assert result_by_id["asset-unrelated"] == unrelated_asset


def test_missing_detail_is_skipped_not_a_crash() -> None:
    coverage = (CoverageRecord(CoverageFlag.NATIVE_DELEGATION_RESOLVED, detail=None),)
    assets = (_asset("asset-1", "AES", ("e1",)),)
    result = link_native_delegations((), coverage, assets)
    assert result == assets
