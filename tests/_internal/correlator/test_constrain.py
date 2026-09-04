"""Correlator rule 1: an ambiguous PQC-family asset alongside a resolved
fingerprint proving the library predates that algorithm gets downgraded by
exactly one confidence step, never removed; an unresolved (or absent)
fingerprint leaves the asset untouched."""

from __future__ import annotations

from cbom_binary_scanner._internal.composition.scanner import LibraryFingerprint
from cbom_binary_scanner._internal.confidence import downgrade
from cbom_binary_scanner._internal.correlator.constrain import constrain_by_library_capability
from cbom_binary_scanner._internal.correlator.schema import CryptographicAsset
from cbom_binary_scanner._internal.evidence import (
    AlgorithmFamily,
    Confidence,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
)


def _asset(name: str, confidence: Confidence, asset_id: str = "a1") -> CryptographicAsset:
    return CryptographicAsset(
        asset_id=asset_id,
        hypothesis=SpecificAlgorithm(name=name),
        confidence=confidence,
        producer_tiers=(SpecificAlgorithmTier.N3_CONSTANTS,),
        occurrences=("e1",),
    )


def test_contradicted_ml_kem_asset_is_downgraded_one_step_not_removed() -> None:
    asset = _asset("ml-kem-768", Confidence.HIGH)
    fingerprints = (
        LibraryFingerprint(
            name="OpenSSL",
            ecosystem="native",
            version="3.3.2",  # below the 3.5.0 ML-KEM cutover
            confidence=Confidence.HIGH,
            source="version_string",
        ),
    )

    result = constrain_by_library_capability((asset,), fingerprints)

    assert len(result) == 1
    assert result[0].confidence == downgrade(Confidence.HIGH)
    assert result[0].confidence != Confidence.HIGH


def test_family_level_capability_table_spelling_also_contradicts() -> None:
    # The capability table's own family-level spelling ("ML-KEM") should be
    # recognized the same way x1's specific-variant spelling is.
    asset = _asset("ML-KEM", Confidence.MEDIUM)
    fingerprints = (
        LibraryFingerprint(
            name="wolfSSL",
            ecosystem="native",
            version="5.7.3",
            confidence=Confidence.HIGH,
            source="version_string",
        ),
    )

    result = constrain_by_library_capability((asset,), fingerprints)

    assert result[0].confidence == downgrade(Confidence.MEDIUM)


def test_unresolved_fingerprint_leaves_the_asset_untouched() -> None:
    asset = _asset("ml-kem-768", Confidence.HIGH)
    fingerprints = (
        LibraryFingerprint(
            name="OpenSSL",
            ecosystem="native",
            version=None,
            confidence=Confidence.LOW,
            source="symbol_marker",
        ),
    )

    result = constrain_by_library_capability((asset,), fingerprints)

    assert result == (asset,)


def test_no_fingerprints_at_all_leaves_assets_untouched() -> None:
    asset = _asset("ml-kem-768", Confidence.HIGH)
    result = constrain_by_library_capability((asset,), ())
    assert result == (asset,)


def test_fingerprint_that_confirms_the_algorithm_does_not_downgrade() -> None:
    asset = _asset("ml-kem-768", Confidence.HIGH)
    fingerprints = (
        LibraryFingerprint(
            name="OpenSSL",
            ecosystem="native",
            version="3.5.0",
            confidence=Confidence.HIGH,
            source="version_string",
        ),
    )

    result = constrain_by_library_capability((asset,), fingerprints)

    assert result[0].confidence == Confidence.HIGH


def test_non_pqc_asset_is_never_touched() -> None:
    asset = _asset("AES", Confidence.HIGH)
    fingerprints = (
        LibraryFingerprint(
            name="OpenSSL",
            ecosystem="native",
            version="3.3.2",
            confidence=Confidence.HIGH,
            source="version_string",
        ),
    )

    result = constrain_by_library_capability((asset,), fingerprints)

    assert result == (asset,)


def test_family_hypothesis_asset_is_never_touched() -> None:
    # AlgorithmFamily (N5) hypotheses are never PQC-family-checked -- only
    # SpecificAlgorithm hypotheses are in scope for this rule.
    asset = CryptographicAsset(
        asset_id="a2",
        hypothesis=AlgorithmFamily(name="spn-like block cipher"),
        confidence=Confidence.MEDIUM,
        producer_tiers=(SpecificAlgorithmTier.N3_CONSTANTS,),
        occurrences=("e1",),
    )
    fingerprints = (
        LibraryFingerprint(
            name="OpenSSL",
            ecosystem="native",
            version="3.3.2",
            confidence=Confidence.HIGH,
            source="version_string",
        ),
    )

    result = constrain_by_library_capability((asset,), fingerprints)

    assert result == (asset,)


def test_downgrade_never_removes_the_asset_even_at_the_lowest_confidence() -> None:
    asset = _asset("ml-kem-768", Confidence.NONE)
    fingerprints = (
        LibraryFingerprint(
            name="OpenSSL",
            ecosystem="native",
            version="3.3.2",
            confidence=Confidence.HIGH,
            source="version_string",
        ),
    )

    result = constrain_by_library_capability((asset,), fingerprints)

    assert len(result) == 1
    assert result[0].confidence == Confidence.NONE  # floored, not negative/removed
