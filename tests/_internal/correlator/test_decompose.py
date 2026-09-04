"""Tests for `decompose.py` (rule 6), including the merge-with-cross-
reference case: a decomposed half merging into a pre-existing asset of the
same identity must not leave the sibling half's `composite_with` pointing
at a discarded, nonexistent asset_id."""

from __future__ import annotations

from cbom_binary_scanner._internal.confidence import score
from cbom_binary_scanner._internal.correlator.decompose import decompose_composites
from cbom_binary_scanner._internal.correlator.schema import CryptographicAsset
from cbom_binary_scanner._internal.evidence import (
    Confidence,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    hypothesis_name,
)


def _asset(
    asset_id: str,
    name: str,
    *,
    tiers: tuple[SpecificAlgorithmTier, ...] = (SpecificAlgorithmTier.CALL_SITE,),
    occurrences: tuple[str, ...] = ("e1",),
    confidence: Confidence = Confidence.HIGH,
) -> CryptographicAsset:
    return CryptographicAsset(
        asset_id=asset_id,
        hypothesis=SpecificAlgorithm(name=name),
        confidence=confidence,
        producer_tiers=tiers,
        occurrences=occurrences,
    )


def _by_name(assets: tuple[CryptographicAsset, ...], name: str) -> CryptographicAsset:
    return next(a for a in assets if hypothesis_name(a.hypothesis) == name)


def test_non_composite_asset_passes_through_unchanged() -> None:
    original = _asset("asset-1", "AES")
    result = decompose_composites((original,))
    assert result == (original,)


def test_composite_splits_into_two_linked_assets() -> None:
    composite = _asset("asset-1", "SHA256withRSA", occurrences=("e1", "e2"))
    result = decompose_composites((composite,))
    assert len(result) == 2
    hash_asset = _by_name(result, "SHA-256")
    sig_asset = _by_name(result, "RSA")
    assert hash_asset.occurrences == ("e1", "e2")
    assert sig_asset.occurrences == ("e1", "e2")
    assert hash_asset.composite_with == (sig_asset.asset_id,)
    assert sig_asset.composite_with == (hash_asset.asset_id,)
    assert "SHA256withRSA" not in {hypothesis_name(a.hypothesis) for a in result}


def test_decomposed_half_merges_into_a_preexisting_independent_asset() -> None:
    # An independently-found "RSA" asset (e.g. from KeyPairGenerator.getInstance)
    # plus a SHA256withRSA composite finding — the RSA half must merge into
    # the pre-existing RSA asset (not sit alongside it as a duplicate), and
    # the surviving id must be the pre-existing one.
    independent_rsa = _asset(
        "asset-independent-rsa",
        "RSA",
        tiers=(SpecificAlgorithmTier.CALL_SITE,),
        occurrences=("e0",),
    )
    composite = _asset("asset-1", "SHA256withRSA", occurrences=("e1",))
    result = decompose_composites((independent_rsa, composite))

    rsa_asset = _by_name(result, "RSA")
    assert rsa_asset.asset_id == "asset-independent-rsa"  # the pre-existing id survives
    assert set(rsa_asset.occurrences) == {"e0", "e1"}

    hash_asset = _by_name(result, "SHA-256")
    # The sibling half's cross-reference must point at whichever id actually
    # survived the merge, never a discarded synthetic id.
    assert hash_asset.composite_with == (rsa_asset.asset_id,)
    assert rsa_asset.composite_with == (hash_asset.asset_id,)


def test_two_composites_sharing_a_signature_algorithm_merge_that_half() -> None:
    sha256_rsa = _asset("asset-1", "SHA256withRSA", occurrences=("e1",))
    sha512_rsa = _asset("asset-2", "SHA512withRSA", occurrences=("e2",))
    result = decompose_composites((sha256_rsa, sha512_rsa))

    rsa_asset = _by_name(result, "RSA")
    assert set(rsa_asset.occurrences) == {"e1", "e2"}
    sha256_asset = _by_name(result, "SHA-256")
    sha512_asset = _by_name(result, "SHA-512")
    assert set(rsa_asset.composite_with) == {sha256_asset.asset_id, sha512_asset.asset_id}
    assert sha256_asset.composite_with == (rsa_asset.asset_id,)
    assert sha512_asset.composite_with == (rsa_asset.asset_id,)


def test_processing_the_same_composite_twice_does_not_duplicate_the_link() -> None:
    composite = _asset("asset-1", "SHA256withRSA", occurrences=("e1",))
    result = decompose_composites((composite, composite))
    hash_asset = _by_name(result, "SHA-256")
    sig_asset = _by_name(result, "RSA")
    assert hash_asset.composite_with == (sig_asset.asset_id,)
    assert sig_asset.composite_with == (hash_asset.asset_id,)


def test_merge_recomputes_confidence_via_shared_corroboration_logic() -> None:
    independent_rsa = _asset(
        "asset-independent-rsa",
        "RSA",
        tiers=(SpecificAlgorithmTier.LIBRARY_DECLARED,),
        occurrences=("e0",),
        confidence=Confidence.LOW,
    )
    composite = _asset(
        "asset-1",
        "SHA256withRSA",
        tiers=(SpecificAlgorithmTier.CALL_SITE,),
        occurrences=("e1",),
        confidence=Confidence.HIGH,
    )
    result = decompose_composites((independent_rsa, composite))
    rsa_asset = _by_name(result, "RSA")
    # Two distinct tiers now corroborate "RSA" (LIBRARY_DECLARED + CALL_SITE);
    # confidence must be recomputed from that merged tier set, not just kept
    # from whichever asset happened to be inserted first.
    assert rsa_asset.confidence == score(SpecificAlgorithmTier.CALL_SITE, 1)
