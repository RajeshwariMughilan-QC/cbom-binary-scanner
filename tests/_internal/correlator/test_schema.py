from __future__ import annotations

from cbom_binary_scanner._internal.correlator.schema import CryptographicAsset
from cbom_binary_scanner._internal.evidence import (
    Confidence,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
)


def test_to_dict_produces_a_plain_json_safe_shape() -> None:
    asset = CryptographicAsset(
        asset_id="asset-1",
        hypothesis=SpecificAlgorithm(name="AES"),
        confidence=Confidence.HIGH,
        producer_tiers=(SpecificAlgorithmTier.CALL_SITE,),
        occurrences=("e1", "e2"),
        composite_with=("asset-2",),
        corroborating_evidence_ids=("e3",),
    )
    assert asset.to_dict() == {
        "asset_id": "asset-1",
        "hypothesis": {"kind": "algorithm", "name": "AES", "registry_ref": None},
        "confidence": "high",
        "producer_tiers": ["call_site"],
        "occurrences": ["e1", "e2"],
        "composite_with": ["asset-2"],
        "corroborating_evidence_ids": ["e3"],
    }
