"""`CryptographicAsset`, the correlator's output type.

Reuses `evidence.py`'s `Hypothesis` rather than a new identity type.
"""

from __future__ import annotations

from dataclasses import dataclass

from cbom_binary_scanner._internal.evidence import Confidence, Hypothesis, ProducerTier


@dataclass(frozen=True)
class CryptographicAsset:
    """One correlated cryptographic asset.

    `occurrences` holds the ids of the source `EvidenceRecord`s; the records stay
    unchanged in `ScanResult.evidence`.
    """

    asset_id: str
    hypothesis: Hypothesis
    confidence: Confidence
    producer_tiers: tuple[ProducerTier, ...]  # every distinct tier that contributed
    occurrences: tuple[str, ...]  # EvidenceRecord.evidence_id values, collapsed into this asset
    composite_with: tuple[str, ...] = ()  # other CryptographicAsset.asset_id values this
    # asset was decomposed alongside (e.g. the RSA half references the SHA-256 half's
    # asset_id, and vice versa) — empty for a non-composite algorithm.
    corroborating_evidence_ids: tuple[str, ...] = ()  # cross-module links (rule 4) —
    # EvidenceRecord.evidence_id values from a *different* producer module's finding this
    # asset was tied to (e.g. the M3 native evidence a resolved M2 native-delegation task
    # points at), distinct from `occurrences` (which are this asset's *own* hypothesis's
    # supporting records).
    # The parameter set the evidence stated, when it stated one. RSA-1024 and RSA-4096 are
    # different assets: without these the correlator would collapse them into "RSA". So
    # are AES-GCM and AES-CBC — CycloneDX names each mode as its own registry entry.
    key_size: int | None = None
    curve: str | None = None
    mode: str | None = None

    def to_dict(self) -> dict[str, object]:
        parameters: dict[str, object] = {}
        if self.key_size is not None:
            parameters["key_size"] = self.key_size
        if self.curve is not None:
            parameters["curve"] = self.curve
        if self.mode is not None:
            parameters["mode"] = self.mode
        return {
            **parameters,
            "asset_id": self.asset_id,
            "hypothesis": self.hypothesis.to_dict(),
            "confidence": self.confidence.value,
            "producer_tiers": [tier.value for tier in self.producer_tiers],
            "occurrences": list(self.occurrences),
            "composite_with": list(self.composite_with),
            "corroborating_evidence_ids": list(self.corroborating_evidence_ids),
        }
