"""The correlator's one output type — `CryptographicAsset` — and nothing
else. Deliberately reuses `evidence.py`'s existing `Hypothesis`
(`AlgorithmFamily | SpecificAlgorithm`) rather than inventing a parallel
identity type: an asset's hypothesis is exactly the kind of claim a producer
module already makes, just now representing "this algorithm, found this
many times, this confidently" instead of one raw finding.
"""

from __future__ import annotations

from dataclasses import dataclass

from cbom_binary_scanner._internal.evidence import Confidence, Hypothesis, ProducerTier


@dataclass(frozen=True)
class CryptographicAsset:
    """One correlated cryptographic asset — the unit `_internal/correlator`
    produces and (eventually) M8's CycloneDX adapter consumes.

    `occurrences` holds the *source* `EvidenceRecord.evidence_id`s that were
    collapsed into this asset, never copies of the records themselves — the
    original records stay in `ScanResult.evidence` untouched, so nothing is
    hidden or lost by correlating; this is an additional view over the same
    data, not a replacement for it.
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

    def to_dict(self) -> dict[str, object]:
        return {
            "asset_id": self.asset_id,
            "hypothesis": self.hypothesis.to_dict(),
            "confidence": self.confidence.value,
            "producer_tiers": [tier.value for tier in self.producer_tiers],
            "occurrences": list(self.occurrences),
            "composite_with": list(self.composite_with),
            "corroborating_evidence_ids": list(self.corroborating_evidence_ids),
        }
