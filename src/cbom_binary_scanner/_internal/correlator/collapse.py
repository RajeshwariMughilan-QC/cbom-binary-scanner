"""Rules 5 (collapse occurrences) and 2 (escalate on corroboration), in one pass.

Records are grouped per `ScanResult` by `asset_key`: hypothesis type, name,
key size, curve and mode.
- Different key sizes or modes stay separate (RSA-1024 is not RSA-4096).
- Grouping on hypothesis type keeps an `AlgorithmFamily` and a
  `SpecificAlgorithm` with the same name apart (rule 7).

Confidence uses `confidence.py`'s `score`/`escalate` with the number of
agreeing producer tiers. Its invariants (e.g. `LIBRARY_DECLARED` never
escalates) live there.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace

from cbom_binary_scanner._internal.cbom.crypto_registry import name_key
from cbom_binary_scanner._internal.confidence import escalate, score
from cbom_binary_scanner._internal.correlator.schema import CryptographicAsset
from cbom_binary_scanner._internal.evidence import (
    COMPILED_IN_TABLE,
    NAME_ONLY_SYMBOL,
    SHARED_INITIAL_VALUE,
    AlgorithmFamily,
    Confidence,
    EvidenceRecord,
    Hypothesis,
    ProducerTier,
    SpecificAlgorithm,
    hypothesis_name,
)


def confidence_from_tiers(tiers: Iterable[ProducerTier]) -> Confidence:
    """Confidence from a set of producer tiers. Shared by collapse and decompose."""
    distinct_tiers = set(tiers)
    corroboration_count = len(distinct_tiers) - 1  # 0 if every source shares one tier
    best = Confidence.NONE
    for tier in distinct_tiers:
        best = escalate(best, score(tier, corroboration_count))
    return best


def merge_assets(existing: CryptographicAsset, incoming: CryptographicAsset) -> CryptographicAsset:
    """Add `incoming`'s evidence to `existing`, which keeps its `asset_id`. Used by every rule."""
    merged_tiers = tuple(
        sorted(set(existing.producer_tiers) | set(incoming.producer_tiers), key=lambda t: t.value)
    )
    merged_occurrences = tuple(
        dict.fromkeys((*existing.occurrences, *incoming.occurrences))
    )  # de-duplicate, preserve first-seen order
    merged_composite_with = tuple(
        dict.fromkeys((*existing.composite_with, *incoming.composite_with))
    )
    return replace(
        existing,
        confidence=confidence_from_tiers(merged_tiers),
        producer_tiers=merged_tiers,
        occurrences=merged_occurrences,
        composite_with=merged_composite_with,
    )


def _next_id(counter: list[int]) -> str:
    counter[0] += 1
    return f"asset-{counter[0]}"


AssetKey = tuple[type, str, int | None, str | None, str | None]


def asset_key(
    hypothesis: Hypothesis, key_size: int | None, curve: str | None, mode: str | None
) -> AssetKey:
    """Grouping key: hypothesis type, name and stated parameters.

    Algorithm names are compared by `crypto_registry.name_key`, so `sha-512/224`
    and `sha-512-224` are one asset. Other hypotheses (e.g. certificate subjects)
    compare exactly.
    """
    name = hypothesis_name(hypothesis)
    if isinstance(hypothesis, SpecificAlgorithm | AlgorithmFamily):
        name = name_key(name)
    return (type(hypothesis), name, key_size, curve, None if mode is None else mode.lower())


def collapse_occurrences(evidence: tuple[EvidenceRecord, ...]) -> tuple[CryptographicAsset, ...]:
    """One `CryptographicAsset` per distinct `asset_key`, in first-seen order (rule 5)."""
    groups: dict[AssetKey, list[EvidenceRecord]] = {}
    order: list[AssetKey] = []
    for record in evidence:
        if record.finding_type in (COMPILED_IN_TABLE, NAME_ONLY_SYMBOL, SHARED_INITIAL_VALUE):
            continue  # kept in `evidence` for audit; a table entry or a bare name is not a finding
        key = asset_key(
            record.hypothesis,
            record.parameters.key_size,
            record.parameters.curve,
            record.parameters.mode,
        )
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(record)

    id_counter = [0]
    assets: list[CryptographicAsset] = []
    for key in order:
        records = groups[key]
        distinct_tiers: tuple[ProducerTier, ...] = tuple(
            sorted({r.producer_tier for r in records}, key=lambda t: t.value)
        )
        assets.append(
            CryptographicAsset(
                asset_id=_next_id(id_counter),
                hypothesis=records[0].hypothesis,
                confidence=confidence_from_tiers(r.producer_tier for r in records),
                producer_tiers=distinct_tiers,
                occurrences=tuple(r.evidence_id for r in records),
                key_size=key[2],
                curve=key[3],
                mode=key[4],
            )
        )
    return tuple(assets)
