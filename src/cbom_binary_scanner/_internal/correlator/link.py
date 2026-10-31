"""Rule 4: link JVM native methods to the native library they load (architecture doc §11).

`pipeline.py` matches `System.loadLibrary` to a sibling `.so`/`.dll` and
records `NATIVE_DELEGATION_RESOLVED` with detail `"<class> -> <path>"`.
This module connects the two sides through
`CryptographicAsset.corroborating_evidence_ids`.
"""

from __future__ import annotations

from dataclasses import replace

from cbom_binary_scanner._internal.correlator.schema import CryptographicAsset
from cbom_binary_scanner._internal.evidence import CoverageFlag, CoverageRecord, EvidenceRecord
from cbom_binary_scanner._internal.ingest.containment import ContainmentChain

_DELEGATION_DETAIL_SEPARATOR = " -> "


def _parse_resolved_delegations(coverage: tuple[CoverageRecord, ...]) -> list[tuple[str, str]]:
    """`(class_name, containment_path)` pairs from `NATIVE_DELEGATION_RESOLVED` details.

    Unparseable details are skipped."""
    pairs: list[tuple[str, str]] = []
    for record in coverage:
        if record.flag is not CoverageFlag.NATIVE_DELEGATION_RESOLVED or not record.detail:
            continue
        if _DELEGATION_DETAIL_SEPARATOR not in record.detail:
            continue
        class_name, containment_path = record.detail.split(_DELEGATION_DETAIL_SEPARATOR, 1)
        pairs.append((class_name, containment_path))
    return pairs


def link_native_delegations(
    evidence: tuple[EvidenceRecord, ...],
    coverage: tuple[CoverageRecord, ...],
    assets: tuple[CryptographicAsset, ...],
) -> tuple[CryptographicAsset, ...]:
    delegations = _parse_resolved_delegations(coverage)
    if not delegations:
        return assets

    # evidence_id -> set of *other* evidence_ids it should be linked to,
    # built once from every resolved delegation before touching any asset.
    link_map: dict[str, set[str]] = {}
    for class_name, containment_path in delegations:
        jvm_ids = {r.evidence_id for r in evidence if r.location.file == class_name}
        native_ids = {
            r.evidence_id
            for r in evidence
            if ContainmentChain(r.containment_chain).render() == containment_path
        }
        if not jvm_ids or not native_ids:
            continue  # one side produced no evidence — nothing to link
        for jvm_id in jvm_ids:
            link_map.setdefault(jvm_id, set()).update(native_ids)
        for native_id in native_ids:
            link_map.setdefault(native_id, set()).update(jvm_ids)

    if not link_map:
        return assets

    linked: list[CryptographicAsset] = []
    for asset in assets:
        extra: set[str] = set()
        for occurrence_id in asset.occurrences:
            extra.update(link_map.get(occurrence_id, ()))
        extra -= set(asset.occurrences)  # never link an asset to its own occurrences
        if not extra:
            linked.append(asset)
            continue
        merged = tuple(dict.fromkeys((*asset.corroborating_evidence_ids, *sorted(extra))))
        linked.append(replace(asset, corroborating_evidence_ids=merged))
    return tuple(linked)
