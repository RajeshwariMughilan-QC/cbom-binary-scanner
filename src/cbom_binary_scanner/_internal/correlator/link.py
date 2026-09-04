"""Rule 4 ("resolve cross-module references") — the JVM-native bridge, and
"unique to our design" per the architecture doc (§11). `pipeline.py` already
matches a JVM class's `System.loadLibrary` call against a sibling `.so`/
`.dll` in the same containment unit and scans that sibling through the
ordinary NATIVE routing path (`CoverageFlag.NATIVE_DELEGATION_RESOLVED` —
`detail` is `"<delegating class> -> <matched sibling containment path>"`).
What's missing until this module is the actual *link*: today the JVM-side
finding ("this class declares a native method") and the M3 evidence found
in that specific matched file sit in the evidence list as two unrelated
records. This module finds both sides by that detail string and connects
them via `CryptographicAsset.corroborating_evidence_ids` — a real,
cross-module corroboration, not just "the file happened to get scanned."
"""

from __future__ import annotations

from dataclasses import replace

from cbom_binary_scanner._internal.correlator.schema import CryptographicAsset
from cbom_binary_scanner._internal.evidence import CoverageFlag, CoverageRecord, EvidenceRecord
from cbom_binary_scanner._internal.ingest.containment import ContainmentChain

_DELEGATION_DETAIL_SEPARATOR = " -> "


def _parse_resolved_delegations(coverage: tuple[CoverageRecord, ...]) -> list[tuple[str, str]]:
    """Every `(delegating_class_name, matched_containment_path)` pair
    encoded in a `NATIVE_DELEGATION_RESOLVED` record's `detail` — silently
    skips a record whose `detail` doesn't parse (malformed input is never a
    crash), since a missed link degrades to "not corroborated," not wrong."""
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
