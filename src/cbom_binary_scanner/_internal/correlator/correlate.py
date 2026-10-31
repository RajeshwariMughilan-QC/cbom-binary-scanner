"""Correlator entry point: `correlate(evidence, coverage, fingerprints)`.

Order:
1. `collapse_occurrences` (rules 5, 2): one asset per algorithm.
2. `decompose_composites` (rule 6): split composites, merging halves into
   existing assets.
3. `fold_components`: merge shared building blocks into their algorithms.
4. `link_native_delegations` (rule 4): on the final asset set.
5. `constrain_by_library_capability` (rule 1).
6. `contradict_disabled_algorithms` (rule 3).
"""

from __future__ import annotations

from cbom_binary_scanner._internal.composition.scanner import LibraryFingerprint
from cbom_binary_scanner._internal.correlator.collapse import collapse_occurrences
from cbom_binary_scanner._internal.correlator.components import fold_components
from cbom_binary_scanner._internal.correlator.constrain import constrain_by_library_capability
from cbom_binary_scanner._internal.correlator.contradict import contradict_disabled_algorithms
from cbom_binary_scanner._internal.correlator.decompose import decompose_composites
from cbom_binary_scanner._internal.correlator.link import link_native_delegations
from cbom_binary_scanner._internal.correlator.schema import CryptographicAsset
from cbom_binary_scanner._internal.evidence import CoverageRecord, EvidenceRecord


def correlate(
    evidence: tuple[EvidenceRecord, ...],
    coverage: tuple[CoverageRecord, ...],
    fingerprints: tuple[LibraryFingerprint, ...] = (),
    disabled_directives: tuple[str, ...] = (),
) -> tuple[CryptographicAsset, ...]:
    assets = collapse_occurrences(evidence)
    assets = decompose_composites(assets)
    assets = fold_components(assets)
    assets = link_native_delegations(evidence, coverage, assets)
    assets = constrain_by_library_capability(assets, fingerprints)
    assets = contradict_disabled_algorithms(assets, disabled_directives)
    return assets
