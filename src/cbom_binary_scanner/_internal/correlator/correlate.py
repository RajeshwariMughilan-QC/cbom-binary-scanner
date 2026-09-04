"""The correlator's single entry point: `correlate(evidence, coverage,
fingerprints) -> tuple[CryptographicAsset, ...]`. Composes the four real,
buildable rules in the order that keeps them each correct:

1. `collapse_occurrences` (rules 5 + 2) first, so every distinct algorithm/
   family in the raw evidence list becomes exactly one asset before
   anything else touches it.
2. `decompose_composites` (rule 6) second, so a composite's hash/signature
   halves are split *after* collapsing and can still merge into any
   already-collapsed asset for that same component algorithm (e.g. an
   independently-found "RSA" asset absorbs `SHA256withRSA`'s RSA half
   rather than sitting alongside it as a duplicate — see `decompose.py`).
3. `link_native_delegations` (rule 4) next, once the final asset set (post-
   decomposition) is settled, so cross-module corroboration IDs land on the
   assets that actually persist in the output, not ones a later
   decomposition step would have replaced.
4. `constrain_by_library_capability` (rule 1) next — M5's library
   fingerprints can only meaningfully contradict a *settled* asset, not an
   intermediate composite half or a not-yet-collapsed occurrence.
5. `contradict_disabled_algorithms` (rule 3, narrow M4-grounded form) last —
   downgrades a settled asset whose name matches a real `java.security`
   disabled-algorithms directive found anywhere in this scan. See
   `contradict.py`'s own docstring and
   `docs/decisions/0008-artifact-config-scanner-scope.md` for why this is
   now buildable without N5.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.composition.scanner import LibraryFingerprint
from cbom_binary_scanner._internal.correlator.collapse import collapse_occurrences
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
    assets = link_native_delegations(evidence, coverage, assets)
    assets = constrain_by_library_capability(assets, fingerprints)
    assets = contradict_disabled_algorithms(assets, disabled_directives)
    return assets
