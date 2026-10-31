"""Rule 1: constrain by library version (M5; ADR 0005, ADR 0007).

Applied to the whole scan, not per containment chain, like the other rules:
assets are already whole-artifact aggregates. Revisit if an artifact ever
bundles two versions of the same PQC library.
"""

from __future__ import annotations

from dataclasses import replace

from cbom_binary_scanner._internal.composition.capabilities import capabilities_for
from cbom_binary_scanner._internal.composition.scanner import LibraryFingerprint
from cbom_binary_scanner._internal.confidence import downgrade
from cbom_binary_scanner._internal.correlator.schema import CryptographicAsset
from cbom_binary_scanner._internal.evidence import SpecificAlgorithm

# The PQC families capabilities.py's cutover table models today (see
# library_profiles.py: OpenSSL 3.5.0 and wolfSSL 5.7.4/5.8.0 are the only
# real, hand-citable version-gated cutovers this phase ships). x1/profiles.py
# names its own specific parameter sets with lower-case hyphenated
# registry_ref spellings (`"ml-kem-768"`, `"ml-dsa-65"`) distinct from the
# capability table's family-level names (`"ML-KEM"`, `"ML-DSA"`,
# `"SLH-DSA"`) — this maps either spelling to the family bucket the
# capability table actually uses, so a specific-variant asset (e.g.
# "ml-kem-768") is still checked against the family-level capability fact.
_PQC_FAMILY_PREFIXES: tuple[str, ...] = ("ML-KEM", "ML-DSA", "SLH-DSA")


def _pqc_family(algorithm_name: str) -> str | None:
    upper = algorithm_name.upper()
    for family in _PQC_FAMILY_PREFIXES:
        if upper.startswith(family):
            return family
    return None


def constrain_by_library_capability(
    assets: tuple[CryptographicAsset, ...],
    fingerprints: tuple[LibraryFingerprint, ...],
) -> tuple[CryptographicAsset, ...]:
    """Downgrade PQC assets (ML-KEM, ML-DSA, SLH-DSA) that a fingerprinted library predates.

    Downgrades by one step; never removes. Unresolved or missing fingerprints
    change nothing."""
    resolved_fingerprints = [fp for fp in fingerprints if fp.version is not None]
    if not resolved_fingerprints:
        return assets

    contradicted: list[CryptographicAsset] = []
    for asset in assets:
        if not isinstance(asset.hypothesis, SpecificAlgorithm):
            contradicted.append(asset)
            continue
        family = _pqc_family(asset.hypothesis.name)
        if family is None:
            contradicted.append(asset)
            continue

        is_contradicted = False
        for fingerprint in resolved_fingerprints:
            capabilities = capabilities_for(fingerprint.name, fingerprint.version)
            if capabilities.resolved and family not in capabilities.algorithms_present:
                is_contradicted = True
                break

        if is_contradicted:
            contradicted.append(replace(asset, confidence=downgrade(asset.confidence)))
        else:
            contradicted.append(asset)

    return tuple(contradicted)
