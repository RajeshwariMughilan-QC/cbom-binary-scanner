"""Rule 1 ("constrain by library version") — the first correlation rule
this project can build for real, now that M5 (`_internal/composition/`)
exists and produces a real, version-scoped claim about what a fingerprinted
library actually implements. See
docs/decisions/0007-composition-fingerprinting-scope.md for why this was
blocked until now (ADR 0005 deferred it for exactly this reason) and
docs/decisions/0005-correlator-scope.md for the original deferral.

**Scope note on "same containment chain".** The architecture doc's own
phrasing for this rule talks about constraining a finding against the
library found "in the same containment chain". `CryptographicAsset`,
though, is already a whole-artifact aggregate by construction (see
`collapse.py`: assets are grouped by `(hypothesis type, hypothesis name)`
across *every* occurrence in the scan, not per file) — there is no
per-containment-chain view of an asset anywhere else in the correlator
either (`link.py`'s rule 4 is the one exception, and it works by re-parsing
raw `CoverageRecord.detail` strings for exactly that reason). Threading
containment scoping through `constrain_by_library_capability`'s signature
would be new plumbing inconsistent with how every other rule in this
package already operates, for a distinction this project's real fixtures
don't yet exercise (a single artifact bundling two *different* versions of
the *same* PQC-family library, one below and one above a cutover). This
rule therefore applies whole-scan, matching the rest of the correlator:
"a fingerprinted library was found somewhere in this artifact that
contradicts this asset" is the same granularity `link.py`'s absence-of-a-
match already tolerates elsewhere. Revisit if/when a real multi-version
bundling case is found.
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
    """For each asset whose hypothesis names a PQC-family algorithm
    (`ML-KEM`/`ML-DSA`/`SLH-DSA`, in either x1's specific-variant spelling
    or the capability table's family spelling): if any resolved fingerprint
    in this scan proves the library predates that algorithm, downgrade the
    asset's confidence by one step (`confidence.py`'s `downgrade`) — never
    remove it outright, and never touch it when every fingerprint is
    unresolved or simply absent ("no evidence of absence is not evidence of
    absence")."""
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
