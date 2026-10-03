"""The public quantum-risk classification API — a thin wrapper over
`crypto_registry.py`'s name -> classification table. Kept as its own module
(rather than folding `classify()` into the registry file) so `compiler.py`
has one small, stable surface to depend on regardless of how the
underlying table grows.
"""

from __future__ import annotations

from dataclasses import dataclass

from cbom_binary_scanner._internal.cbom.crypto_registry import lookup, oid_for
from cbom_binary_scanner._internal.cbom.verdicts import resolve
from cbom_binary_scanner._internal.evidence import CryptoParameters


@dataclass(frozen=True)
class QuantumRiskClassification:
    primitive: str | None
    algorithm_family: str | None
    classical_security_level: int | None
    nist_quantum_security_level: int | None
    oid: str | None
    migration_replacement: str | None
    harvest_now_decrypt_later: bool
    source: str | None  # None only for the unclassified case


_UNCLASSIFIED = QuantumRiskClassification(
    primitive=None,
    algorithm_family=None,
    classical_security_level=None,
    nist_quantum_security_level=None,
    oid=None,
    migration_replacement=None,
    harvest_now_decrypt_later=False,
    source=None,
)


def classify(
    algorithm_name: str, parameters: CryptoParameters | None = None
) -> QuantumRiskClassification:
    """Never raises, never invents a classification for a name
    `crypto_registry.py` doesn't recognize — returns an honest
    all-`None`/unclassified result instead. `parameters` is accepted for a
    future refinement (e.g. an explicit `key_size` narrowing a bare `"AES"`
    lookup) but isn't consulted yet — no producer sets `key_size` today
    (confirmed by a repo-wide grep before writing this), so there is
    nothing real to refine against yet; accepting the parameter now avoids
    an API-breaking signature change once one does."""
    del parameters  # not yet populated by any producer — see module docstring
    entry = lookup(algorithm_name) or resolve(algorithm_name)
    if entry is None:
        return _UNCLASSIFIED
    return QuantumRiskClassification(
        primitive=entry.primitive,
        algorithm_family=entry.algorithm_family,
        classical_security_level=entry.classical_security_level,
        nist_quantum_security_level=entry.nist_quantum_security_level,
        oid=oid_for(algorithm_name),
        migration_replacement=entry.migration_replacement,
        harvest_now_decrypt_later=entry.harvest_now_decrypt_later,
        source=entry.source,
    )
