"""The Detection Profile schema (architecture doc §13).

A profile references a canonical algorithm identity (``registry_ref`` —
eventually a CycloneDX Cryptography Registry ID; the registry itself isn't
vendored yet, see docs/x1-knowledge-base.md) and adds the one thing that
registry doesn't publish: what this algorithm looks like in a compiled
binary. Two kinds of constants a profile can carry:

- ``BigIntegerConstant`` — a named arbitrary-precision integer (a field
  prime, a small curve coefficient, a modulus) that the materializer
  (Phase 4's other half, ``materializer.py``) expands into every storage
  layout a real implementation might use.
- ``FixedByteMarker`` — a constant that's a fixed byte sequence by
  definition, not a mathematical value with multiple representations (e.g.
  the PKCS#1 v1.5 DigestInfo prefix, or a DER-encoded OID) — there's nothing
  to materialize, so it's stored and matched as-is.

Every constant in every shipped profile must cite its source in
``sources`` — see docs/x1-knowledge-base.md's "how to add a profile"
section for the standard this is held to.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum


class QuantumRisk(IntEnum):
    """NIST quantum security levels, per architecture doc §12's table.
    Deliberately an int (not a bare descriptive enum) so "worse than"
    comparisons in the correlator/output phases are just `<`."""

    BROKEN = 0  # RSA, DH, DSA, ECDSA, ECDH, X25519, Ed25519 — Shor's algorithm
    WEAKENED_LOW = 1
    WEAKENED = 2
    RESISTANT = 4
    RESISTANT_HIGH = 5


@dataclass(frozen=True)
class BigIntegerConstant:
    name: str
    value: int
    is_modulus: bool = False  # True for a field prime — needed for Montgomery-form variants


@dataclass(frozen=True)
class FixedByteMarker:
    name: str
    value: bytes


@dataclass(frozen=True)
class DetectionProfile:
    registry_ref: str
    family: str
    quantum_risk: QuantumRisk
    symbols: tuple[str, ...]
    oids: tuple[str, ...]
    big_integer_constants: tuple[BigIntegerConstant, ...]
    fixed_byte_markers: tuple[FixedByteMarker, ...]
    sources: tuple[str, ...]
