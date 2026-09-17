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
from enum import Enum, IntEnum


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
class OidEntry:
    """One registered object identifier and the names it is published under.

    Sourced from OpenSSL's `objects.txt` (Apache-2.0), which is both the
    canonical OID/name table in practice and the naming vocabulary a large
    share of scanned binaries were compiled against — so a `short_name` here
    is frequently the literal string present in a binary's object table.
    """

    oid: str  # dotted decimal
    short_name: str | None
    long_name: str | None


@dataclass(frozen=True)
class AlgorithmVariant:
    """One naming pattern within a family, with the primitive it denotes —
    e.g. `AES[-(128|192|256)][-(GCM|CCM)]` -> `ae`. Patterns come from the
    CycloneDX Cryptography Registry, which publishes them precisely so that
    tools can normalise a recovered algorithm string without each inventing
    its own table."""

    pattern: str
    primitive: str | None


@dataclass(frozen=True)
class AlgorithmFamilyDef:
    """A registry algorithm family: its name, the documents that standardise
    it, and its naming variants. Richer than the bare family-name enum
    previously vendored into `cbom/cyclonedx_registry_data.py`, which could
    say *whether* a name was valid but nothing about what it meant."""

    family: str
    standards: tuple[tuple[str, str], ...]  # (name, url)
    variants: tuple[AlgorithmVariant, ...]

    @property
    def primitives(self) -> tuple[str, ...]:
        seen = {v.primitive for v in self.variants if v.primitive is not None}
        return tuple(sorted(seen))


@dataclass(frozen=True)
class TlsCodePoint:
    """A TLS cipher-suite or supported-group code point as IANA registers it.

    `recommended` is IANA's own column, not our judgement — it is the closest
    thing to an authoritative "should this still be in use" signal, and
    keeping it as recorded data rather than a derived verdict is the same
    discipline the rest of this package applies to evidence.
    """

    value: str  # "0x13,0x01" for suites; a decimal string for groups
    name: str
    recommended: bool
    reference: str


class CurveScanTier(Enum):
    """How far a standard curve's parameters are carried into scanning.

    Tiering exists because scan cost is linear in patterns and was measured,
    not guessed: `bytes.find` over a 10 MiB buffer costs ~1.06 ms per
    pattern, and the vendored curve database yields 157 unique prime-field
    curves. Materializing every parameter of every one of them would put
    ~4,000 patterns in the default path — a ~16x N3b regression — to detect
    curves that essentially no shipped software uses.

    So identity coverage and scanning coverage are deliberately different
    sizes: every curve is *named* (for OID matching and CBOM output), and a
    curated set is *scanned* by default. `EXTENDED` is not a lesser claim
    about the curve, only a statement about default cost.
    """

    PRIMARY = "primary"  # scanned by N3b by default — curves real software deploys
    EXTENDED = "extended"  # parameters carried; scanned only when explicitly requested
    # Parameters are not plain integers (extension/tower fields carry
    # polynomial coefficient vectors), so there is nothing for the
    # materializer to expand — the curve is still named and OID-matched.
    IDENTITY_ONLY = "identity_only"


@dataclass(frozen=True)
class StandardCurve:
    """One mathematically distinct standard curve, with every standard name
    that refers to it.

    Deduplicated by parameters rather than by name, because the same curve
    is published under several names by several bodies — P-256, secp256r1
    and prime256v1 are one curve with one parameter set and two OIDs, and
    treating them as three would triple the scan cost while reporting the
    same finding three times.
    """

    name: str  # canonical name, chosen deterministically (see scripts/generate_curves.py)
    aliases: tuple[str, ...]
    categories: tuple[str, ...]  # standardisation bodies that publish it
    oids: tuple[str, ...]
    form: str  # Weierstrass | Montgomery | TwistedEdwards | Edwards
    field_type: str  # Prime | Binary | Extension | Tower
    field_bits: int | None
    parameters: tuple[BigIntegerConstant, ...]
    scan_tier: CurveScanTier
    source: str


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
