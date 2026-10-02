"""The version-independent CBOM intermediate representation (architecture
doc §12: "keep [the internal data model] independent and put a thin,
replaceable adapter at the output boundary"). Nothing here knows a real
CycloneDX field name — that knowledge lives only in `cyclonedx_16.py`/
`cyclonedx_17.py`. `compiler.py` builds this from a `ScanResult`; those two
adapter modules read it.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CbomOccurrence:
    """One source location a component was found at — maps directly onto
    CycloneDX's real `component.evidence.occurrences[]` field (confirmed
    against the actual 1.6/1.7 schema before this was designed, not
    assumed): `location` (a rendered containment-chain path, e.g.
    `"app.jar!/BOOT-INF/lib/bcprov.jar!/AESEngine.class"`), `line`,
    `offset`, `symbol` (a function/method name).

    `evidence_type`/`producer_module` are carried through from the source
    `EvidenceRecord` (see `compiler.py::_to_occurrence`) so that when
    `collapse.py` merges multiple records with the same hypothesis into one
    `CbomComponent`, each individual occurrence still says how it was found
    (`"static"`/`"runtime-observed"`/`"ml-heuristic"`) and which module
    found it (`"M2"`/`"M3"`/`"M4"`/...) — collapsing assets must never mean
    losing the ability to tell a consumer which findings were static vs.
    dynamically observed. CycloneDX's real `occurrences[]` schema
    (`additionalProperties: false`) has no dedicated field for either, so
    the CycloneDX 1.6/1.7 adapters (`cyclonedx_16.py`/`cyclonedx_17.py`)
    pack both into the schema's genuine free-text `additionalContext`
    field rather than inventing a non-compliant property — the internal
    JSON view (`to_dict()` here) exposes them as normal typed fields."""

    location: str
    line: int | None = None
    offset: int | None = None
    symbol: str | None = None
    # Phase L1. CycloneDX's occurrences[] has no field for either, so they
    # are folded into `location` by the adapters and carried whole here --
    # the internal document exists to hold evidence the published shapes
    # cannot express.
    section: str | None = None
    member: str | None = None
    evidence_type: str | None = None
    producer_module: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "location": self.location,
            "line": self.line,
            "offset": self.offset,
            "symbol": self.symbol,
            "section": self.section,
            "member": self.member,
            "evidence_type": self.evidence_type,
            "producer_module": self.producer_module,
        }


@dataclass(frozen=True)
class CbomComponent:
    """One cryptographic asset, ready for either CycloneDX adapter or the
    internal JSON view. `asset_type` is `"algorithm"` / `"certificate"` /
    `"related-crypto-material"` / `"protocol"` (M4 populates the latter
    three, see `compiler.py`) — kept as a field, not a constant, matching
    ADR 0006's own forward-looking design (a future M4-backed certificate/
    protocol asset needs no IR redesign, just a new value here plus adapter
    handling, which is exactly what M4 adds).

    The `certificate_*`/`related_material_*`/`protocol_*` fields are only
    ever populated together as a group, mutually exclusive with the
    `primitive`/`algorithm_family`/`curve`/... algorithm-specific group above
    them and with each other — which group is populated is determined by
    `asset_type`, not enforced at the type level (a single flat dataclass,
    matching this file's existing style, rather than a tagged union that
    would ripple through every adapter's field access)."""

    bom_ref: str
    name: str
    asset_type: str
    primitive: str | None
    parameter_set_identifier: str | None
    algorithm_family: str | None
    curve: str | None
    mode: str | None
    padding: str | None
    crypto_functions: tuple[str, ...]
    classical_security_level: int | None
    nist_quantum_security_level: int | None
    oid: str | None
    confidence: str
    occurrences: tuple[CbomOccurrence, ...]
    migration_replacement: str | None
    harvest_now_decrypt_later: bool
    composite_with_refs: tuple[str, ...] = ()
    # M4: populated when asset_type == "certificate".
    certificate_subject_name: str | None = None
    certificate_issuer_name: str | None = None
    certificate_serial_number: str | None = None
    certificate_not_valid_before: str | None = None
    certificate_not_valid_after: str | None = None
    certificate_signature_algorithm: str | None = None
    certificate_key_algorithm: str | None = None
    certificate_key_size_bits: int | None = None
    certificate_self_signed: bool | None = None
    # M4: populated when asset_type == "related-crypto-material".
    related_material_type: str | None = None
    related_material_size_bits: int | None = None
    related_material_format: str | None = None
    # M4: populated when asset_type == "protocol".
    protocol_type: str | None = None
    protocol_version: str | None = None
    protocol_cipher_suites: tuple[str, ...] = ()
    # Algorithms the configuration disables. No CycloneDX field describes a
    # protocol's *absent* capabilities, so the adapters emit these as a
    # `cbom:` property (see ProtocolConfig.disabled_features).
    protocol_disabled_features: tuple[str, ...] = ()
    # What is wrong with what the configuration enables (ProtocolConfig.weaknesses),
    # emitted as a `cbom:` property for the same reason.
    protocol_weaknesses: tuple[str, ...] = ()
    # Phase L3: functions that reference this asset's constants, unioned over
    # its occurrences. CycloneDX's `occurrences[].symbol` holds one name and
    # means "the symbol this was found in"; a constant table is found *in*
    # itself and *used by* something else, and there is no field for the
    # second relationship — so it travels as a `cbom:` property.
    referenced_by: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "bom_ref": self.bom_ref,
            "name": self.name,
            "asset_type": self.asset_type,
            "primitive": self.primitive,
            "parameter_set_identifier": self.parameter_set_identifier,
            "algorithm_family": self.algorithm_family,
            "curve": self.curve,
            "mode": self.mode,
            "padding": self.padding,
            "crypto_functions": list(self.crypto_functions),
            "classical_security_level": self.classical_security_level,
            "nist_quantum_security_level": self.nist_quantum_security_level,
            "oid": self.oid,
            "confidence": self.confidence,
            "occurrences": [o.to_dict() for o in self.occurrences],
            "migration_replacement": self.migration_replacement,
            "harvest_now_decrypt_later": self.harvest_now_decrypt_later,
            "composite_with_refs": list(self.composite_with_refs),
            "certificate_subject_name": self.certificate_subject_name,
            "certificate_issuer_name": self.certificate_issuer_name,
            "certificate_serial_number": self.certificate_serial_number,
            "certificate_not_valid_before": self.certificate_not_valid_before,
            "certificate_not_valid_after": self.certificate_not_valid_after,
            "certificate_signature_algorithm": self.certificate_signature_algorithm,
            "certificate_key_algorithm": self.certificate_key_algorithm,
            "certificate_key_size_bits": self.certificate_key_size_bits,
            "certificate_self_signed": self.certificate_self_signed,
            "related_material_type": self.related_material_type,
            "related_material_size_bits": self.related_material_size_bits,
            "related_material_format": self.related_material_format,
            "protocol_type": self.protocol_type,
            "protocol_version": self.protocol_version,
            "protocol_cipher_suites": list(self.protocol_cipher_suites),
            "protocol_disabled_features": list(self.protocol_disabled_features),
            "protocol_weaknesses": list(self.protocol_weaknesses),
            "referenced_by": list(self.referenced_by),
        }


@dataclass(frozen=True)
class CbomCoverage:
    """One coverage flag as the CBOM reports it. `detail` names files by
    containment path, never by a local extraction path."""

    flag: str
    detail: str | None
    gap: bool


@dataclass(frozen=True)
class CbomDocument:
    components: tuple[CbomComponent, ...]
    subject_name: str | None = None
    """The scanned artifact's file name — `metadata.component`."""

    coverage: tuple[CbomCoverage, ...] = ()
    aggregate: str = "unknown"
    """CycloneDX `compositions[].aggregate` for the inventory as a whole:
    "incomplete" when any coverage gap fired, otherwise "unknown" — a static
    scan can find what is there, never prove nothing else is."""

    def to_dict(self) -> dict[str, object]:
        return {
            "components": [c.to_dict() for c in self.components],
            "subject_name": self.subject_name,
            "coverage": [{"flag": c.flag, "detail": c.detail, "gap": c.gap} for c in self.coverage],
            "aggregate": self.aggregate,
        }
