"""Version-independent CBOM intermediate representation.

Knows no CycloneDX field names. Built by `compiler.py`, read by
`cyclonedx_16.py` and `cyclonedx_17.py`.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CbomOccurrence:
    """One place a component was found; maps to CycloneDX `evidence.occurrences[]`.

    - `location`: containment path, e.g. `app.jar!/BOOT-INF/lib/bcprov.jar!/AESEngine.class`.
    - `line`, `offset`, `symbol`: position and function/method name.
    - `evidence_type`, `producer_module`: how and by which module it was found, so a
      merged component still shows static vs. runtime findings. The CycloneDX
      adapters write these to `additionalContext`."""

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
    # How this occurrence was found and what it says about use -- the "why"
    # a reviewer needs to accept or reject it. No CycloneDX field holds any of
    # these (`identity.methods[]` would, but demands a numeric confidence this
    # scanner does not invent), so the adapters fold them into
    # `additionalContext` alongside `evidence_type`/`producer_module`.
    address: int | None = None
    tier: str | None = None
    method: str | None = None
    confidence: str | None = None
    usage: str | None = None
    usage_basis: str | None = None
    referenced_by: tuple[str, ...] = ()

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
            "address": self.address,
            "tier": self.tier,
            "method": self.method,
            "confidence": self.confidence,
            "usage": self.usage,
            "usage_basis": self.usage_basis,
            "referenced_by": list(self.referenced_by),
        }


@dataclass(frozen=True)
class CbomComponent:
    """One cryptographic asset, ready for a CycloneDX adapter or internal JSON.

    `asset_type` is `algorithm`, `certificate`, `related-crypto-material` or `protocol`.
    It decides which field group is filled: algorithm fields, `certificate_*`,
    `related_material_*` or `protocol_*`. The groups are mutually exclusive."""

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
    certificate_purpose: str | None = None  # dossier 0032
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
    # The strongest `usage` across the occurrences, with the occurrence's own
    # basis, and the rule that produced `confidence` -- so the component says
    # on its face whether the code is called or only linked, and why it is
    # rated what it is.
    usage: str | None = None
    usage_basis: str | None = None
    confidence_basis: str | None = None
    # The optional Ghidra pass (`--ghidra`): this asset's call sites -- one per crypto call, with
    # its API, caller, address and parameters (cbom/parameters.py) -- and each parameter field
    # once across them (`key_size`: `4096 bits`). Empty when the pass did not run or found none.
    call_sites: tuple[dict[str, object], ...] = ()
    parameter_summary: tuple[tuple[str, str], ...] = ()
    # Whether any call site is reached from the entry points: yes / no / unknown (dossier 0027);
    # None without call sites. `usage` keeps its meaning: `called` = a call appears in the code.
    reached: str | None = None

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
            "certificate_purpose": self.certificate_purpose,
            "related_material_type": self.related_material_type,
            "related_material_size_bits": self.related_material_size_bits,
            "related_material_format": self.related_material_format,
            "protocol_type": self.protocol_type,
            "protocol_version": self.protocol_version,
            "protocol_cipher_suites": list(self.protocol_cipher_suites),
            "protocol_disabled_features": list(self.protocol_disabled_features),
            "protocol_weaknesses": list(self.protocol_weaknesses),
            "referenced_by": list(self.referenced_by),
            "usage": self.usage,
            "usage_basis": self.usage_basis,
            "confidence_basis": self.confidence_basis,
            "parameter_summary": dict(self.parameter_summary),
            "call_sites": list(self.call_sites),
            "reached": self.reached,
        }


@dataclass(frozen=True)
class CbomCoverage:
    """One coverage flag in the CBOM. `detail` uses containment paths, not local paths."""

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

    libraries: tuple[dict[str, object], ...] = ()
    """Identified libraries (`result.library_dict`): CycloneDX `library` components."""

    # The Ghidra pass (`--ghidra`), when it ran: one run record per binary (status, time, Go
    # release), the call sites no component matches (a TLS config, a curve by name), and the
    # crypto calls no rule interprets -- each with its raw arguments.
    parameter_runs: tuple[dict[str, object], ...] = ()
    unmatched_call_sites: tuple[dict[str, object], ...] = ()
    unclassified_crypto_calls: tuple[dict[str, object], ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "components": [c.to_dict() for c in self.components],
            "subject_name": self.subject_name,
            "coverage": [{"flag": c.flag, "detail": c.detail, "gap": c.gap} for c in self.coverage],
            "aggregate": self.aggregate,
            "libraries": list(self.libraries),
            "parameter_runs": list(self.parameter_runs),
            "unmatched_call_sites": list(self.unmatched_call_sites),
            "unclassified_crypto_calls": list(self.unclassified_crypto_calls),
        }
