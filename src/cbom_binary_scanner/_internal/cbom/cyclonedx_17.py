"""CycloneDX 1.7 adapter, checked against `tests/fixtures/cyclonedx/bom-1.7.schema.json`.

Differences from 1.6:
- `curve` is replaced by `ellipticCurve`, and `algorithmFamily` is added.
- Both are strict enums (vendored in `cyclonedx_registry_data.py`). A curve name
  is converted to the enum's spelling (`P-256` -> `nist/P-256`); a curve or
  family with no enum entry goes to `cbom:curve` / `cbom:algorithm_family`,
  so the output still validates and nothing is lost.
"""

from __future__ import annotations

import json

from cbom_binary_scanner._internal.cbom import cyclonedx_common
from cbom_binary_scanner._internal.cbom.cyclonedx_registry_data import (
    ALGORITHM_FAMILIES,
    ELLIPTIC_CURVES,
)
from cbom_binary_scanner._internal.cbom.ir import CbomComponent, CbomDocument, CbomOccurrence

_SPEC_VERSION = "1.7"

# The enum spells every curve with its standards body (`nist/P-256`,
# `secg/secp256r1`); the scanner records the bare name (`P-256`, `secp256r1`).
# Bare names are unique across the enum, so the part after the `/` finds the
# entry. The aliases are names that differ from the enum's bare name.
_CURVE_BY_BARE_NAME: dict[str, str] = {
    curve.split("/", 1)[1].lower(): curve for curve in ELLIPTIC_CURVES
}
_CURVE_ALIASES: dict[str, str] = {
    "nistp256": "nist/P-256",
    "nistp384": "nist/P-384",
    "nistp521": "nist/P-521",
    "x25519": "other/Curve25519",  # X25519 is key agreement on Curve25519
    "x448": "other/Curve448",
}


def enum_curve(curve: str | None) -> str | None:
    """The 1.7 `ellipticCurve` value for a curve name, or None when the enum has none."""
    if curve is None:
        return None
    if curve in ELLIPTIC_CURVES:
        return curve
    key = curve.lower()
    return _CURVE_BY_BARE_NAME.get(key) or _CURVE_ALIASES.get(key)


def _algorithm_properties(component: CbomComponent) -> dict[str, object]:
    properties: dict[str, object] = {}
    if component.primitive is not None:
        properties["primitive"] = component.primitive
    if component.algorithm_family is not None and component.algorithm_family in ALGORITHM_FAMILIES:
        properties["algorithmFamily"] = component.algorithm_family
    if component.parameter_set_identifier is not None:
        properties["parameterSetIdentifier"] = component.parameter_set_identifier
    curve = enum_curve(component.curve)
    if curve is not None:
        properties["ellipticCurve"] = curve
    if component.mode is not None:
        properties["mode"] = component.mode
    if component.padding is not None:
        properties["padding"] = component.padding
    if component.crypto_functions:
        properties["cryptoFunctions"] = list(component.crypto_functions)
    if component.classical_security_level is not None:
        properties["classicalSecurityLevel"] = component.classical_security_level
    if component.nist_quantum_security_level is not None:
        properties["nistQuantumSecurityLevel"] = component.nist_quantum_security_level
    return properties


def _certificate_properties(component: CbomComponent) -> dict[str, object]:
    """1.7 `certificateProperties`, including `serialNumber` (new in 1.7).

    Signature/key algorithm, key size and self-signed still go to `cbom:` properties."""
    properties: dict[str, object] = {}
    if component.certificate_subject_name is not None:
        properties["subjectName"] = component.certificate_subject_name
    if component.certificate_issuer_name is not None:
        properties["issuerName"] = component.certificate_issuer_name
    if component.certificate_serial_number is not None:
        properties["serialNumber"] = component.certificate_serial_number
    if component.certificate_not_valid_before is not None:
        properties["notValidBefore"] = component.certificate_not_valid_before
    if component.certificate_not_valid_after is not None:
        properties["notValidAfter"] = component.certificate_not_valid_after
    return properties


def _related_crypto_material_properties(component: CbomComponent) -> dict[str, object]:
    properties: dict[str, object] = {}
    if component.related_material_type is not None:
        properties["type"] = component.related_material_type
    if component.related_material_size_bits is not None:
        properties["size"] = component.related_material_size_bits
    if component.related_material_format is not None:
        properties["format"] = component.related_material_format
    return properties


def _protocol_properties(component: CbomComponent) -> dict[str, object]:
    properties: dict[str, object] = {}
    if component.protocol_type is not None:
        properties["type"] = component.protocol_type
    if component.protocol_version is not None:
        properties["version"] = component.protocol_version
    if component.protocol_cipher_suites:
        properties["cipherSuites"] = [{"name": name} for name in component.protocol_cipher_suites]
    return properties


def _occurrence_additional_context(occurrence: CbomOccurrence) -> dict[str, object]:
    """Put `evidence_type` and `producer_module` into the occurrence's `additionalContext`.

    The schema forbids extra occurrence fields, and these show which occurrences
    were static vs. runtime-observed."""
    parts = []
    if occurrence.evidence_type is not None:
        parts.append(f"evidence_type={occurrence.evidence_type}")
    if occurrence.producer_module is not None:
        parts.append(f"producer_module={occurrence.producer_module}")
    # How it was found and what it shows about use, in the same `key=value`
    # form so a reader and a parser both get it. `address` and `section` are
    # here because `occurrences[]` has `offset` but no field for either.
    for key, value in (
        ("tier", occurrence.tier),
        ("method", occurrence.method),
        ("confidence", occurrence.confidence),
        ("usage", occurrence.usage),
        ("usage_basis", occurrence.usage_basis),
        ("section", occurrence.section),
        ("address", None if occurrence.address is None else hex(occurrence.address)),
        ("referenced_by", ",".join(occurrence.referenced_by) or None),
    ):
        if value is not None:
            # "; " separates the pairs, so it may not appear inside a value.
            parts.append(f"{key}={value.replace('; ', ', ')}")
    if not parts:
        return {}
    return {"additionalContext": "; ".join(parts)}


def _custom_properties(component: CbomComponent) -> list[dict[str, str]]:
    # Same "cbom:"-prefixed extension convention as the 1.6 adapter — kept
    # duplicated (not shared) since the two adapters must stay independently
    # editable per this package's own "thin, replaceable adapter" mandate.
    properties: list[dict[str, str]] = [{"name": "cbom:confidence", "value": component.confidence}]
    # A curve or family the enum has no entry for is kept here, not dropped.
    if component.curve is not None and enum_curve(component.curve) is None:
        properties.append({"name": "cbom:curve", "value": component.curve})
    if (
        component.algorithm_family is not None
        and component.algorithm_family not in ALGORITHM_FAMILIES
    ):
        properties.append({"name": "cbom:algorithm_family", "value": component.algorithm_family})
    if component.migration_replacement is not None:
        properties.append(
            {"name": "cbom:migration_replacement", "value": component.migration_replacement}
        )
    if component.harvest_now_decrypt_later:
        properties.append({"name": "cbom:harvest_now_decrypt_later", "value": "true"})
    if component.composite_with_refs:
        properties.append(
            {"name": "cbom:composite_with", "value": ",".join(component.composite_with_refs)}
        )
    if component.referenced_by:
        # Phase L3. `occurrences[].symbol` says where a constant *is*; this
        # says which functions *use* it, which is the actionable half for a
        # table. CycloneDX has no field for that relationship.
        properties.append(
            {"name": "cbom:referenced_by", "value": ",".join(component.referenced_by)}
        )
    # Whether the code is called or only linked, and why the confidence is
    # what it is -- the component-level answer; each occurrence carries its own.
    for name, value in (
        ("cbom:usage", component.usage),
        ("cbom:usage_basis", component.usage_basis),
        ("cbom:confidence_basis", component.confidence_basis),
    ):
        if value is not None:
            properties.append({"name": name, "value": value})
    # The optional Ghidra pass: the parameters in one line, then one property per call site (JSON).
    if component.parameter_summary:
        properties.append(
            {
                "name": "cbom:parameter_summary",
                "value": "; ".join(f"{k}={v}" for k, v in component.parameter_summary),
            }
        )
    if component.reached is not None:  # any call site reached from the entry points (0027)
        properties.append({"name": "cbom:reached", "value": component.reached})
    for site in component.call_sites:
        properties.append({"name": "cbom:call_site", "value": json.dumps(site, sort_keys=True)})
    if component.protocol_disabled_features:
        # Verified against the vendored schema, not assumed: `protocolProperties`
        # is `additionalProperties: false` and every field it has describes what
        # a protocol *supports*. There is no way to say an algorithm is switched
        # off, so it goes here — and it must be said, because "post-quantum key
        # exchange disabled" is the finding, not an absence of findings.
        properties.append(
            {
                "name": "cbom:protocol_disabled_features",
                "value": ",".join(component.protocol_disabled_features),
            }
        )
    if component.protocol_weaknesses:
        # The counterpart of the above: what the configuration enables that it should
        # not, each entry naming its source. No schema field exists for a finding about
        # a protocol, so it is a `cbom:` property.
        properties.append(
            {
                "name": "cbom:protocol_weaknesses",
                "value": ";".join(component.protocol_weaknesses),
            }
        )
    if component.certificate_signature_algorithm is not None:
        properties.append(
            {
                "name": "cbom:certificate_signature_algorithm",
                "value": component.certificate_signature_algorithm,
            }
        )
    if component.certificate_key_algorithm is not None:
        properties.append(
            {"name": "cbom:certificate_key_algorithm", "value": component.certificate_key_algorithm}
        )
    if component.certificate_key_size_bits is not None:
        properties.append(
            {
                "name": "cbom:certificate_key_size_bits",
                "value": str(component.certificate_key_size_bits),
            }
        )
    if component.certificate_self_signed is not None:
        properties.append(
            {
                "name": "cbom:certificate_self_signed",
                "value": str(component.certificate_self_signed),
            }
        )
    if component.certificate_purpose is not None:  # dossier 0032
        properties.append(
            {
                "name": "cbom:certificate_purpose",
                "value": component.certificate_purpose,
            }
        )
    return properties


def _component(component: CbomComponent) -> dict[str, object]:
    crypto_properties: dict[str, object] = {"assetType": component.asset_type}
    algorithm_properties = _algorithm_properties(component)
    if algorithm_properties:
        crypto_properties["algorithmProperties"] = algorithm_properties
    certificate_properties = _certificate_properties(component)
    if certificate_properties:
        crypto_properties["certificateProperties"] = certificate_properties
    related_material_properties = _related_crypto_material_properties(component)
    if related_material_properties:
        crypto_properties["relatedCryptoMaterialProperties"] = related_material_properties
    protocol_properties = _protocol_properties(component)
    if protocol_properties:
        crypto_properties["protocolProperties"] = protocol_properties
    if component.oid is not None:
        crypto_properties["oid"] = component.oid

    result: dict[str, object] = {
        "type": "cryptographic-asset",
        "bom-ref": component.bom_ref,
        "name": component.name,
        "cryptoProperties": crypto_properties,
    }
    if component.occurrences:
        result["evidence"] = {
            "occurrences": [
                {
                    "location": occurrence.location,
                    **({"line": occurrence.line} if occurrence.line is not None else {}),
                    **({"offset": occurrence.offset} if occurrence.offset is not None else {}),
                    **({"symbol": occurrence.symbol} if occurrence.symbol else {}),
                    **_occurrence_additional_context(occurrence),
                }
                for occurrence in component.occurrences
            ]
        }
    result["properties"] = _custom_properties(component)
    return result


def to_cyclonedx_1_7(doc: CbomDocument, *, serial_number: str, timestamp: str) -> dict[str, object]:
    """Render a CycloneDX 1.7 document.

    `serial_number` is a bare UUID (formatted as `urn:uuid:...`); `timestamp` is ISO-8601."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": _SPEC_VERSION,
        "serialNumber": f"urn:uuid:{serial_number}",
        "version": 1,
        "metadata": cyclonedx_common.metadata(doc, timestamp),
        "components": [
            *(_component(c) for c in doc.components),
            *cyclonedx_common.library_components(doc),
        ],
        "compositions": cyclonedx_common.compositions(doc),
    }
