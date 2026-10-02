"""The CycloneDX 1.6 adapter — the only place in this package that knows a
real 1.6 field name. Verified against the actual official schema (`tests/
fixtures/cyclonedx/bom-1.6.schema.json`, downloaded from
`github.com/CycloneDX/specification`), not assumed: `cryptoProperties.
assetType` is `["algorithm", "certificate", "protocol",
"related-crypto-material"]`; `algorithmProperties.curve` is a free string in
1.6 (no `algorithmFamily` field exists at all here — that's a 1.7 addition,
see `cyclonedx_17.py`); `component.evidence.occurrences[]` is real and
unaffected by the 1.6->1.7 cryptography restructuring.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.cbom import cyclonedx_common
from cbom_binary_scanner._internal.cbom.ir import CbomComponent, CbomDocument, CbomOccurrence

_SPEC_VERSION = "1.6"


def _algorithm_properties(component: CbomComponent) -> dict[str, object]:
    properties: dict[str, object] = {}
    if component.primitive is not None:
        properties["primitive"] = component.primitive
    if component.parameter_set_identifier is not None:
        properties["parameterSetIdentifier"] = component.parameter_set_identifier
    if component.curve is not None:
        properties["curve"] = component.curve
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
    """1.6's `certificateProperties` has no `serialNumber` field at all
    (a real 1.6->1.7 schema addition, confirmed against the vendored 1.6
    schema directly, not assumed) — omitted here even when the IR carries
    one, never emitted invalid. `signature_algorithm`/`key_algorithm`/
    `key_size_bits`/`self_signed` have no dedicated schema field in either
    version (the schema's own `signatureAlgorithmRef` is a deprecated
    bom-ref, not a plain string) — carried as `cbom:`-prefixed custom
    properties instead, see `_custom_properties`."""
    properties: dict[str, object] = {}
    if component.certificate_subject_name is not None:
        properties["subjectName"] = component.certificate_subject_name
    if component.certificate_issuer_name is not None:
        properties["issuerName"] = component.certificate_issuer_name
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
    """`evidence_type`/`producer_module` (see `ir.py::CbomOccurrence`'s own
    docstring for why these matter — a merged asset must not lose the
    ability to tell which of its occurrences were static vs. dynamically
    observed) have no dedicated field in the real `occurrences[]` schema
    (`additionalProperties: false` forbids inventing one), but the schema
    does define a genuine free-text `additionalContext` field for exactly
    this kind of extra detail — used here instead of a non-compliant
    custom property."""
    parts = []
    if occurrence.evidence_type is not None:
        parts.append(f"evidence_type={occurrence.evidence_type}")
    if occurrence.producer_module is not None:
        parts.append(f"producer_module={occurrence.producer_module}")
    if not parts:
        return {}
    return {"additionalContext": "; ".join(parts)}


def _custom_properties(component: CbomComponent) -> list[dict[str, str]]:
    """Migration advice and composite-asset links have no dedicated
    CycloneDX field — `component.properties` (a documented name/value
    extension point, not `additionalProperties: false`-restricted the way
    `cryptoProperties` is) is the standard, schema-legal place for this,
    the same `"cbom:"`-prefixed custom-property convention real-world
    CycloneDX producers use for vendor-specific data. Also the home for
    M4's certificate fields the schema has no plain-string slot for
    (`serialNumber` in 1.6, `signatureAlgorithm`/`keyAlgorithm`/
    `keySizeBits`/`selfSigned` in both versions)."""
    properties: list[dict[str, str]] = [{"name": "cbom:confidence", "value": component.confidence}]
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
    if component.certificate_serial_number is not None:
        properties.append(
            {"name": "cbom:certificate_serial_number", "value": component.certificate_serial_number}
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
    custom_properties = _custom_properties(component)
    if custom_properties:
        result["properties"] = custom_properties
    return result


def to_cyclonedx_1_6(doc: CbomDocument, *, serial_number: str, timestamp: str) -> dict[str, object]:
    """`serial_number` is a bare UUID string (this function formats the
    required `urn:uuid:...` form itself); `timestamp` is ISO-8601."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": _SPEC_VERSION,
        "serialNumber": f"urn:uuid:{serial_number}",
        "version": 1,
        "metadata": cyclonedx_common.metadata(doc, timestamp),
        "components": [_component(c) for c in doc.components],
        "compositions": cyclonedx_common.compositions(doc),
    }
