"""CycloneDX 1.6 adapter tests; every document is validated against the vendored schema."""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path

import cbom_binary_scanner
from cbom_binary_scanner._internal.cbom.compiler import build_cbom_ir
from cbom_binary_scanner._internal.cbom.cyclonedx_16 import to_cyclonedx_1_6
from cbom_binary_scanner._internal.cbom.ir import CbomComponent, CbomDocument

from ._schema_validation import assert_valid_cyclonedx

_LOGGER = logging.getLogger("cbom_binary_scanner.tests")
_MANAGED_FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "managed"
_SERIAL = "3e671687-395b-41f5-a30f-a58921a69b79"
_TIMESTAMP = "2026-01-01T00:00:00Z"


def _scan(path: Path) -> cbom_binary_scanner.ScanResult:
    return cbom_binary_scanner.scan(
        path, logger=_LOGGER, temp_dir_factory=tempfile.TemporaryDirectory
    )


def test_real_dotnet_il_scan_produces_schema_valid_cyclonedx_1_6() -> None:
    result = _scan(_MANAGED_FIXTURES / "dotnet_dll" / "CryptoIl.dll")
    doc = build_cbom_ir(result)
    output = to_cyclonedx_1_6(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.6")
    assert output["specVersion"] == "1.6"
    assert output["serialNumber"] == f"urn:uuid:{_SERIAL}"


def test_component_has_cryptographic_asset_type_and_algorithm_asset_type() -> None:
    result = _scan(_MANAGED_FIXTURES / "dotnet_dll" / "CryptoIl.dll")
    doc = build_cbom_ir(result)
    output = to_cyclonedx_1_6(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    components = output["components"]
    assert isinstance(components, list)
    assert components
    for component in components:
        assert component["type"] == "cryptographic-asset"
        assert component["cryptoProperties"]["assetType"] == "algorithm"


def test_aes_component_omits_nist_quantum_level_field_entirely() -> None:
    result = _scan(_MANAGED_FIXTURES / "dotnet_dll" / "CryptoIl.dll")
    doc = build_cbom_ir(result)
    output = to_cyclonedx_1_6(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    components = output["components"]
    assert isinstance(components, list)
    aes = next(c for c in components if c["name"] == "AES")
    algo_props = aes["cryptoProperties"].get("algorithmProperties", {})
    assert "nistQuantumSecurityLevel" not in algo_props


def test_sha256_component_has_correct_quantum_level_and_oid() -> None:
    result = _scan(_MANAGED_FIXTURES / "dotnet_dll" / "CryptoIl.dll")
    doc = build_cbom_ir(result)
    output = to_cyclonedx_1_6(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    components = output["components"]
    assert isinstance(components, list)
    sha256 = next(c for c in components if c["name"] == "SHA256")
    assert sha256["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 2
    assert sha256["cryptoProperties"]["oid"] == "2.16.840.1.101.3.4.2.1"


def test_component_carries_confidence_and_evidence_occurrences() -> None:
    result = _scan(_MANAGED_FIXTURES / "dotnet_dll" / "CryptoIl.dll")
    doc = build_cbom_ir(result)
    output = to_cyclonedx_1_6(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    components = output["components"]
    assert isinstance(components, list)
    for component in components:
        prop_names = {p["name"] for p in component.get("properties", [])}
        assert "cbom:confidence" in prop_names
        assert component["evidence"]["occurrences"]
        for occurrence in component["evidence"]["occurrences"]:
            assert occurrence["location"]


def test_fully_populated_component_maps_every_field() -> None:
    from cbom_binary_scanner._internal.cbom.ir import CbomComponent, CbomDocument, CbomOccurrence

    component = CbomComponent(
        bom_ref="crypto-asset-full",
        name="AES-256-GCM",
        asset_type="algorithm",
        primitive="ae",
        parameter_set_identifier="256",
        algorithm_family="AES",
        curve=None,
        mode="gcm",
        padding="oaep",
        crypto_functions=("encrypt", "decrypt"),
        classical_security_level=256,
        nist_quantum_security_level=5,
        oid="2.16.840.1.101.3.4.1.46",
        confidence="very_high",
        occurrences=(
            CbomOccurrence(location="app.jar!/Foo.class", line=42, offset=7, symbol="encrypt"),
        ),
        migration_replacement=None,
        harvest_now_decrypt_later=False,
        composite_with_refs=("crypto-asset-other",),
    )
    doc = CbomDocument(components=(component,))
    output = to_cyclonedx_1_6(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.6")

    components = output["components"]
    assert isinstance(components, list)
    emitted = components[0]
    algo_props = emitted["cryptoProperties"]["algorithmProperties"]
    assert algo_props["parameterSetIdentifier"] == "256"
    assert algo_props["mode"] == "gcm"
    assert algo_props["padding"] == "oaep"
    assert algo_props["cryptoFunctions"] == ["encrypt", "decrypt"]
    assert algo_props["classicalSecurityLevel"] == 256
    assert emitted["cryptoProperties"]["oid"] == "2.16.840.1.101.3.4.1.46"
    occurrence = emitted["evidence"]["occurrences"][0]
    assert occurrence == {
        "location": "app.jar!/Foo.class",
        "line": 42,
        "offset": 7,
        "symbol": "encrypt",
    }
    prop_values = {p["name"]: p["value"] for p in emitted["properties"]}
    assert prop_values["cbom:composite_with"] == "crypto-asset-other"
    assert "cbom:migration_replacement" not in prop_values
    assert "cbom:harvest_now_decrypt_later" not in prop_values


def test_occurrence_evidence_type_and_producer_module_survive_into_additional_context() -> None:
    """`evidence_type` and `producer_module` reach each occurrence's `additionalContext`."""
    from cbom_binary_scanner._internal.cbom.ir import CbomComponent, CbomDocument, CbomOccurrence

    component = CbomComponent(
        bom_ref="crypto-asset-rsa",
        name="RSA",
        asset_type="algorithm",
        primitive="pke",
        parameter_set_identifier=None,
        algorithm_family=None,
        curve=None,
        mode=None,
        padding=None,
        crypto_functions=(),
        classical_security_level=None,
        nist_quantum_security_level=0,
        oid=None,
        confidence="high",
        occurrences=(
            CbomOccurrence(
                location="app.jar!/UserDataCipher.class",
                symbol="encryptUserRecord",
                evidence_type="static",
                producer_module="M2",
            ),
            CbomOccurrence(
                location="app.jar!/LicenseValidator.class",
                symbol="verifyLicenseSignature",
                evidence_type="static",
                producer_module="M2",
            ),
        ),
        migration_replacement=None,
        harvest_now_decrypt_later=True,
    )
    doc = CbomDocument(components=(component,))
    output = to_cyclonedx_1_6(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.6")

    components = output["components"]
    assert isinstance(components, list)
    occurrences = components[0]["evidence"]["occurrences"]
    assert len(occurrences) == 2
    for occurrence in occurrences:
        assert occurrence["additionalContext"] == "evidence_type=static; producer_module=M2"
    locations = {occurrence["location"] for occurrence in occurrences}
    assert locations == {
        "app.jar!/UserDataCipher.class",
        "app.jar!/LicenseValidator.class",
    }


def test_occurrence_without_evidence_type_omits_additional_context() -> None:
    from cbom_binary_scanner._internal.cbom.ir import CbomComponent, CbomDocument, CbomOccurrence

    component = CbomComponent(
        bom_ref="crypto-asset-legacy",
        name="AES",
        asset_type="algorithm",
        primitive="block-cipher",
        parameter_set_identifier=None,
        algorithm_family=None,
        curve=None,
        mode=None,
        padding=None,
        crypto_functions=(),
        classical_security_level=None,
        nist_quantum_security_level=None,
        oid=None,
        confidence="high",
        occurrences=(CbomOccurrence(location="app.jar!/Foo.class"),),
        migration_replacement=None,
        harvest_now_decrypt_later=False,
    )
    doc = CbomDocument(components=(component,))
    output = to_cyclonedx_1_6(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.6")

    components = output["components"]
    assert isinstance(components, list)
    assert "additionalContext" not in components[0]["evidence"]["occurrences"][0]


def test_minimal_component_omits_every_optional_field() -> None:
    from cbom_binary_scanner._internal.cbom.ir import CbomComponent, CbomDocument

    component = CbomComponent(
        bom_ref="crypto-asset-minimal",
        name="Unknown",
        asset_type="algorithm",
        primitive=None,
        parameter_set_identifier=None,
        algorithm_family=None,
        curve=None,
        mode=None,
        padding=None,
        crypto_functions=(),
        classical_security_level=None,
        nist_quantum_security_level=None,
        oid=None,
        confidence="low",
        occurrences=(),
        migration_replacement=None,
        harvest_now_decrypt_later=False,
    )
    doc = CbomDocument(components=(component,))
    output = to_cyclonedx_1_6(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.6")

    components = output["components"]
    assert isinstance(components, list)
    emitted = components[0]
    assert "algorithmProperties" not in emitted["cryptoProperties"]
    assert "oid" not in emitted["cryptoProperties"]
    assert "evidence" not in emitted
    assert emitted["properties"] == [{"name": "cbom:confidence", "value": "low"}]


def test_empty_document_is_still_schema_valid() -> None:
    from cbom_binary_scanner._internal.cbom.ir import CbomDocument

    empty_doc = CbomDocument(components=())
    output = to_cyclonedx_1_6(empty_doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.6")
    assert output["components"] == []


def _base_component(**overrides: object) -> CbomComponent:
    defaults: dict[str, object] = {
        "bom_ref": "crypto-asset-cert-1",
        "name": "placeholder",
        "asset_type": "algorithm",
        "primitive": None,
        "parameter_set_identifier": None,
        "algorithm_family": None,
        "curve": None,
        "mode": None,
        "padding": None,
        "crypto_functions": (),
        "classical_security_level": None,
        "nist_quantum_security_level": None,
        "oid": None,
        "confidence": "very_high",
        "occurrences": (),
        "migration_replacement": None,
        "harvest_now_decrypt_later": False,
    }
    defaults.update(overrides)
    return CbomComponent(**defaults)  # type: ignore[arg-type]


def test_algorithm_family_is_kept_as_a_property_since_1_6_has_no_field() -> None:
    component = _base_component(algorithm_family="ECDH", curve="P-256")
    output = to_cyclonedx_1_6(
        CbomDocument(components=(component,)), serial_number=_SERIAL, timestamp=_TIMESTAMP
    )
    assert_valid_cyclonedx(output, "1.6")
    components = output["components"]
    assert isinstance(components, list)
    props = {p["name"]: p["value"] for p in components[0]["properties"]}
    assert props["cbom:algorithm_family"] == "ECDH"
    assert components[0]["cryptoProperties"]["algorithmProperties"]["curve"] == "P-256"


def test_certificate_properties_emit_real_schema_fields_1_6() -> None:
    component = _base_component(
        name="CN=test.example.com",
        asset_type="certificate",
        certificate_subject_name="CN=test.example.com",
        certificate_issuer_name="CN=test.example.com",
        certificate_serial_number="12345",
        certificate_not_valid_before="2026-01-01T00:00:00+00:00",
        certificate_not_valid_after="2036-01-01T00:00:00+00:00",
        certificate_signature_algorithm="sha256WithRSAEncryption",
        certificate_key_algorithm="RSA",
        certificate_key_size_bits=2048,
        certificate_self_signed=True,
    )
    doc = CbomDocument(components=(component,))
    output = to_cyclonedx_1_6(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.6")
    components = output["components"]
    assert isinstance(components, list)
    crypto_properties = components[0]["cryptoProperties"]
    assert crypto_properties["assetType"] == "certificate"
    cert_props = crypto_properties["certificateProperties"]
    assert cert_props["subjectName"] == "CN=test.example.com"
    assert cert_props["issuerName"] == "CN=test.example.com"
    assert cert_props["notValidBefore"] == "2026-01-01T00:00:00+00:00"
    # 1.6's real certificateProperties has no serialNumber field at all —
    # confirmed against the vendored 1.6 schema, not assumed.
    assert "serialNumber" not in cert_props
    # Carried as a custom property instead (see cyclonedx_16.py).
    properties = components[0]["properties"]
    assert {"name": "cbom:certificate_serial_number", "value": "12345"} in properties


def test_related_crypto_material_properties_emit_real_schema_fields_1_6() -> None:
    component = _base_component(
        bom_ref="crypto-asset-key-1",
        name="private-key",
        asset_type="related-crypto-material",
        related_material_type="private-key",
        related_material_size_bits=2048,
        related_material_format="PKCS12",
    )
    doc = CbomDocument(components=(component,))
    output = to_cyclonedx_1_6(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.6")
    components = output["components"]
    assert isinstance(components, list)
    material_props = components[0]["cryptoProperties"]["relatedCryptoMaterialProperties"]
    assert material_props == {"type": "private-key", "size": 2048, "format": "PKCS12"}


def test_protocol_properties_emit_real_schema_fields_1_6() -> None:
    component = _base_component(
        bom_ref="crypto-asset-proto-1",
        name="tls",
        asset_type="protocol",
        protocol_type="tls",
        protocol_version="1.2",
        protocol_cipher_suites=("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"),
    )
    doc = CbomDocument(components=(component,))
    output = to_cyclonedx_1_6(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.6")
    components = output["components"]
    assert isinstance(components, list)
    protocol_props = components[0]["cryptoProperties"]["protocolProperties"]
    assert protocol_props["type"] == "tls"
    assert protocol_props["version"] == "1.2"
    assert protocol_props["cipherSuites"] == [
        {"name": "TLS_AES_128_GCM_SHA256"},
        {"name": "TLS_AES_256_GCM_SHA384"},
    ]
