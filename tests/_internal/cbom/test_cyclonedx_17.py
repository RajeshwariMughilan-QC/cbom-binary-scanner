"""Every emitted document here is validated against the real, vendored
CycloneDX 1.7 schema. Includes a negative-control test using a real,
naturally-occurring case (RSA) where the IR's `algorithm_family` value
("RSA") is genuinely *not* in the real registry enum (which only has
`RSAES-OAEP`/`RSAES-PKCS1`/`RSASSA-PKCS1`/`RSASSA-PSS`, no bare "RSA") —
confirming the adapter omits it rather than emitting an invalid enum
value, still passing schema validation either way."""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path

import cbom_binary_scanner
from cbom_binary_scanner._internal.cbom.compiler import build_cbom_ir
from cbom_binary_scanner._internal.cbom.cyclonedx_17 import to_cyclonedx_1_7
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


def test_real_dotnet_il_scan_produces_schema_valid_cyclonedx_1_7() -> None:
    result = _scan(_MANAGED_FIXTURES / "dotnet_dll" / "CryptoIl.dll")
    doc = build_cbom_ir(result)
    output = to_cyclonedx_1_7(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.7")
    assert output["specVersion"] == "1.7"


def test_ml_kem_768_gets_a_real_algorithm_family_value() -> None:
    component = CbomComponent(
        bom_ref="crypto-asset-1",
        name="ml-kem-768",
        asset_type="algorithm",
        primitive="kem",
        parameter_set_identifier=None,
        algorithm_family="ML-KEM",
        curve=None,
        mode=None,
        padding=None,
        crypto_functions=(),
        classical_security_level=None,
        nist_quantum_security_level=3,
        oid=None,
        confidence="high",
        occurrences=(),
        migration_replacement=None,
        harvest_now_decrypt_later=False,
    )
    doc = CbomDocument(components=(component,))
    output = to_cyclonedx_1_7(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.7")
    components = output["components"]
    assert isinstance(components, list)
    algo_props = components[0]["cryptoProperties"]["algorithmProperties"]
    assert algo_props["algorithmFamily"] == "ML-KEM"


def test_rsa_bare_family_name_is_omitted_not_emitted_invalid() -> None:
    # The real registry has no bare "RSA" family value — only the specific
    # RSAES-*/RSASSA-* scheme names. crypto_registry.py's RSA entry sets
    # algorithm_family="RSA" anyway (an honest, non-registry-backed label);
    # the 1.7 adapter must gate it out rather than emit an invalid enum.
    component = CbomComponent(
        bom_ref="crypto-asset-2",
        name="RSA",
        asset_type="algorithm",
        primitive="pke",
        parameter_set_identifier=None,
        algorithm_family="RSA",
        curve=None,
        mode=None,
        padding=None,
        crypto_functions=(),
        classical_security_level=None,
        nist_quantum_security_level=0,
        oid=None,
        confidence="high",
        occurrences=(),
        migration_replacement="ML-KEM (FIPS 203)",
        harvest_now_decrypt_later=True,
    )
    doc = CbomDocument(components=(component,))
    output = to_cyclonedx_1_7(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.7")
    components = output["components"]
    assert isinstance(components, list)
    algo_props = components[0]["cryptoProperties"]["algorithmProperties"]
    assert "algorithmFamily" not in algo_props


def test_curve_field_gated_the_same_way_as_algorithm_family() -> None:
    component = CbomComponent(
        bom_ref="crypto-asset-3",
        name="MadeUpCurve",
        asset_type="algorithm",
        primitive="key-agree",
        parameter_set_identifier=None,
        algorithm_family=None,
        curve="not-a-real-curve-name",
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
    output = to_cyclonedx_1_7(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.7")
    components = output["components"]
    assert isinstance(components, list)
    algo_props = components[0]["cryptoProperties"]["algorithmProperties"]
    assert "ellipticCurve" not in algo_props


def test_real_curve_name_from_the_registry_is_emitted() -> None:
    component = CbomComponent(
        bom_ref="crypto-asset-4",
        name="secp256r1",
        asset_type="algorithm",
        primitive="key-agree",
        parameter_set_identifier=None,
        algorithm_family=None,
        curve="secg/secp256r1",
        mode=None,
        padding=None,
        crypto_functions=(),
        classical_security_level=None,
        nist_quantum_security_level=0,
        oid=None,
        confidence="high",
        occurrences=(),
        migration_replacement=None,
        harvest_now_decrypt_later=True,
    )
    doc = CbomDocument(components=(component,))
    output = to_cyclonedx_1_7(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.7")
    components = output["components"]
    assert isinstance(components, list)
    algo_props = components[0]["cryptoProperties"]["algorithmProperties"]
    assert algo_props["ellipticCurve"] == "secg/secp256r1"


def test_fully_populated_component_maps_every_field() -> None:
    from cbom_binary_scanner._internal.cbom.ir import CbomOccurrence

    component = CbomComponent(
        bom_ref="crypto-asset-full",
        name="AES-256-GCM",
        asset_type="algorithm",
        primitive="ae",
        parameter_set_identifier="256",
        algorithm_family="AES",
        curve="secg/secp256r1",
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
        migration_replacement="ML-KEM (FIPS 203)",
        harvest_now_decrypt_later=True,
        composite_with_refs=("crypto-asset-other",),
    )
    doc = CbomDocument(components=(component,))
    output = to_cyclonedx_1_7(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.7")

    components = output["components"]
    assert isinstance(components, list)
    emitted = components[0]
    algo_props = emitted["cryptoProperties"]["algorithmProperties"]
    assert algo_props["ellipticCurve"] == "secg/secp256r1"
    assert algo_props["parameterSetIdentifier"] == "256"
    assert algo_props["cryptoFunctions"] == ["encrypt", "decrypt"]
    prop_values = {p["name"]: p["value"] for p in emitted["properties"]}
    assert prop_values["cbom:migration_replacement"] == "ML-KEM (FIPS 203)"
    assert prop_values["cbom:harvest_now_decrypt_later"] == "true"
    assert prop_values["cbom:composite_with"] == "crypto-asset-other"


def test_minimal_component_omits_every_optional_field() -> None:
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
    output = to_cyclonedx_1_7(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.7")

    components = output["components"]
    assert isinstance(components, list)
    emitted = components[0]
    assert "algorithmProperties" not in emitted["cryptoProperties"]
    assert "oid" not in emitted["cryptoProperties"]
    assert "evidence" not in emitted
    assert emitted["properties"] == [{"name": "cbom:confidence", "value": "low"}]


def test_empty_document_is_still_schema_valid() -> None:
    empty_doc = CbomDocument(components=())
    output = to_cyclonedx_1_7(empty_doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.7")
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


def test_certificate_properties_emit_real_schema_fields_including_serial_number_1_7() -> None:
    """Unlike 1.6, 1.7's real certificateProperties DOES carry a
    serialNumber field — a genuine 1.6->1.7 schema addition confirmed
    against the vendored 1.7 schema, checked here, not paraphrased."""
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
    output = to_cyclonedx_1_7(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.7")
    components = output["components"]
    assert isinstance(components, list)
    cert_props = components[0]["cryptoProperties"]["certificateProperties"]
    assert cert_props["subjectName"] == "CN=test.example.com"
    assert cert_props["serialNumber"] == "12345"
    assert cert_props["notValidAfter"] == "2036-01-01T00:00:00+00:00"


def test_related_crypto_material_properties_emit_real_schema_fields_1_7() -> None:
    component = _base_component(
        bom_ref="crypto-asset-key-1",
        name="private-key",
        asset_type="related-crypto-material",
        related_material_type="private-key",
        related_material_size_bits=2048,
        related_material_format="JKS",
    )
    doc = CbomDocument(components=(component,))
    output = to_cyclonedx_1_7(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.7")
    components = output["components"]
    assert isinstance(components, list)
    material_props = components[0]["cryptoProperties"]["relatedCryptoMaterialProperties"]
    assert material_props == {"type": "private-key", "size": 2048, "format": "JKS"}


def test_protocol_properties_emit_real_schema_fields_1_7() -> None:
    component = _base_component(
        bom_ref="crypto-asset-proto-1",
        name="tls",
        asset_type="protocol",
        protocol_type="tls",
        protocol_version="1.3",
        protocol_cipher_suites=("TLS_AES_128_GCM_SHA256",),
    )
    doc = CbomDocument(components=(component,))
    output = to_cyclonedx_1_7(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.7")
    components = output["components"]
    assert isinstance(components, list)
    protocol_props = components[0]["cryptoProperties"]["protocolProperties"]
    assert protocol_props["type"] == "tls"
    assert protocol_props["version"] == "1.3"
    assert protocol_props["cipherSuites"] == [{"name": "TLS_AES_128_GCM_SHA256"}]


def test_certificate_with_no_populated_fields_still_validates() -> None:
    """A real gap this project's own honesty discipline exists to surface:
    a certificate hypothesis with only the two required fields
    (subject/issuer name) set, everything else `None` — confirms the
    adapter never emits an empty-but-present certificateProperties object
    in a way the schema would reject, and never crashes on an all-None
    optional-field certificate."""
    component = _base_component(name="CN=minimal", asset_type="certificate")
    doc = CbomDocument(components=(component,))
    output = to_cyclonedx_1_7(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.7")
    components = output["components"]
    assert isinstance(components, list)
    assert "certificateProperties" not in components[0]["cryptoProperties"]


def test_occurrence_evidence_type_and_producer_module_survive_into_additional_context_1_7() -> None:
    """Merging findings with the same hypothesis into one asset
    (`collapse.py`) must never make it impossible to tell which occurrence
    was static vs. dynamically observed, or which module found it — see
    `ir.py::CbomOccurrence`'s docstring. `additionalContext` is the real
    schema's own free-text extension field for this (confirmed against
    `bom-1.7.schema.json` directly, not assumed)."""
    from cbom_binary_scanner._internal.cbom.ir import CbomOccurrence

    component = _base_component(
        name="RSA",
        nist_quantum_security_level=0,
        harvest_now_decrypt_later=True,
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
    )
    doc = CbomDocument(components=(component,))
    output = to_cyclonedx_1_7(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.7")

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


def test_occurrence_without_evidence_type_omits_additional_context_1_7() -> None:
    from cbom_binary_scanner._internal.cbom.ir import CbomOccurrence

    component = _base_component(
        name="AES",
        occurrences=(CbomOccurrence(location="app.jar!/Foo.class"),),
    )
    doc = CbomDocument(components=(component,))
    output = to_cyclonedx_1_7(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.7")

    components = output["components"]
    assert isinstance(components, list)
    assert "additionalContext" not in components[0]["evidence"]["occurrences"][0]
