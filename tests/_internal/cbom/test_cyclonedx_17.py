"""CycloneDX 1.7 adapter tests; every document is validated against the vendored schema.

Includes RSA as a negative control: bare "RSA" is not in the family enum, so
`algorithmFamily` is omitted and the document still validates."""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path

import pytest

import cbom_binary_scanner
from cbom_binary_scanner._internal.cbom.compiler import build_cbom_ir
from cbom_binary_scanner._internal.cbom.cyclonedx_17 import _CURVE_ALIASES, to_cyclonedx_1_7
from cbom_binary_scanner._internal.cbom.cyclonedx_registry_data import ELLIPTIC_CURVES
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
    # Not in the enum, so it is kept as a property instead of being dropped.
    props = {p["name"]: p["value"] for p in components[0]["properties"]}
    assert props["cbom:curve"] == "not-a-real-curve-name"


@pytest.mark.parametrize(
    ("scanner_name", "enum_name"),
    [
        ("P-256", "nist/P-256"),
        ("P-384", "nist/P-384"),
        ("secp256r1", "secg/secp256r1"),
        ("secp256k1", "secg/secp256k1"),
        ("brainpoolP256r1", "brainpool/brainpoolP256r1"),
        ("SM2", "oscaa/SM2"),
        ("X25519", "other/Curve25519"),
        ("nistp256", "nist/P-256"),
        ("prime256v1", "x962/prime256v1"),
    ],
)
def test_bare_curve_name_from_the_scanner_is_converted_to_the_enum_spelling(
    scanner_name: str, enum_name: str
) -> None:
    # The scanner records bare names; the enum prefixes the standards body.
    # Before this conversion every curve was silently dropped from 1.7.
    doc = CbomDocument(components=(_base_component(curve=scanner_name),))
    output = to_cyclonedx_1_7(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.7")
    components = output["components"]
    assert isinstance(components, list)
    assert components[0]["cryptoProperties"]["algorithmProperties"]["ellipticCurve"] == enum_name
    assert "cbom:curve" not in {p["name"] for p in components[0]["properties"]}


def test_every_curve_alias_points_at_a_real_enum_entry() -> None:
    assert set(_CURVE_ALIASES.values()) <= ELLIPTIC_CURVES
    # An alias that is already an enum bare name would never be used.
    bare = {curve.split("/", 1)[1].lower() for curve in ELLIPTIC_CURVES}
    assert not set(_CURVE_ALIASES) & bare


def test_family_outside_the_enum_is_kept_as_a_property() -> None:
    doc = CbomDocument(components=(_base_component(algorithm_family="NotAFamily"),))
    output = to_cyclonedx_1_7(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.7")
    components = output["components"]
    assert isinstance(components, list)
    assert "algorithmProperties" not in components[0]["cryptoProperties"]
    props = {p["name"]: p["value"] for p in components[0]["properties"]}
    assert props["cbom:algorithm_family"] == "NotAFamily"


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
    """1.7 certificate properties include `serialNumber`."""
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
    """A certificate with only subject and issuer still validates and does not crash."""
    component = _base_component(name="CN=minimal", asset_type="certificate")
    doc = CbomDocument(components=(component,))
    output = to_cyclonedx_1_7(doc, serial_number=_SERIAL, timestamp=_TIMESTAMP)
    assert_valid_cyclonedx(output, "1.7")
    components = output["components"]
    assert isinstance(components, list)
    assert "certificateProperties" not in components[0]["cryptoProperties"]


def test_occurrence_evidence_type_and_producer_module_survive_into_additional_context_1_7() -> None:
    """`evidence_type` and `producer_module` reach each occurrence's `additionalContext` (1.7)."""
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
