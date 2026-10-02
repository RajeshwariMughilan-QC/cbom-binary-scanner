"""`build_cbom_ir()` against real `ScanResult`s produced by the actual
public `scan()` entry point — the real `.NET` `CryptoIl.dll`/`CryptoUsage
.dll` fixtures and a real two-class JVM jar, not hand-built
`CryptographicAsset`s, matching this project's own precedent."""

from __future__ import annotations

import logging
import tempfile
import zipfile
from pathlib import Path

import pytest

import cbom_binary_scanner
from cbom_binary_scanner._internal.cbom.compiler import build_cbom_ir
from cbom_binary_scanner._internal.confidence import score
from cbom_binary_scanner._internal.correlator.collapse import collapse_occurrences
from cbom_binary_scanner._internal.evidence import (
    EvidenceType,
    Location,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    build_algorithm_evidence,
)
from cbom_binary_scanner._internal.result import ScanResult

_LOGGER = logging.getLogger("cbom_binary_scanner.tests")
_FIXTURES = Path(__file__).parent.parent.parent / "fixtures"
_MANAGED_FIXTURES = _FIXTURES / "managed"
_SERIAL = "3e671687-395b-41f5-a30f-a58921a69b79"
_TS = "2026-01-01T00:00:00Z"


def _scan(path: Path) -> cbom_binary_scanner.ScanResult:
    return cbom_binary_scanner.scan(
        path, logger=_LOGGER, temp_dir_factory=tempfile.TemporaryDirectory
    )


def test_distinct_rsa_call_sites_stay_distinguishable_in_cbom_output() -> None:
    """Gap-closure roadmap Phase 4: `collapse.py`'s coarse grouping key
    merges two operationally-unrelated real-world RSA call sites into one
    `CryptographicAsset` (measured directly in
    tests/_internal/correlator/test_collapse.py), which discards each
    occurrence's `Location`/`operation` from the asset itself. This test
    proves the actual, load-bearing conclusion of that measurement: the
    final emitted CBOM output does NOT lose this distinction — `compiler.py`
    joins `CryptographicAsset.occurrences` back to the original
    `EvidenceRecord`s (its own module docstring says exactly this), so a
    CBOM consumer can still tell the two real occurrences apart by
    location/symbol, even though the merge happened upstream. This is why
    Phase 4 concluded no grouping-key change was warranted — confirmed
    here, not assumed."""
    user_data_encryption = build_algorithm_evidence(
        evidence_id="e1",
        artifact_path="app.jar",
        containment_chain=("app.jar", "com/example/UserDataCipher.class"),
        location=Location(file="com/example/UserDataCipher", function="encryptUserRecord"),
        algorithm=SpecificAlgorithm(name="RSA"),
        evidence_type=EvidenceType.STATIC,
        producer_module="M2",
        producer_tier=SpecificAlgorithmTier.CALL_SITE,
        confidence=score(SpecificAlgorithmTier.CALL_SITE, 0),
        operation="encrypt user record for storage",
    )
    license_validation = build_algorithm_evidence(
        evidence_id="e2",
        artifact_path="app.jar",
        containment_chain=("app.jar", "com/example/LicenseValidator.class"),
        location=Location(file="com/example/LicenseValidator", function="verifyLicenseSignature"),
        algorithm=SpecificAlgorithm(name="RSA"),
        evidence_type=EvidenceType.STATIC,
        producer_module="M2",
        producer_tier=SpecificAlgorithmTier.CALL_SITE,
        confidence=score(SpecificAlgorithmTier.CALL_SITE, 0),
        operation="verify license signature",
    )
    evidence = (user_data_encryption, license_validation)
    assets = collapse_occurrences(evidence)
    assert len(assets) == 1  # confirmed conflation upstream, per test_collapse.py

    result = ScanResult(
        artifact_path="app.jar",
        evidence=evidence,
        coverage=(),
        files_scanned=1,
        files_skipped=(),
        assets=assets,
    )
    doc = build_cbom_ir(result)

    rsa_component = next(c for c in doc.components if c.name == "RSA")
    assert len(rsa_component.occurrences) == 2
    locations = {occurrence.location for occurrence in rsa_component.occurrences}
    assert locations == {
        "app.jar!/com/example/UserDataCipher.class",
        "app.jar!/com/example/LicenseValidator.class",
    }
    symbols = {occurrence.symbol for occurrence in rsa_component.occurrences}
    assert symbols == {"encryptUserRecord", "verifyLicenseSignature"}


def test_dotnet_il_fixture_produces_components_with_occurrences() -> None:
    result = _scan(_MANAGED_FIXTURES / "dotnet_dll" / "CryptoIl.dll")
    doc = build_cbom_ir(result)
    assert doc.components
    names = {c.name for c in doc.components}
    assert {"AES", "DES", "TripleDES", "SHA256"} <= names
    for component in doc.components:
        assert component.occurrences, component.name
        for occurrence in component.occurrences:
            assert occurrence.location


def test_aes_component_has_no_quantum_level_key_size_unknown() -> None:
    result = _scan(_MANAGED_FIXTURES / "dotnet_dll" / "CryptoIl.dll")
    doc = build_cbom_ir(result)
    aes = next(c for c in doc.components if c.name == "AES")
    assert aes.nist_quantum_security_level is None
    assert aes.primitive == "block-cipher"


def test_sha256_component_is_category_two() -> None:
    result = _scan(_MANAGED_FIXTURES / "dotnet_dll" / "CryptoIl.dll")
    doc = build_cbom_ir(result)
    sha256 = next(c for c in doc.components if c.name == "SHA256")
    assert sha256.nist_quantum_security_level == 2


def test_real_jvm_jar_composite_signature_components_link_to_each_other() -> None:
    java_classes = _MANAGED_FIXTURES / "java_classes"
    archive_dir = Path(tempfile.mkdtemp())
    archive = archive_dir / "app.jar"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.write(java_classes / "CryptoUsage.class", "CryptoUsage.class")
        zf.write(java_classes / "CryptoUsage$AESMappings.class", "CryptoUsage$AESMappings.class")

    result = _scan(archive)
    doc = build_cbom_ir(result)

    composite_components = [c for c in doc.components if c.composite_with_refs]
    for component in composite_components:
        referenced_refs = {c.bom_ref for c in doc.components}
        for ref in component.composite_with_refs:
            assert ref in referenced_refs


def test_bom_ref_is_deterministic_for_the_same_asset_id() -> None:
    result = _scan(_MANAGED_FIXTURES / "dotnet_dll" / "CryptoUsage.dll")
    doc_a = build_cbom_ir(result)
    doc_b = build_cbom_ir(result)
    assert [c.bom_ref for c in doc_a.components] == [c.bom_ref for c in doc_b.components]


def test_empty_scan_result_yields_no_components() -> None:
    empty = cbom_binary_scanner.ScanResult(
        artifact_path="none", evidence=(), coverage=(), files_scanned=0, files_skipped=()
    )
    doc = build_cbom_ir(empty)
    assert doc.components == ()


def test_jca_mode_and_padding_are_emitted_as_cyclonedx_enum_values() -> None:
    """JCA spells them `CBC`/`PKCS5Padding`/`NoPadding`; CycloneDX 1.6 and 1.7
    `mode`/`padding` are closed lowercase enums. Emitting the JCA spelling made
    every JVM finding with a transformation string schema-invalid."""
    from cbom_binary_scanner._internal.cbom.cyclonedx_16 import to_cyclonedx_1_6
    from cbom_binary_scanner._internal.cbom.cyclonedx_17 import to_cyclonedx_1_7

    from ._schema_validation import assert_valid_cyclonedx

    fixture = _MANAGED_FIXTURES / "java_classes" / "CryptoUsage.class"
    doc = build_cbom_ir(_scan(fixture))
    modes = {c.mode for c in doc.components if c.mode}
    paddings = {c.padding for c in doc.components if c.padding}
    assert modes and modes <= {"cbc", "ecb", "gcm"}
    assert paddings and paddings <= {"pkcs5", "raw"}
    for emit, version in ((to_cyclonedx_1_6, "1.6"), (to_cyclonedx_1_7, "1.7")):
        assert_valid_cyclonedx(emit(doc, serial_number=_SERIAL, timestamp=_TS), version)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("GCM", "gcm"),
        ("CFB8", "cfb"),
        ("OFB64", "ofb"),
        ("SIC", "ctr"),
        ("CTS", "other"),
        (None, None),
    ],
)
def test_mode_mapping(mode: str | None, expected: str | None) -> None:
    from cbom_binary_scanner._internal.cbom.compiler import _cyclonedx_mode

    assert _cyclonedx_mode(mode) == expected


@pytest.mark.parametrize(
    ("padding", "expected"),
    [
        ("NoPadding", "raw"),
        ("None", "raw"),
        ("PKCS5Padding", "pkcs5"),
        ("PKCS7", "pkcs7"),
        ("PKCS1Padding", "pkcs1v15"),
        ("OAEPWithSHA-256AndMGF1Padding", "oaep"),
        ("ISO10126Padding", "other"),
        (None, None),
    ],
)
def test_padding_mapping(padding: str | None, expected: str | None) -> None:
    from cbom_binary_scanner._internal.cbom.compiler import _cyclonedx_padding

    assert _cyclonedx_padding(padding) == expected


def _emit_both(doc: object) -> list[dict[str, object]]:
    from cbom_binary_scanner._internal.cbom.cyclonedx_16 import to_cyclonedx_1_6
    from cbom_binary_scanner._internal.cbom.cyclonedx_17 import to_cyclonedx_1_7

    from ._schema_validation import assert_valid_cyclonedx

    outputs = []
    for emit, version in ((to_cyclonedx_1_6, "1.6"), (to_cyclonedx_1_7, "1.7")):
        output = emit(doc, serial_number=_SERIAL, timestamp=_TS)  # type: ignore[arg-type]
        assert_valid_cyclonedx(output, version)  # type: ignore[arg-type]
        outputs.append(output)
    return outputs


def test_an_unreadable_input_is_an_incomplete_cbom_not_an_empty_one(tmp_path: Path) -> None:
    """Before: `{"components": []}` either way, so "no cryptography" and "could
    not read it" were the same document."""
    archive = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("blob.bin", b"\x00\x01opaque bytes, no known format" * 4)
    for output in _emit_both(build_cbom_ir(_scan(archive))):
        assert output["compositions"] == [
            {"aggregate": "incomplete", "assemblies": ["scanned-artifact"]}
        ]
        metadata = output["metadata"]
        assert isinstance(metadata, dict)
        assert metadata["component"]["name"] == "bundle.zip"
        assert metadata["tools"]["components"][0]["name"] == "cbom-binary-scanner"
        gaps = [p["value"] for p in metadata["properties"] if p["name"] == "cbom:coverage_gap"]
        # Named by containment path, not by the extraction temp file.
        assert "unrecognizedFormat: bundle.zip!/blob.bin" in gaps


def test_a_clean_scan_is_unknown_never_claimed_complete() -> None:
    """A certificate the config scanner fully parsed: no gap, so "unknown" —
    and not "unrecognizedFormat", which every PEM used to carry because the
    binary router does not know the format the config scanner does."""
    doc = build_cbom_ir(_scan(_FIXTURES / "artifact_config" / "self_signed_cert.pem"))
    assert doc.components
    assert not any(c.gap for c in doc.coverage)
    for output in _emit_both(doc):
        assert output["compositions"] == [
            {"aggregate": "unknown", "assemblies": ["scanned-artifact"]}
        ]


def test_coverage_details_are_identical_across_runs(tmp_path: Path) -> None:
    archive = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("blob.bin", b"\x00\x01opaque" * 8)
    first, second = (build_cbom_ir(_scan(archive)).coverage for _ in range(2))
    assert first == second
