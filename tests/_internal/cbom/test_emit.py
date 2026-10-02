"""`emit_cbom()` end-to-end against a real scan, through the top-level
public `cbom_binary_scanner` package surface (not just the internal
`_internal.cbom` modules directly)."""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path

import cbom_binary_scanner

from ._schema_validation import assert_valid_cyclonedx

_LOGGER = logging.getLogger("cbom_binary_scanner.tests")
_MANAGED_FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "managed"


def _scan(path: Path) -> cbom_binary_scanner.ScanResult:
    return cbom_binary_scanner.scan(
        path, logger=_LOGGER, temp_dir_factory=tempfile.TemporaryDirectory
    )


def test_emit_cbom_is_exported_from_the_top_level_package() -> None:
    assert cbom_binary_scanner.emit_cbom is not None
    assert cbom_binary_scanner.CbomOutput is not None


def test_emit_cbom_end_to_end_all_three_outputs_are_schema_valid() -> None:
    result = _scan(_MANAGED_FIXTURES / "dotnet_dll" / "CryptoIl.dll")
    output = cbom_binary_scanner.emit_cbom(result)

    assert_valid_cyclonedx(output.cyclonedx_1_6, "1.6")
    assert_valid_cyclonedx(output.cyclonedx_1_7, "1.7")
    components = output.internal["components"]
    assert isinstance(components, list) and components
    names = {c["name"] for c in components}
    assert {"AES", "DES", "TripleDES", "SHA256"} <= names


def test_emit_cbom_default_serial_number_is_a_real_uuid() -> None:
    result = _scan(_MANAGED_FIXTURES / "dotnet_dll" / "CryptoUsage.dll")
    output = cbom_binary_scanner.emit_cbom(result)
    serial = output.cyclonedx_1_6["serialNumber"]
    assert isinstance(serial, str)
    assert serial.startswith("urn:uuid:")
    import uuid

    uuid.UUID(serial.removeprefix("urn:uuid:"))  # raises ValueError if not a real UUID


def test_emit_cbom_accepts_deterministic_serial_number_and_timestamp() -> None:
    result = _scan(_MANAGED_FIXTURES / "dotnet_dll" / "CryptoUsage.dll")
    fixed_serial = "3e671687-395b-41f5-a30f-a58921a69b79"
    fixed_timestamp = "2026-01-01T00:00:00Z"
    output = cbom_binary_scanner.emit_cbom(
        result, serial_number=fixed_serial, timestamp=fixed_timestamp
    )
    assert output.cyclonedx_1_6["serialNumber"] == f"urn:uuid:{fixed_serial}"
    assert output.cyclonedx_1_7["serialNumber"] == f"urn:uuid:{fixed_serial}"
    assert output.cyclonedx_1_6["metadata"]["timestamp"] == fixed_timestamp  # type: ignore[index]


def test_emit_cbom_calling_twice_produces_different_default_serial_numbers() -> None:
    result = _scan(_MANAGED_FIXTURES / "dotnet_dll" / "CryptoUsage.dll")
    first = cbom_binary_scanner.emit_cbom(result)
    second = cbom_binary_scanner.emit_cbom(result)
    assert first.cyclonedx_1_6["serialNumber"] != second.cyclonedx_1_6["serialNumber"]


def test_emit_cbom_empty_scan_result_is_still_schema_valid() -> None:
    empty = cbom_binary_scanner.ScanResult(
        artifact_path="none", evidence=(), coverage=(), files_scanned=0, files_skipped=()
    )
    output = cbom_binary_scanner.emit_cbom(empty)
    assert_valid_cyclonedx(output.cyclonedx_1_6, "1.6")
    assert_valid_cyclonedx(output.cyclonedx_1_7, "1.7")
    assert output.internal["components"] == []


def _components_by_name(output: dict[str, object]) -> dict[str, dict[str, object]]:
    components = output["components"]
    assert isinstance(components, list)
    return {c["name"]: c for c in components if c.get("type") == "cryptographic-asset"}


def test_rsa_key_sizes_are_distinct_components_with_a_parameter_set(tmp_path: Path) -> None:
    """RSA-1024 and RSA-4096 used to be one `RSA` asset: the key size lives in a
    different call (`initialize`) from the algorithm name (`getInstance`)."""
    import zipfile

    archive = tmp_path / "params.jar"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.write(_MANAGED_FIXTURES / "java_classes" / "ParamUsage.class", "ParamUsage.class")
    output = cbom_binary_scanner.emit_cbom(_scan(archive))

    assert_valid_cyclonedx(output.cyclonedx_1_6, "1.6")
    assert_valid_cyclonedx(output.cyclonedx_1_7, "1.7")
    for document in (output.cyclonedx_1_6, output.cyclonedx_1_7):
        by_name = _components_by_name(document)
        assert {"RSA-1024", "RSA-4096", "RSA-3072", "RSA-2048"} <= set(by_name)
        props = by_name["RSA-1024"]["cryptoProperties"]["algorithmProperties"]  # type: ignore[index]
        assert props["parameterSetIdentifier"] == "1024"
        props = by_name["RSA-4096"]["cryptoProperties"]["algorithmProperties"]  # type: ignore[index]
        assert props["parameterSetIdentifier"] == "4096"
        assert "AES-256" in by_name
    # The curve is a property of its component, not folded into the name.
    ec = _components_by_name(output.cyclonedx_1_6)["EC"]["cryptoProperties"]["algorithmProperties"]  # type: ignore[index]
    assert ec["curve"] == "secp256r1"
