"""CNG algorithm-identifier literals and CAPI markers (dossier 0013)."""

from __future__ import annotations

import re
from pathlib import Path

from cbom_binary_scanner._internal.cbom.crypto_registry import lookup
from cbom_binary_scanner._internal.evidence import SpecificAlgorithm
from cbom_binary_scanner._internal.native.api_markers import _GENERIC_MARKERS, ApiFamily
from cbom_binary_scanner._internal.native.cng_literals import (
    _REGISTRY_NAMES,
    CNG_CONSUMERS,
    find_cng_algorithms,
)
from cbom_binary_scanner._internal.native.metadata import analyze_native_metadata
from cbom_binary_scanner._internal.x1.hooks_generated import CNG_ALGORITHM_IDENTIFIERS

_VENDOR = Path(__file__).resolve().parents[3] / "vendor" / "windows-cng-api"


def _bindings() -> str:
    latest = max(p for p in _VENDOR.iterdir() if p.is_dir())
    return (latest / "cryptography.rs").read_text(encoding="utf-8")


def _wide(text: str) -> bytes:
    return b"\x00\x00" + text.encode("utf-16-le") + b"\x00\x00"


def _fixture(*literals: str, consumer: bytes = b"BCryptOpenAlgorithmProvider") -> bytes:
    return b"MZ" + b"\x00" * 62 + consumer + b"\x00" + b"".join(_wide(x) for x in literals)


def test_every_mapped_identifier_is_a_generated_literal() -> None:
    values = {i.value for i in CNG_ALGORITHM_IDENTIFIERS}
    assert set(_REGISTRY_NAMES) <= values


def test_every_mapped_name_is_in_the_registry() -> None:
    for names in _REGISTRY_NAMES.values():
        for name in names:
            assert lookup(name) is not None, name


def test_capi_and_cng_names_are_declared_by_windows_rs() -> None:
    text = _bindings()
    names = [*_GENERIC_MARKERS[ApiFamily.WINDOWS_CAPI], *(c.decode() for c in CNG_CONSUMERS)]
    for name in names:
        assert re.search(rf'"(advapi32|bcrypt|ncrypt)\.dll""system" fn {name} ', text), name


def test_literal_with_consumer_names_algorithms() -> None:
    found = dict(find_cng_algorithms(_fixture("AES", "ECDSA_P256", "SHA256")))
    assert found == {
        "AES": "AES",
        "ECDSA": "ECDSA_P256",
        "secp256r1": "ECDSA_P256",
        "SHA-256": "SHA256",
    }


def test_literal_without_consumer_is_not_evidence() -> None:
    assert find_cng_algorithms(_fixture("AES", consumer=b"CreateFileW")) == []


def test_literal_must_be_a_whole_wide_string() -> None:
    data = _fixture() + "xRSAx".encode("utf-16-le") + _wide("RSAKEY")
    assert find_cng_algorithms(data) == []


def test_unmapped_identifier_is_not_invented() -> None:
    assert find_cng_algorithms(_fixture("RNG", "CAPI_KDF")) == []


def test_pipeline_reports_cng_literal() -> None:
    result = analyze_native_metadata(_fixture("RC4"), "fixture.exe", ())
    methods = {
        (e.hypothesis.name, e.detection_method)
        for e in result.evidence
        if isinstance(e.hypothesis, SpecificAlgorithm)
    }
    assert ("RC4", "cng-literal:RC4") in methods
