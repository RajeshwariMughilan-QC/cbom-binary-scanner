"""Phase L3 in the emitted document — which functions use a constant.

`occurrences[].symbol` says where a finding *is*. For a constant table that is
the table's own name, which is not the actionable half: `DES_SPtrans` is not a
caller. CycloneDX has no field for "used by", checked against the vendored
schema, so it travels as a `cbom:` property under the convention ADR 0006 set.
"""

from __future__ import annotations

from typing import Any, cast

import pytest

from cbom_binary_scanner._internal.cbom.compiler import build_cbom_ir
from cbom_binary_scanner._internal.cbom.cyclonedx_16 import to_cyclonedx_1_6
from cbom_binary_scanner._internal.cbom.cyclonedx_17 import to_cyclonedx_1_7
from cbom_binary_scanner._internal.correlator.collapse import collapse_occurrences
from cbom_binary_scanner._internal.evidence import (
    Confidence,
    EvidenceRecord,
    EvidenceType,
    Location,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    build_algorithm_evidence,
)
from cbom_binary_scanner._internal.result import ScanResult

from ._schema_validation import assert_valid_cyclonedx

_SERIAL = "00000000-0000-0000-0000-000000000000"
_TIMESTAMP = "2026-09-26T00:00:00Z"


def _record(evidence_id: str, users: tuple[str, ...]) -> EvidenceRecord:
    return build_algorithm_evidence(
        evidence_id=evidence_id,
        artifact_path="libcrypto.a",
        containment_chain=("libcrypto.a",),
        location=Location(
            offset=0x1000,
            section=".rodata",
            file="libcrypto-lib-des.o",
            function="DES_SPtrans",
            referenced_by=users,
        ),
        algorithm=SpecificAlgorithm(name="des"),
        evidence_type=EvidenceType.STATIC,
        producer_module="M3",
        producer_tier=SpecificAlgorithmTier.N3B_BIGNUM,
        confidence=Confidence.MEDIUM,
        detection_method="bignum:DES_SPtrans",
    )


def _document(records: tuple[EvidenceRecord, ...], version: str) -> dict[str, object]:
    result = ScanResult(
        artifact_path="libcrypto.a",
        evidence=records,
        assets=collapse_occurrences(records),
        coverage=(),
        files_scanned=1,
        files_skipped=(),
        dynamic=None,
    )
    emit = to_cyclonedx_1_6 if version == "1.6" else to_cyclonedx_1_7
    return emit(build_cbom_ir(result), serial_number=_SERIAL, timestamp=_TIMESTAMP)


def _properties(document: dict[str, object]) -> dict[str, str]:
    components = cast(list[dict[str, Any]], document["components"])
    return {p["name"]: p["value"] for p in components[0].get("properties", [])}


@pytest.mark.parametrize("version", ["1.6", "1.7"])
def test_the_using_functions_reach_the_emitted_document(version: str) -> None:
    document = _document((_record("e1", ("DES_encrypt1", "DES_encrypt2")),), version)

    assert _properties(document)["cbom:referenced_by"] == "DES_encrypt1,DES_encrypt2"
    assert_valid_cyclonedx(document, version)  # type: ignore[arg-type]


def test_users_are_unioned_across_a_collapsed_components_occurrences() -> None:
    """One S-box found at several offsets is one component. Every function
    that reaches it belongs in the answer, and none may be dropped because a
    different occurrence was processed first."""
    records = (
        _record("e1", ("DES_encrypt1",)),
        _record("e2", ("DES_encrypt2",)),
        _record("e3", ("DES_encrypt1",)),
    )

    document = _document(records, "1.7")

    assert _properties(document)["cbom:referenced_by"] == "DES_encrypt1,DES_encrypt2"


def test_a_constant_nothing_references_carries_no_property() -> None:
    """Absent, not empty. A table no code points at is a dead-data candidate,
    and an empty string would read as a claim about its users."""
    document = _document((_record("e1", ()),), "1.7")

    assert "cbom:referenced_by" not in _properties(document)
