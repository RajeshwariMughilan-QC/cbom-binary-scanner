"""Every producer's evidence must reach the emitted document.

This file exists because it did not. Localization was built, measured and
committed while its section and member reached *no* output at all -- the
placement sat on the `EvidenceRecord` and the compiler dropped it, because an
earlier attempt to render it double-printed for managed code and was reverted
without a replacement. Nothing failed; the capability was simply invisible.

A producer that computes evidence nobody can read is indistinguishable from
one that was never written, and only an assertion against the *document*
catches that. Unit tests on the producer will not.
"""

from __future__ import annotations

import json

from cbom_binary_scanner._internal.cbom.compiler import build_cbom_ir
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

_SERIAL = "00000000-0000-0000-0000-000000000000"
_TIMESTAMP = "2026-09-27T00:00:00Z"


def _record(location: Location) -> EvidenceRecord:
    return build_algorithm_evidence(
        evidence_id="e1",
        artifact_path="libcrypto.a",
        containment_chain=("libcrypto.a",),
        location=location,
        algorithm=SpecificAlgorithm(name="des"),
        evidence_type=EvidenceType.STATIC,
        producer_module="M3",
        producer_tier=SpecificAlgorithmTier.N3B_BIGNUM,
        confidence=Confidence.MEDIUM,
        detection_method="bignum:DES_SPtrans",
    )


def _emit(location: Location) -> tuple[dict[str, object], dict[str, object]]:
    records = (_record(location),)
    result = ScanResult(
        artifact_path="libcrypto.a",
        evidence=records,
        assets=collapse_occurrences(records),
        coverage=(),
        files_scanned=1,
        files_skipped=(),
        dynamic=None,
    )
    ir = build_cbom_ir(result)
    return to_cyclonedx_1_7(ir, serial_number=_SERIAL, timestamp=_TIMESTAMP), ir.to_dict()


_FULL = Location(
    offset=0x1000,
    address=0x4A12C0,
    section=".rodata",
    file="libcrypto-lib-des.o",
    function="DES_SPtrans",
    referenced_by=("DES_encrypt1",),
)


def test_the_function_name_reaches_the_cyclonedx_symbol_field() -> None:
    document, _ = _emit(_FULL)

    occurrence = document["components"][0]["evidence"]["occurrences"][0]  # type: ignore[index]

    assert occurrence["symbol"] == "DES_SPtrans"


def test_the_archive_member_and_section_reach_the_cyclonedx_location() -> None:
    """CycloneDX has no field for either, so they are folded into `location`.
    Without this the document says "somewhere in libcrypto.a"."""
    document, _ = _emit(_FULL)

    occurrence = document["components"][0]["evidence"]["occurrences"][0]  # type: ignore[index]

    assert occurrence["location"] == "libcrypto.a!/libcrypto-lib-des.o!.rodata"


def test_the_member_is_not_duplicated_when_the_chain_already_names_it() -> None:
    """The managed-code producers put the declaring class in `location.file`
    *and* in the containment chain, in slightly different spellings. Appending
    unconditionally produced `app.jar!/Foo.class!/Foo`."""
    records = (
        build_algorithm_evidence(
            evidence_id="e1",
            artifact_path="app.jar",
            containment_chain=("app.jar", "com/example/Cipher.class"),
            location=Location(file="com/example/Cipher", function="doFinal"),
            algorithm=SpecificAlgorithm(name="aes"),
            evidence_type=EvidenceType.STATIC,
            producer_module="M2",
            producer_tier=SpecificAlgorithmTier.CALL_SITE,
            confidence=Confidence.HIGH,
        ),
    )
    result = ScanResult(
        artifact_path="app.jar",
        evidence=records,
        assets=collapse_occurrences(records),
        coverage=(),
        files_scanned=1,
        files_skipped=(),
        dynamic=None,
    )
    document = to_cyclonedx_1_7(build_cbom_ir(result), serial_number=_SERIAL, timestamp=_TIMESTAMP)

    location = document["components"][0]["evidence"]["occurrences"][0]["location"]  # type: ignore[index]

    assert location == "app.jar!/com/example/Cipher.class"


def test_the_internal_document_carries_the_placement_whole() -> None:
    """The version-independent document exists to hold evidence the published
    shapes cannot express, so section and member are fields there rather than
    being folded into a string."""
    _, internal = _emit(_FULL)

    occurrence = internal["components"][0]["occurrences"][0]  # type: ignore[index]

    assert occurrence["section"] == ".rodata"
    assert occurrence["member"] == "libcrypto-lib-des.o"
    assert occurrence["symbol"] == "DES_SPtrans"


def test_the_referencing_functions_reach_the_document() -> None:
    document, _ = _emit(_FULL)

    properties = {p["name"]: p["value"] for p in document["components"][0]["properties"]}  # type: ignore[index]

    assert properties["cbom:referenced_by"] == "DES_encrypt1"


def test_a_bare_offset_still_produces_a_usable_location() -> None:
    """Not every artifact has sections or symbols. The fallback must not
    render a trailing separator or a `None`."""
    document, _ = _emit(Location(offset=0x40))

    occurrence = document["components"][0]["evidence"]["occurrences"][0]  # type: ignore[index]

    assert occurrence["location"] == "libcrypto.a"
    assert occurrence["offset"] == 0x40
    assert "None" not in json.dumps(occurrence["location"])
