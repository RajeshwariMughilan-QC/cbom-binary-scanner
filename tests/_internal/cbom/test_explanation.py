"""Each finding states its location, detection method, call status and confidence basis.

Checked in the IR and in CycloneDX. End-to-end cases use the Go fixture,
whose AES-NI hit lands in the Go runtime's map hash (`aeshashbody`)."""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path

import pytest

import cbom_binary_scanner
from cbom_binary_scanner._internal.cbom.compiler import USAGE_ORDER, build_cbom_ir, usage_of
from cbom_binary_scanner._internal.cbom.cyclonedx_17 import to_cyclonedx_1_7
from cbom_binary_scanner._internal.confidence import score
from cbom_binary_scanner._internal.evidence import (
    EvidenceRecord,
    EvidenceType,
    InvokedStatus,
    Location,
    MaterialTier,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
    build_algorithm_evidence,
)
from cbom_binary_scanner._internal.native.hardware import densest_instruction_offset
from cbom_binary_scanner._internal.native.metadata import cng_literal_offset, name_offset

_LOGGER = logging.getLogger("cbom_binary_scanner.tests")
_GO_FIXTURE = (
    Path(__file__).parent.parent.parent / "fixtures" / "native" / "go115_ptrinfo_windows_amd64.exe"
)


def _record(
    tier: SpecificAlgorithmTier = SpecificAlgorithmTier.N2_METADATA,
    method: str | None = None,
    location: Location | None = None,
    evidence_type: EvidenceType = EvidenceType.STATIC,
    invoked: InvokedStatus = InvokedStatus.UNKNOWN,
    provider_internal: bool = False,
) -> EvidenceRecord:
    return build_algorithm_evidence(
        evidence_id="e1",
        artifact_path="a.bin",
        containment_chain=("a.bin",),
        location=location or Location(),
        algorithm=SpecificAlgorithm(name="AES"),
        evidence_type=evidence_type,
        producer_module="M3",
        producer_tier=tier,
        confidence=score(tier, 0),
        detection_method=method,
        invoked=invoked,
        provider_internal=provider_internal,
    )


@pytest.mark.parametrize(
    ("record", "usage"),
    [
        (
            _record(
                SpecificAlgorithmTier.RUNTIME_OBSERVED,
                "dynamic:ebpf",
                evidence_type=EvidenceType.RUNTIME_OBSERVED,
            ),
            "observed",
        ),
        (_record(SpecificAlgorithmTier.CALL_SITE, "jvm-bytecode:cipher"), "called"),
        (
            _record(SpecificAlgorithmTier.CALL_SITE, "jvm-bytecode:cipher", provider_internal=True),
            "library-internal",
        ),
        (
            _record(
                SpecificAlgorithmTier.N3_CONSTANTS,
                "yara:sbox",
                Location(referenced_by=("AES_encrypt",)),
            ),
            "referenced",
        ),
        (_record(SpecificAlgorithmTier.N3_CONSTANTS, "yara:sbox"), "present"),
        (_record(method="go-pclntab:crypto/aes:12-functions"), "linked"),
        (_record(method="api-symbol:EVP_aes_256_gcm"), "linked"),
        (_record(method="hardware-instruction:aes-ni"), "instruction"),
        (
            _record(SpecificAlgorithmTier.N3C_INSTRUCTION_CONSTANTS, "insn-constants:x"),
            "instruction",
        ),
        (
            _record(SpecificAlgorithmTier.LIBRARY_DECLARED, "go-buildinfo:dep:golang.org/x/crypto"),
            "declared",
        ),
        (
            _record(
                SpecificAlgorithmTier.DECLARATION_ONLY,
                "dotnet-metadata:typeref:System.Security.Cryptography.Aes",
            ),
            "declared",
        ),
        (_record(method="go-godebug:tlsrsakex=1"), "configured"),
    ],
)
def test_usage_says_called_or_linked_from_the_evidence_alone(record, usage) -> None:  # type: ignore[no-untyped-def]
    found, basis = usage_of(record)
    assert found == usage
    assert found in USAGE_ORDER
    assert basis  # always a sentence a reviewer can read


def test_m4_material_is_configured() -> None:
    record = build_algorithm_evidence(
        evidence_id="e1",
        artifact_path="a.pem",
        containment_chain=("a.pem",),
        location=Location(file="a.pem"),
        algorithm=SpecificAlgorithm(name="RSA"),
        evidence_type=EvidenceType.STATIC,
        producer_module="M4",
        producer_tier=MaterialTier.M4_MATERIAL,  # type: ignore[arg-type]
        confidence=score(MaterialTier.M4_MATERIAL, 0),
    )
    assert usage_of(record)[0] == "configured"


@pytest.fixture(scope="module")
def go_cbom():  # type: ignore[no-untyped-def]
    result = cbom_binary_scanner.scan(
        _GO_FIXTURE, logger=_LOGGER, temp_dir_factory=tempfile.TemporaryDirectory
    )
    return build_cbom_ir(result)


def test_every_go_occurrence_is_placed_and_explained(go_cbom) -> None:  # type: ignore[no-untyped-def]
    for component in go_cbom.components:
        assert component.usage in USAGE_ORDER
        assert component.confidence_basis and component.confidence in component.confidence_basis
        for occurrence in component.occurrences:
            assert occurrence.tier and occurrence.method and occurrence.confidence
            assert occurrence.usage in USAGE_ORDER
            assert occurrence.offset is not None and occurrence.address is not None
            if (occurrence.method or "").startswith("yara:"):
                # A constant table (Go's AVX2 K256, rows doubled, dossier 0028) is data, in an
                # unnamed read-only object.
                assert occurrence.section == ".rdata"
            else:
                assert occurrence.section == ".text"
                assert occurrence.symbol


def test_the_go_runtime_map_hash_is_not_reported_as_aes(go_cbom) -> None:  # type: ignore[no-untyped-def]
    """Go's runtime hashes maps with AES-NI (`aeshashbody`); this test once pinned that as an
    AES finding. Hardware instructions are off until attribution exists (2026-11-10)."""
    assert "AES" not in {c.name for c in go_cbom.components}
    methods = {o.method or "" for c in go_cbom.components for o in c.occurrences}
    assert not any(m.startswith("hardware-instruction") for m in methods)


def test_go_package_hit_reports_its_function_not_the_pclntab(go_cbom) -> None:  # type: ignore[no-untyped-def]
    """A Go package hit reports its function's location, not the `pclntab` offset."""
    (sha256,) = [c for c in go_cbom.components if c.name == "sha-256"]
    pclntab = [o for o in sha256.occurrences if (o.method or "").startswith("go-pclntab")]
    assert len(pclntab) == 1
    assert pclntab[0].symbol == "crypto/sha256.init.0"
    assert pclntab[0].offset != 902976


def test_usage_and_lanes_are_named_in_the_confidence_basis(go_cbom) -> None:  # type: ignore[no-untyped-def]
    # Three lanes agree, but the strongest usage is `linked`, whose ceiling is
    # high: corroboration alone cannot make an uncalled API very_high.
    (sha256,) = [c for c in go_cbom.components if c.name == "sha-256"]
    assert sha256.confidence == "high"
    assert sha256.confidence_basis == (
        "usage=linked, 3 independent lanes "
        "(n2_metadata, n3_constants, n3c_instruction_constants) -> high"
    )


def test_cyclonedx_carries_the_explanation(go_cbom) -> None:  # type: ignore[no-untyped-def]
    doc = to_cyclonedx_1_7(
        go_cbom,
        serial_number="3e671687-395b-41f5-a30f-a58921a69b79",
        timestamp="2026-01-01T00:00:00Z",
    )
    components = doc["components"]
    assert isinstance(components, list)
    (sha256,) = [c for c in components if c["name"] == "sha-256"]
    properties = {p["name"]: p["value"] for p in sha256["properties"]}
    assert properties["cbom:usage"] == "linked"
    assert properties["cbom:confidence_basis"].startswith("usage=linked, 3 independent lanes")
    context = sha256["evidence"]["occurrences"][0]["additionalContext"]
    assert "method=insn-constants:sha256-round-constants" in context
    # One occurrence is one lane: instruction context alone is low.
    assert "usage=instruction" in context
    assert "confidence=low" in context
    assert "address=0x" in context


def test_densest_cluster_beats_an_earlier_coincidence() -> None:
    aesenc = b"\x66\x0f\x38\xdc\xc1"
    lone = b"\x90" * 16 + aesenc + b"\x90" * 4000
    routine = aesenc * 10
    offset = densest_instruction_offset([(0x1000, lone + routine)], "aes-ni")
    assert offset is not None and offset >= 0x1000 + len(lone)


def test_name_offset_matches_whole_names_only() -> None:
    data = b"\x00vpaes_encrypt\x00aes_encrypt\x00"
    assert name_offset(data, "aes_encrypt") == data.index(b"\x00aes_encrypt") + 1
    assert name_offset(data, "rsa_sign") is None


def test_cng_literal_offset_points_at_the_utf16_string() -> None:
    data = b"xx\x00\x00" + "AES".encode("utf-16-le") + b"\x00\x00"
    assert cng_literal_offset(data, "AES") == 4


def test_usage_basis_survives_the_additional_context_separator(go_cbom) -> None:  # type: ignore[no-untyped-def]
    """The basis sentence contains "; ", which also separates the pairs."""
    doc = to_cyclonedx_1_7(
        go_cbom,
        serial_number="3e671687-395b-41f5-a30f-a58921a69b79",
        timestamp="2026-01-01T00:00:00Z",
    )
    components = doc["components"]
    assert isinstance(components, list)
    (sha256,) = [c for c in components if c["name"] == "sha-256"]
    pairs = dict(
        part.partition("=")[::2]
        for part in sha256["evidence"]["occurrences"][0]["additionalContext"].split("; ")
    )
    assert pairs["usage_basis"].endswith("call path not analysed")
