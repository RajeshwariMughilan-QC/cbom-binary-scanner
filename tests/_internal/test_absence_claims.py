"""D5/D6: a deliberately disabled algorithm is a finding.

`tlsmlkem=0` says post-quantum key exchange is off. It used to be either
reported as `SpecificAlgorithm("ml-kem")` (the inverse) or lost, because all
TLS `ProtocolConfig`s collapsed into one "tls" asset. These tests check the
absence survives as its own asset and reaches CycloneDX.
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
    MaterialTier,
    ProtocolConfig,
    build_protocol_evidence,
    hypothesis_name,
)
from cbom_binary_scanner._internal.result import ScanResult

from .cbom._schema_validation import assert_valid_cyclonedx

_SERIAL = "00000000-0000-0000-0000-000000000000"
_TIMESTAMP = "2026-09-26T00:00:00Z"


def _protocol_record(evidence_id: str, protocol: ProtocolConfig) -> EvidenceRecord:
    return build_protocol_evidence(
        evidence_id=evidence_id,
        artifact_path="app",
        containment_chain=("app",),
        location=Location(offset=0),
        protocol=protocol,
        evidence_type=EvidenceType.STATIC,
        producer_module="M3",
        producer_tier=MaterialTier.M4_MATERIAL,
        confidence=Confidence.VERY_HIGH,
        detection_method="go-godebug:tlsmlkem=0",
    )


def test_a_disabled_algorithm_is_not_reported_as_a_present_one() -> None:
    """The inversion this field exists to prevent."""
    protocol = ProtocolConfig(protocol_type="tls", disabled_features=("ml-kem",))

    assert protocol.cipher_suites == ()
    assert protocol.disabled_features == ("ml-kem",)
    assert protocol.to_dict()["disabled_features"] == ["ml-kem"]
    # `ml-kem` must not read as something the artifact supports.
    assert "ml-kem" not in cast(list[str], protocol.to_dict()["cipher_suites"])


def test_distinct_protocol_configurations_do_not_collapse_into_one_asset() -> None:
    """Three different TLS facts stay three assets (D6)."""
    records = (
        _protocol_record("e1", ProtocolConfig(protocol_type="tls", version="1.0")),
        _protocol_record("e2", ProtocolConfig(protocol_type="tls", cipher_suites=("3des",))),
        _protocol_record("e3", ProtocolConfig(protocol_type="tls", disabled_features=("ml-kem",))),
    )

    assets = collapse_occurrences(records)

    assert len(assets) == 3
    assert {hypothesis_name(a.hypothesis) for a in assets} == {
        "tls 1.0",
        "tls +3des",
        "tls -ml-kem",
    }


def test_identical_configurations_still_collapse() -> None:
    """The same configuration seen twice is one asset with two occurrences."""
    protocol = ProtocolConfig(protocol_type="tls", disabled_features=("ml-kem",))

    assets = collapse_occurrences(
        (_protocol_record("e1", protocol), _protocol_record("e2", protocol))
    )

    assert len(assets) == 1
    assert assets[0].occurrences == ("e1", "e2")


def test_the_disabled_feature_survives_into_both_cyclonedx_versions() -> None:
    """Disabled features reach both CycloneDX versions as `component.properties` (ADR 0006)."""
    result = ScanResult(
        artifact_path="app",
        evidence=(
            _protocol_record(
                "e1", ProtocolConfig(protocol_type="tls", disabled_features=("ml-kem",))
            ),
        ),
        assets=collapse_occurrences(
            (
                _protocol_record(
                    "e1", ProtocolConfig(protocol_type="tls", disabled_features=("ml-kem",))
                ),
            )
        ),
        coverage=(),
        files_scanned=1,
        files_skipped=(),
        dynamic=None,
    )

    ir = build_cbom_ir(result)
    for emit in (to_cyclonedx_1_6, to_cyclonedx_1_7):
        document = emit(ir, serial_number=_SERIAL, timestamp=_TIMESTAMP)
        components = cast(list[dict[str, Any]], document["components"])
        component = next(
            c for c in components if c.get("cryptoProperties", {}).get("assetType") == "protocol"
        )
        properties = {p["name"]: p["value"] for p in component["properties"]}
        assert properties["cbom:protocol_disabled_features"] == "ml-kem"
        # And it must NOT have leaked into the "supported" field.
        assert "cipherSuites" not in component["cryptoProperties"]["protocolProperties"]


@pytest.mark.parametrize("version", ["1.6", "1.7"])
def test_the_emitted_document_still_validates_against_the_real_schema(version: str) -> None:
    """The document with the custom property still validates against the schema."""
    result = ScanResult(
        artifact_path="app",
        evidence=(
            _protocol_record(
                "e1", ProtocolConfig(protocol_type="tls", disabled_features=("ml-kem",))
            ),
        ),
        assets=collapse_occurrences(
            (
                _protocol_record(
                    "e1", ProtocolConfig(protocol_type="tls", disabled_features=("ml-kem",))
                ),
            )
        ),
        coverage=(),
        files_scanned=1,
        files_skipped=(),
        dynamic=None,
    )
    ir = build_cbom_ir(result)
    emit = to_cyclonedx_1_6 if version == "1.6" else to_cyclonedx_1_7
    document = emit(ir, serial_number=_SERIAL, timestamp=_TIMESTAMP)

    assert_valid_cyclonedx(document, version)  # type: ignore[arg-type]
