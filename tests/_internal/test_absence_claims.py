"""D5/D6 — an algorithm that is deliberately *switched off* is a finding.

Every `Hypothesis` variant asserts that something is present. Some of the most
decision-relevant facts are the opposite: a Go binary built with `tlsmlkem=0`
states that post-quantum key exchange is disabled, which is exactly what a
migration programme is asking about. Before this, that fact had two ways to go
wrong and took both:

- reported as `SpecificAlgorithm("ml-kem")`, i.e. the precise inverse; or
- dropped, because `hypothesis_name` for a `ProtocolConfig` was just
  `protocol_type`, so `correlator/collapse.py` merged every TLS record in a
  scan into one `"tls"` asset and kept only the first hypothesis.

These tests pin both halves: the absence survives as its own asset, and it
reaches CycloneDX in the one schema-legal place that exists for it.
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
    """The D6 half. Three TLS facts about one artifact — a weak version
    enabled, a weak suite restored, a strong algorithm disabled — are three
    findings, not one, and collapsing them kept only the first."""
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
    """The original rule still holds — one configuration seen twice is one
    asset with two occurrences, not two assets."""
    protocol = ProtocolConfig(protocol_type="tls", disabled_features=("ml-kem",))

    assets = collapse_occurrences(
        (_protocol_record("e1", protocol), _protocol_record("e2", protocol))
    )

    assert len(assets) == 1
    assert assets[0].occurrences == ("e1", "e2")


def test_the_disabled_feature_survives_into_both_cyclonedx_versions() -> None:
    """CycloneDX has no field for this, verified against the vendored schema:
    `protocolProperties` is `additionalProperties: false` and every field it
    has describes what a protocol supports. `component.properties` is the
    documented extension point, per ADR 0006."""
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
    """A custom property is only legal because `component.properties` is not
    `additionalProperties: false`. That claim gets checked against the real
    schema rather than asserted — reusing the project's existing validator so
    this test cannot drift from how every other CBOM test validates."""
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
