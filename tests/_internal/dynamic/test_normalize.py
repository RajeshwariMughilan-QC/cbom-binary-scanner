"""Tests for the `DynamicEvent` -> `EvidenceRecord` bridge, including the
vertical slice: a dynamic event going all the way through the *real*
correlator (M7) and coming out as a `CryptographicAsset`.
"""

from __future__ import annotations

import pytest

from cbom_binary_scanner._internal.correlator.correlate import correlate
from cbom_binary_scanner._internal.dynamic.normalize import normalize_tls_version, to_evidence
from cbom_binary_scanner._internal.dynamic.schema import (
    CollectorFamily,
    DynamicEvent,
    DynamicParameters,
    Operation,
    RuntimeKind,
    RuntimeLocation,
)
from cbom_binary_scanner._internal.evidence import (
    Confidence,
    EvidenceType,
    InvokedStatus,
    ProtocolConfig,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
)


def _event(**overrides: object) -> DynamicEvent:
    defaults: dict[str, object] = {
        "event_id": "runtime-001",
        "artifact_sha256": "a" * 64,
        "process_id": 4321,
        "runtime": RuntimeKind.NATIVE,
        "collector": CollectorFamily.EBPF,
        "operation": Operation.TLS_HANDSHAKE,
        "location": RuntimeLocation(function="SSL_do_handshake", module_path="libssl.so.3"),
        "workload_id": "checkout-flow",
    }
    defaults.update(overrides)
    return DynamicEvent(**defaults)  # type: ignore[arg-type]


# --- TLS version normalization ---------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("TLS 1.3", "1.3"),
        ("TLS1.2", "1.2"),
        ("TLSv1.3", "1.3"),
        ("SSL 3.0", "3.0"),
        ("1.3", "1.3"),
        ("  TLS 1.3  ", "1.3"),
    ],
)
def test_normalize_tls_version(raw: str, expected: str) -> None:
    assert normalize_tls_version(raw) == expected


def test_unrecognized_version_string_passes_through_rather_than_being_dropped() -> None:
    assert normalize_tls_version("QUICv2-something") == "QUICv2-something"


# --- the two mappings ------------------------------------------------------


def test_tls_event_becomes_runtime_observed_protocol_evidence() -> None:
    event = _event(parameters=DynamicParameters(tls_version="TLS 1.3"))
    record = to_evidence(event, evidence_id="ev-1", artifact_path="app.bin")

    assert record is not None
    assert isinstance(record.hypothesis, ProtocolConfig)
    assert record.hypothesis.protocol_type == "tls"
    assert record.hypothesis.version == "1.3"
    assert record.evidence_type == EvidenceType.RUNTIME_OBSERVED
    assert record.producer_tier == SpecificAlgorithmTier.RUNTIME_OBSERVED
    assert record.producer_module == "M6"
    assert record.confidence == Confidence.VERY_HIGH
    assert record.operation == "tls-handshake"
    assert record.detection_method == "dynamic:ebpf"


def test_negotiated_cipher_suite_lands_in_the_protocol_hypothesis() -> None:
    event = _event(
        parameters=DynamicParameters(tls_version="TLS 1.3", cipher_suite="TLS_AES_256_GCM_SHA384")
    )
    record = to_evidence(event, evidence_id="ev-1", artifact_path="app.bin")

    assert record is not None
    assert isinstance(record.hypothesis, ProtocolConfig)
    assert record.hypothesis.cipher_suites == ("TLS_AES_256_GCM_SHA384",)


def test_algorithm_event_becomes_runtime_observed_algorithm_evidence() -> None:
    event = _event(
        operation=Operation.SIGN,
        algorithm="RSA",
        parameters=DynamicParameters(key_size_bits=2048, padding="PSS", hash_algorithm="SHA256"),
    )
    record = to_evidence(event, evidence_id="ev-2", artifact_path="app.bin")

    assert record is not None
    assert record.hypothesis == SpecificAlgorithm(name="RSA")
    assert record.evidence_type == EvidenceType.RUNTIME_OBSERVED
    assert record.confidence == Confidence.VERY_HIGH
    assert record.parameters.key_size == 2048
    assert record.parameters.padding == "PSS"
    assert record.operation == "sign"


def test_event_with_neither_algorithm_nor_protocol_yields_no_claim() -> None:
    # A real observation, but not a claim about any *named* asset — the
    # honest answer is no evidence record, not an invented hypothesis.
    event = _event(operation=Operation.ENCRYPT)
    assert to_evidence(event, evidence_id="ev-3", artifact_path="app.bin") is None


def test_observation_status_is_carried_through_untouched() -> None:
    event = _event(
        algorithm="ECDSA",
        operation=Operation.SIGN,
        observation_status=InvokedStatus.UNOBSERVED,
    )
    record = to_evidence(event, evidence_id="ev-4", artifact_path="app.bin")
    assert record is not None
    assert record.invoked == InvokedStatus.UNOBSERVED


def test_location_maps_module_path_and_function() -> None:
    event = _event(algorithm="X25519", operation=Operation.KEY_AGREEMENT)
    record = to_evidence(event, evidence_id="ev-5", artifact_path="app.bin")
    assert record is not None
    assert record.location.file == "libssl.so.3"
    assert record.location.function == "SSL_do_handshake"


# --- the vertical slice: dynamic event -> real correlator ------------------


def test_dynamic_evidence_flows_through_the_real_correlator() -> None:
    event = _event(
        operation=Operation.KEY_AGREEMENT,
        algorithm="X25519",
        parameters=DynamicParameters(curve="X25519"),
    )
    record = to_evidence(event, evidence_id="ev-6", artifact_path="app.bin")
    assert record is not None

    assets = correlate((record,), (), ())

    assert len(assets) == 1
    asset = assets[0]
    assert asset.hypothesis == SpecificAlgorithm(name="X25519")
    assert asset.confidence == Confidence.VERY_HIGH


def test_runtime_observed_outranks_a_weaker_static_finding_for_one_algorithm() -> None:
    """Architecture doc §10, rule 1 — no correlator special-casing needed:
    `RUNTIME_OBSERVED` scores VERY_HIGH in the confidence table and collapse
    escalates by max, so the merged asset lands at VERY_HIGH."""
    from cbom_binary_scanner._internal.evidence import Location, build_algorithm_evidence

    static_record = build_algorithm_evidence(
        evidence_id="static-1",
        artifact_path="app.bin",
        containment_chain=(),
        location=Location(file="app.bin"),
        algorithm=SpecificAlgorithm(name="RSA"),
        evidence_type=EvidenceType.STATIC,
        producer_module="M3",
        producer_tier=SpecificAlgorithmTier.N4_HEURISTIC,  # LOW on its own
        confidence=Confidence.LOW,
    )
    dynamic_record = to_evidence(
        _event(operation=Operation.SIGN, algorithm="RSA"),
        evidence_id="dyn-1",
        artifact_path="app.bin",
    )
    assert dynamic_record is not None

    assets = correlate((static_record, dynamic_record), (), ())

    rsa = [a for a in assets if a.hypothesis == SpecificAlgorithm(name="RSA")]
    assert len(rsa) == 1
    assert rsa[0].confidence == Confidence.VERY_HIGH
