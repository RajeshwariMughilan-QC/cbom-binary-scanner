"""Phase 1 exit-gate tests for the dynamic-analysis event contract."""

from __future__ import annotations

import json

import pytest

from cbom_binary_scanner._internal.dynamic.schema import (
    CollectorFamily,
    DynamicEvent,
    DynamicParameters,
    Operation,
    RuntimeKind,
    RuntimeLocation,
    WorkloadSpec,
)
from cbom_binary_scanner._internal.evidence import InvokedStatus


def _make_event(**overrides: object) -> DynamicEvent:
    defaults: dict[str, object] = {
        "event_id": "runtime-001",
        "artifact_sha256": "a" * 64,
        "process_id": 1234,
        "runtime": RuntimeKind.NATIVE,
        "collector": CollectorFamily.EBPF,
        "operation": Operation.SIGN,
        "location": RuntimeLocation(function="EVP_DigestSignInit", module_path="libcrypto.so.3"),
        "workload_id": "api-signing-test",
    }
    defaults.update(overrides)
    return DynamicEvent(**defaults)  # type: ignore[arg-type]


@pytest.mark.parametrize("operation", list(Operation))
def test_every_operation_is_representable(operation: Operation) -> None:
    event = _make_event(operation=operation)
    round_tripped = json.loads(json.dumps(event.to_dict()))
    assert round_tripped["operation"] == operation.value


def test_algorithm_defaults_to_none_never_guessed() -> None:
    event = _make_event()
    assert event.algorithm is None
    assert event.to_dict()["algorithm"] is None


def test_parameters_default_to_all_nullable() -> None:
    event = _make_event()
    assert event.parameters == DynamicParameters()
    assert event.to_dict()["parameters"] == {
        "key_size_bits": None,
        "curve": None,
        "group": None,
        "mode": None,
        "padding": None,
        "hash_algorithm": None,
        "kdf_name": None,
        "tls_version": None,
        "cipher_suite": None,
        "provider": None,
    }


def test_observation_status_defaults_to_observed() -> None:
    event = _make_event()
    assert event.observation_status == InvokedStatus.OBSERVED


def test_dedup_key_ignores_occurrence_count() -> None:
    first = _make_event(occurrence_count=1)
    second = _make_event(occurrence_count=5)
    assert first.dedup_key() == second.dedup_key()


def test_dedup_key_distinguishes_different_locations() -> None:
    first = _make_event(location=RuntimeLocation(function="EVP_DigestSignInit"))
    second = _make_event(location=RuntimeLocation(function="EVP_PKEY_derive"))
    assert first.dedup_key() != second.dedup_key()


def test_runtime_location_round_trips() -> None:
    location = RuntimeLocation(
        function="ECDH_compute_key",
        return_address="0x7f1234",
        stack_id="stable-hash-1",
        module_path="libcrypto.so.3",
        module_sha256="b" * 64,
    )
    round_tripped = json.loads(json.dumps(location.to_dict()))
    assert round_tripped == {
        "function": "ECDH_compute_key",
        "return_address": "0x7f1234",
        "stack_id": "stable-hash-1",
        "module_path": "libcrypto.so.3",
        "module_sha256": "b" * 64,
    }


def test_workload_spec_stub_tls_is_the_default_peer() -> None:
    spec = WorkloadSpec(
        workload_id="checkout-flow",
        launch=("app.exe", "--integration-test", "checkout"),
        timeout_seconds=180,
    )
    assert spec.peer == "stub-tls"


def test_workload_spec_round_trips_environment_as_dict() -> None:
    spec = WorkloadSpec(
        workload_id="checkout-flow",
        launch=("app.exe",),
        timeout_seconds=60,
        environment=(("CBOM_TEST_MODE", "1"),),
    )
    round_tripped = json.loads(json.dumps(spec.to_dict()))
    assert round_tripped["environment"] == {"CBOM_TEST_MODE": "1"}


def test_workload_spec_runtime_defaults_to_native() -> None:
    spec = WorkloadSpec(workload_id="w1", launch=("bin",), timeout_seconds=10)
    assert spec.runtime == RuntimeKind.NATIVE
    assert spec.to_dict()["runtime"] == "native"


def test_workload_spec_is_hashable_and_immutable() -> None:
    spec = WorkloadSpec(workload_id="w1", launch=("bin",), timeout_seconds=10)
    hash(spec)  # must not raise — every field is a tuple/str/int, never a list/dict
    with pytest.raises(AttributeError):
        spec.timeout_seconds = 20  # type: ignore[misc]
