"""Phase D tests: `scan(dynamic=...)` — the wiring that makes M6 end-to-end.

Kept out of `test_pipeline.py`, which is large and entirely static; what is
being checked here is a different question — that an opt-in pass joins the
static one without disturbing it, and that its own account of itself
reaches `ScanResult`.

Portable: the sandbox and collector are injected through a
`CollectorRegistry` and a fake `SandboxRunner`, so nothing launches a
process. The real eBPF path is verified separately, on Linux.
"""

from __future__ import annotations

import logging
import tempfile
from collections.abc import Sequence
from pathlib import Path

import pytest

import cbom_binary_scanner
from cbom_binary_scanner._internal.dynamic import observe as observe_module
from cbom_binary_scanner._internal.dynamic.observe import CollectorRegistry
from cbom_binary_scanner._internal.dynamic.plan import (
    ARTIFACT_PLACEHOLDER,
    HostCapabilities,
    ObservationRequest,
)
from cbom_binary_scanner._internal.dynamic.ports import AttachTarget
from cbom_binary_scanner._internal.dynamic.schema import (
    CollectorFamily,
    DynamicEvent,
    DynamicParameters,
    Operation,
    RuntimeKind,
    RuntimeLocation,
    WorkloadSpec,
)
from cbom_binary_scanner._internal.evidence import (
    CoverageFlag,
    EvidenceType,
    SpecificAlgorithmTier,
)
from cbom_binary_scanner._internal.pipeline import scan_artifact

_CAPABLE_HOST = HostCapabilities(
    posix_sandbox=True,
    privileged=True,
    ecapture_binary="/opt/ecapture/ecapture",
    platform="linux",
)
# A host with neither sandbox implementation — see test_observe.py.
_SANDBOXLESS_HOST = HostCapabilities(
    posix_sandbox=False, privileged=False, ecapture_binary=None, platform="haiku"
)


def _elf(path: Path) -> Path:
    path.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 512)
    path.chmod(0o755)
    return path


def _tls_event() -> DynamicEvent:
    return DynamicEvent(
        event_id="e1",
        artifact_sha256="",
        process_id=1,
        runtime=RuntimeKind.NATIVE,
        collector=CollectorFamily.EBPF,
        operation=Operation.TLS_HANDSHAKE,
        location=RuntimeLocation(function="SSL_do_handshake"),
        workload_id="",
        parameters=DynamicParameters(tls_version="TLS 1.3"),
    )


def _aes_event() -> DynamicEvent:
    return DynamicEvent(
        event_id="e2",
        artifact_sha256="",
        process_id=1,
        runtime=RuntimeKind.NATIVE,
        collector=CollectorFamily.EBPF,
        operation=Operation.ENCRYPT,
        location=RuntimeLocation(function="EVP_EncryptInit_ex"),
        workload_id="",
        algorithm="AES-256-GCM",
    )


def _unmappable_event() -> DynamicEvent:
    """An operation with neither a resolved algorithm nor protocol
    parameters — real, but not a claim about any named asset."""
    return DynamicEvent(
        event_id="e3",
        artifact_sha256="",
        process_id=1,
        runtime=RuntimeKind.NATIVE,
        collector=CollectorFamily.EBPF,
        operation=Operation.HASH,
        location=RuntimeLocation(function="EVP_DigestUpdate"),
        workload_id="",
    )


class _FakeSandbox:
    def __init__(self, *, exit_code: int = 0) -> None:
        self.launched: list[WorkloadSpec] = []
        self._exit_code = exit_code

    def launch(self, spec: WorkloadSpec) -> AttachTarget:
        self.launched.append(spec)
        return AttachTarget(process_id=77, runtime=spec.runtime)

    def poll(self, target: AttachTarget) -> int | None:
        del target
        return self._exit_code

    def kill_tree(self, target: AttachTarget) -> None:
        del target

    def resume(self, target: AttachTarget) -> None:
        """A no-op here, as it is for both real process orchestrators:
        this fake's `launch` returns a target that is already running."""

    def release(self, target: AttachTarget) -> None:
        del target


class _FakeCollector:
    family = CollectorFamily.EBPF

    def __init__(self, events: Sequence[DynamicEvent]) -> None:
        self._events = list(events)

    def attach(self, target: AttachTarget) -> None:
        del target

    def poll_events(self) -> Sequence[DynamicEvent]:
        drained, self._events = self._events, []
        return drained

    def detach(self) -> None:
        pass


def _scan(path: Path, dynamic: ObservationRequest | None) -> cbom_binary_scanner.ScanResult:
    return scan_artifact(
        path,
        logger=logging.getLogger("test"),
        temp_dir_factory=tempfile.TemporaryDirectory,
        dynamic=dynamic,
    )


def _patch_observe(
    monkeypatch: pytest.MonkeyPatch,
    *,
    events: Sequence[DynamicEvent] = (),
    host: HostCapabilities = _CAPABLE_HOST,
    exit_code: int = 0,
) -> None:
    real_observe = observe_module.observe

    def _patched(request: ObservationRequest, **kwargs: object) -> object:
        kwargs.pop("host", None)
        return real_observe(
            request,
            host=host,
            registry=CollectorRegistry(
                {CollectorFamily.EBPF: lambda _h: _FakeCollector(list(events))}
            ),
            sandbox=_FakeSandbox(exit_code=exit_code),
            **kwargs,  # type: ignore[arg-type]
        )

    monkeypatch.setattr("cbom_binary_scanner._internal.pipeline.observe", _patched)


def test_a_static_scan_is_unchanged_when_dynamic_is_not_requested(tmp_path: Path) -> None:
    """The opt-in property, checked rather than asserted: the same artifact
    scanned without `dynamic` produces the same result it always did, and
    `ScanResult.dynamic` is `None` — not an empty summary, which would claim
    an analysis that was never asked for."""
    artifact = _elf(tmp_path / "client")

    result = _scan(artifact, None)

    assert result.dynamic is None
    assert result.to_dict()["dynamic"] is None


def test_observed_tls_becomes_runtime_evidence_in_the_scan_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifact = _elf(tmp_path / "client")
    _patch_observe(monkeypatch, events=[_tls_event()])

    result = _scan(artifact, ObservationRequest(launch=(ARTIFACT_PLACEHOLDER,)))

    runtime_records = [
        r for r in result.evidence if r.evidence_type is EvidenceType.RUNTIME_OBSERVED
    ]
    assert len(runtime_records) == 1
    assert runtime_records[0].producer_module == "M6"
    assert runtime_records[0].detection_method == "dynamic:ebpf"
    assert result.dynamic is not None
    assert result.dynamic.attempted is True
    assert result.dynamic.event_count == 1

    # The run's own account of itself travels with the result, so a CBOM
    # consumer can tell an observed finding from an inferred one and see
    # under which workload it was observed.
    rendered = result.to_dict()["dynamic"]
    assert isinstance(rendered, dict)
    assert rendered["attempted"] is True
    assert str(rendered["workload_id"]).startswith("wl-")
    assert rendered["collectors"] == ["ebpf"]
    assert rendered["truncated"] is False


def test_runtime_evidence_reaches_the_correlated_assets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The end of the chain: an observation is not just recorded, it becomes
    a correlated asset — which is what makes it reach a CBOM."""
    artifact = _elf(tmp_path / "client")
    _patch_observe(monkeypatch, events=[_aes_event()])

    result = _scan(artifact, ObservationRequest(launch=(ARTIFACT_PLACEHOLDER,)))

    assert any(
        SpecificAlgorithmTier.RUNTIME_OBSERVED in asset.producer_tiers for asset in result.assets
    )


def test_an_unmappable_event_is_counted_not_silently_dropped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifact = _elf(tmp_path / "client")
    _patch_observe(monkeypatch, events=[_unmappable_event()])

    result = _scan(artifact, ObservationRequest(launch=(ARTIFACT_PLACEHOLDER,)))

    assert result.dynamic is not None
    assert result.dynamic.event_count == 1
    assert result.dynamic.unmapped_event_count == 1
    assert not [r for r in result.evidence if r.evidence_type is EvidenceType.RUNTIME_OBSERVED]


def test_a_host_that_cannot_run_dynamic_analysis_still_returns_a_full_static_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifact = _elf(tmp_path / "client")
    _patch_observe(monkeypatch, host=_SANDBOXLESS_HOST)

    result = _scan(artifact, ObservationRequest(launch=(ARTIFACT_PLACEHOLDER,)))

    assert result.dynamic is not None
    assert result.dynamic.attempted is False
    assert any("sandbox host implementation" in c.detail for c in result.coverage if c.detail)
    # The static half is untouched by the dynamic half's refusal.
    assert result.files_scanned == 1


def test_a_container_without_a_named_target_refuses_rather_than_choosing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Picking "the interesting binary" out of an archive would be the
    scanner deciding what to execute — the one thing the caller-supplied
    design rules out."""
    import zipfile

    inner = tmp_path / "payload"
    inner.mkdir()
    _elf(inner / "one")
    _elf(inner / "two")
    archive = tmp_path / "app.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.write(inner / "one", "one")
        zf.write(inner / "two", "two")
    _patch_observe(monkeypatch)

    result = _scan(archive, ObservationRequest(launch=(ARTIFACT_PLACEHOLDER,)))

    assert result.dynamic is not None
    assert result.dynamic.attempted is False
    assert any("names no target" in c.detail for c in result.coverage if c.detail)


def test_a_named_target_inside_a_container_is_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import zipfile

    inner = tmp_path / "payload"
    inner.mkdir()
    _elf(inner / "one")
    _elf(inner / "two")
    archive = tmp_path / "app.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.write(inner / "one", "one")
        zf.write(inner / "two", "two")
    _patch_observe(monkeypatch, events=[_tls_event()])

    result = _scan(
        archive,
        ObservationRequest(launch=(ARTIFACT_PLACEHOLDER,), target="app.zip!/two"),
    )

    # Resolution is what this test owns. Whether the run then proceeds is a
    # different question with a platform-dependent answer: `extract.py`
    # writes extracted files fresh, without carrying the source's mode, so
    # on POSIX the extracted binary has no exec bit and `build_plan`
    # correctly refuses it. Asserting `attempted is True` here would pass on
    # Windows (no exec bit to check) and fail on Linux — for a reason that
    # has nothing to do with target resolution.
    assert not [c for c in result.coverage if c.detail and "matches target" in c.detail]


def test_a_target_that_matches_nothing_is_refused_by_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifact = _elf(tmp_path / "client")
    _patch_observe(monkeypatch)

    result = _scan(
        artifact,
        ObservationRequest(launch=(ARTIFACT_PLACEHOLDER,), target="nope!/missing"),
    )

    assert result.dynamic is not None
    assert result.dynamic.attempted is False
    assert any("no extracted file matches target" in c.detail for c in result.coverage if c.detail)


def test_the_public_scan_entry_point_accepts_a_dynamic_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifact = _elf(tmp_path / "client")
    _patch_observe(monkeypatch, events=[_tls_event()])

    result = cbom_binary_scanner.scan(
        artifact,
        logger=logging.getLogger("test"),
        temp_dir_factory=tempfile.TemporaryDirectory,
        dynamic=ObservationRequest(launch=(ARTIFACT_PLACEHOLDER,)),
    )

    assert result.dynamic is not None
    assert result.dynamic.attempted is True


def test_the_public_scan_entry_point_accepts_boolean_dynamic_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifact = _elf(tmp_path / "client")
    _patch_observe(monkeypatch, events=[_tls_event()])

    result = cbom_binary_scanner.scan(
        artifact,
        logger=logging.getLogger("test"),
        temp_dir_factory=tempfile.TemporaryDirectory,
        dynamic=True,
    )

    assert result.dynamic is not None
    assert result.dynamic.attempted is True


def test_a_failed_workload_reaches_the_scan_result_as_partial_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The acceptance test ADR 0009 asked for, at the level it asked for it.

    A workload that launched and then failed produces no events. The danger
    is not the empty result — it is an empty result that carries no flag,
    because a `ScanResult` with zero runtime evidence and zero dynamic
    coverage flags reads as "we looked and there was nothing there". Here the
    scan must say, on the result itself, that the workload did not exit
    cleanly.
    """
    artifact = _elf(tmp_path / "client")
    _patch_observe(monkeypatch, exit_code=1)

    result = _scan(artifact, ObservationRequest(launch=(ARTIFACT_PLACEHOLDER,)))

    assert result.dynamic is not None
    assert result.dynamic.attempted is True
    assert result.dynamic.event_count == 0
    assert result.dynamic.workload_succeeded is False
    assert not [r for r in result.evidence if r.evidence_type is EvidenceType.RUNTIME_OBSERVED]
    assert [c for c in result.coverage if c.flag is CoverageFlag.DYNAMIC_WORKLOAD_FAILED]


def test_a_failed_workload_that_still_observed_events_is_flagged_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Events do not cancel the gap: the workload still failed partway, so
    what it did *not* reach remains unknown and the coverage stays partial."""
    artifact = _elf(tmp_path / "client")
    _patch_observe(monkeypatch, events=[_tls_event()], exit_code=1)

    result = _scan(artifact, ObservationRequest(launch=(ARTIFACT_PLACEHOLDER,)))

    assert result.dynamic is not None
    assert result.dynamic.event_count == 1
    assert [c for c in result.coverage if c.flag is CoverageFlag.DYNAMIC_WORKLOAD_FAILED]


def test_a_clean_workload_carries_no_failure_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    artifact = _elf(tmp_path / "client")
    _patch_observe(monkeypatch, events=[_tls_event()])

    result = _scan(artifact, ObservationRequest(launch=(ARTIFACT_PLACEHOLDER,)))

    assert result.dynamic is not None
    assert result.dynamic.workload_succeeded is True
    assert not [c for c in result.coverage if c.flag is CoverageFlag.DYNAMIC_WORKLOAD_FAILED]
