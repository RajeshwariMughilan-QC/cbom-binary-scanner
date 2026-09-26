"""Phase A tests: the collector lifecycle, exercised entirely through the
`ports.py` protocols with fakes.

Portable on purpose — no `resource`, no `os.setsid`, no eBPF, so unlike
`test_orchestrator.py` these run on every host including Windows. The whole
point of `runner.py` taking its sandbox and collectors through protocols is
that attach failures, agent crashes, deduplication, drop counting,
truncation and cleanup ordering are testable without a Linux kernel.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace

import pytest

from cbom_binary_scanner._internal.dynamic.ports import (
    AttachTarget,
    Collector,
    CollectorAttachError,
    SandboxRunner,
    WorkloadRunner,
)
from cbom_binary_scanner._internal.dynamic.runner import (
    DefaultWorkloadRunner,
    _DedupIndex,
)
from cbom_binary_scanner._internal.dynamic.schema import (
    CollectorFamily,
    DynamicEvent,
    DynamicParameters,
    Operation,
    RuntimeKind,
    RuntimeLocation,
    WorkloadSpec,
)

_ARTIFACT_SHA = "a" * 64


def _spec(*, timeout_seconds: int = 5, workload_id: str = "wl-1") -> WorkloadSpec:
    return WorkloadSpec(
        workload_id=workload_id,
        launch=("/bin/true",),
        timeout_seconds=timeout_seconds,
    )


def _event(
    *,
    function: str = "SSL_do_handshake",
    module_path: str | None = "/usr/lib/libssl.so.3",
    tls_version: str | None = "TLS 1.3",
    occurrence_count: int = 1,
    event_id: str = "e1",
) -> DynamicEvent:
    """A collector-shaped event: `artifact_sha256`/`workload_id` blank, the
    way `collectors/ebpf_native.py` actually emits them."""
    return DynamicEvent(
        event_id=event_id,
        artifact_sha256="",
        process_id=1234,
        runtime=RuntimeKind.NATIVE,
        collector=CollectorFamily.EBPF,
        operation=Operation.TLS_HANDSHAKE,
        location=RuntimeLocation(function=function, module_path=module_path),
        workload_id="",
        parameters=DynamicParameters(tls_version=tls_version),
        occurrence_count=occurrence_count,
    )


class _FakeSandbox:
    """Structurally a `ports.SandboxRunner`. `exit_after_polls=None` means
    the target never exits on its own, which is how the truncation path is
    reached without waiting on a real clock."""

    def __init__(self, *, exit_after_polls: int | None = 1, return_code: int = 0) -> None:
        self.resumed: list[int] = []
        self._exit_after_polls = exit_after_polls
        self._return_code = return_code
        self.poll_count = 0
        self.launched: list[WorkloadSpec] = []
        self.killed: list[int] = []
        self.released: list[int] = []

    def launch(self, spec: WorkloadSpec) -> AttachTarget:
        self.launched.append(spec)
        return AttachTarget(process_id=4321, runtime=spec.runtime)

    def poll(self, target: AttachTarget) -> int | None:
        del target
        self.poll_count += 1
        if self._exit_after_polls is None or self.poll_count < self._exit_after_polls:
            return None
        return self._return_code

    def kill_tree(self, target: AttachTarget) -> None:
        self.killed.append(target.process_id)

    def resume(self, target: AttachTarget) -> None:
        """Recorded, not ignored: the ordering of resume relative to
        attach is the spawn-gating guarantee, and a fake that silently
        accepted it could not prove the runner gets it right."""
        self.resumed.append(target.process_id)

    def release(self, target: AttachTarget) -> None:
        self.released.append(target.process_id)


class _FakeCollector:
    """Yields one scripted batch of events per `poll_events` call, then
    nothing. Records what it was attached to and whether it was detached."""

    def __init__(
        self,
        batches: Sequence[Sequence[DynamicEvent]] = (),
        *,
        family: CollectorFamily = CollectorFamily.EBPF,
    ) -> None:
        self.family = family
        self._batches = list(batches)
        self.attached_to: AttachTarget | None = None
        self.detach_count = 0

    def attach(self, target: AttachTarget) -> None:
        self.attached_to = target

    def poll_events(self) -> Sequence[DynamicEvent]:
        if not self._batches:
            return ()
        return self._batches.pop(0)

    def detach(self) -> None:
        self.detach_count += 1


class _UnattachableCollector(_FakeCollector):
    def attach(self, target: AttachTarget) -> None:
        del target
        msg = "no CAP_BPF"
        raise CollectorAttachError(msg)


class _CrashingCollector(_FakeCollector):
    def poll_events(self) -> Sequence[DynamicEvent]:
        msg = "agent died"
        raise RuntimeError(msg)


class _UndetachableCollector(_FakeCollector):
    def detach(self) -> None:
        self.detach_count += 1
        msg = "detach exploded"
        raise RuntimeError(msg)


def _runner(sandbox: _FakeSandbox, **kwargs: object) -> DefaultWorkloadRunner:
    params: dict[str, object] = {
        "artifact_sha256": _ARTIFACT_SHA,
        "poll_interval_seconds": 0.0,
        "launched_by": "tests",
    }
    params.update(kwargs)
    return DefaultWorkloadRunner(sandbox, **params)  # type: ignore[arg-type]


def test_runner_satisfies_the_workload_runner_port() -> None:
    runner: WorkloadRunner = _runner(_FakeSandbox())
    assert runner.run(_spec(), ()) == ()


def test_the_fakes_satisfy_the_ports_they_stand_in_for() -> None:
    # Structural conformance, checked by mypy at these annotations — if a
    # fake drifts from the protocol the tests stop proving anything about
    # the real implementations.
    sandbox: SandboxRunner = _FakeSandbox()
    collector: Collector = _FakeCollector()
    assert sandbox.poll(AttachTarget(process_id=1, runtime=RuntimeKind.NATIVE)) == 0
    assert collector.poll_events() == ()


def test_events_are_stamped_with_workload_and_artifact_identity() -> None:
    collector = _FakeCollector([[_event()]])
    result = _runner(_FakeSandbox()).run_workload(_spec(workload_id="wl-42"), [collector])

    assert len(result.events) == 1
    assert result.events[0].artifact_sha256 == _ARTIFACT_SHA
    assert result.events[0].workload_id == "wl-42"


def test_repeated_observations_fold_into_one_event_with_a_rising_count() -> None:
    repeated = [_event(event_id="a"), _event(event_id="b"), _event(event_id="c")]
    collector = _FakeCollector([repeated])
    result = _runner(_FakeSandbox()).run_workload(_spec(), [collector])

    assert len(result.events) == 1
    assert result.events[0].occurrence_count == 3
    # `event_count` reports observations including repeats, not distinct events.
    assert result.coverage.event_count == 3
    assert result.coverage.dropped_event_count == 0


def test_distinct_observations_are_kept_separately() -> None:
    collector = _FakeCollector([[_event(function="SSL_read"), _event(function="SSL_write")]])
    result = _runner(_FakeSandbox()).run_workload(_spec(), [collector])

    assert {e.location.function for e in result.events} == {"SSL_read", "SSL_write"}
    assert result.coverage.entry_points_invoked == ("SSL_read", "SSL_write")


def test_distinct_events_beyond_capacity_are_dropped_and_counted() -> None:
    batch = [_event(function=f"fn_{i}") for i in range(5)]
    collector = _FakeCollector([batch])
    result = _runner(_FakeSandbox(), max_distinct_events=2).run_workload(_spec(), [collector])

    assert len(result.events) == 2
    assert result.coverage.dropped_event_count == 3


def test_attach_failure_is_recorded_and_the_other_collectors_still_run() -> None:
    failing = _UnattachableCollector(family=CollectorFamily.EBPF)
    working = _FakeCollector([[_event()]], family=CollectorFamily.FRIDA)
    result = _runner(_FakeSandbox()).run_workload(_spec(), [failing, working])

    assert len(result.events) == 1
    assert result.coverage.collectors_attached == ("frida",)
    assert len(result.coverage.attach_failures) == 1
    assert "no CAP_BPF" in result.coverage.attach_failures[0]
    # A collector that never attached is never detached either.
    assert failing.detach_count == 0
    assert working.detach_count == 1


def test_a_crashing_agent_is_flagged_and_stops_being_polled() -> None:
    crashing = _CrashingCollector(family=CollectorFamily.FRIDA)
    healthy = _FakeCollector([[_event()]], family=CollectorFamily.EBPF)
    sandbox = _FakeSandbox(exit_after_polls=3)
    result = _runner(sandbox).run_workload(_spec(), [crashing, healthy])

    assert result.coverage.agent_crashed is True
    # Crashed once, dropped from the poll set — not once per cycle.
    crash_records = [r for r in result.lifecycle if r.event.value == "DYNAMIC_AGENT_CRASHED"]
    assert len(crash_records) == 1
    # The healthy collector's events survive its sibling's crash.
    assert len(result.events) == 1


def test_the_target_is_always_killed_and_released_even_when_detach_raises() -> None:
    sandbox = _FakeSandbox()
    collector = _UndetachableCollector([[_event()]])
    result = _runner(sandbox).run_workload(_spec(), [collector])

    assert collector.detach_count == 1
    assert sandbox.killed == [4321]
    assert sandbox.released == [4321]
    assert len(result.events) == 1


def test_a_launch_that_never_exits_is_truncated_not_reported_as_success() -> None:
    sandbox = _FakeSandbox(exit_after_polls=None)
    result = _runner(sandbox).run_workload(_spec(timeout_seconds=0), [_FakeCollector()])

    assert result.coverage.truncated is True
    assert result.coverage.workload_succeeded is False
    assert sandbox.killed == [4321]
    assert [r.event.value for r in result.lifecycle][-1] == "DYNAMIC_TIMEOUT"


def test_a_clean_exit_is_never_reported_as_truncated() -> None:
    result = _runner(_FakeSandbox(return_code=0)).run_workload(_spec(), [_FakeCollector()])

    assert result.coverage.truncated is False
    assert result.coverage.workload_succeeded is True


def test_a_nonzero_exit_is_not_success_but_is_not_truncated_either() -> None:
    result = _runner(_FakeSandbox(return_code=3)).run_workload(_spec(), [_FakeCollector()])

    assert result.coverage.truncated is False
    assert result.coverage.workload_succeeded is False


def test_module_hint_reaches_the_collector() -> None:
    collector = _FakeCollector()
    _runner(_FakeSandbox(), module_hint="/usr/lib/libssl.so.3").run_workload(_spec(), [collector])

    assert collector.attached_to is not None
    assert collector.attached_to.module_hint == "/usr/lib/libssl.so.3"


def test_modules_loaded_reports_only_modules_seen_in_events() -> None:
    collector = _FakeCollector([[_event(module_path=None), _event(function="SSL_read")]])
    result = _runner(_FakeSandbox()).run_workload(_spec(), [collector])

    assert result.coverage.modules_loaded == ("/usr/lib/libssl.so.3",)


def test_hook_families_are_left_empty_rather_than_mirroring_collectors() -> None:
    result = _runner(_FakeSandbox()).run_workload(_spec(), [_FakeCollector()])

    assert result.coverage.collectors_attached == ("ebpf",)
    assert result.coverage.hook_families_loaded == ()


def test_audit_record_names_who_ran_what() -> None:
    result = _runner(_FakeSandbox()).run_workload(_spec(workload_id="wl-9"), [])

    assert result.audit.workload_id == "wl-9"
    assert result.audit.artifact_sha256 == _ARTIFACT_SHA
    assert result.audit.launched_by == "tests"
    assert result.audit.command == ("/bin/true",)


def test_lifecycle_sequence_of_a_normal_run() -> None:
    result = _runner(_FakeSandbox()).run_workload(_spec(), [_FakeCollector()])

    assert [r.event.value for r in result.lifecycle] == [
        "DYNAMIC_STARTED",
        "PROCESS_LAUNCHED",
        "COLLECTOR_ATTACHED",
        "PROCESS_RESUMED",
        "PROCESS_EXITED",
    ]


def test_the_target_is_resumed_only_after_every_collector_has_attached() -> None:
    """The spawn-gating guarantee, asserted on ordering rather than on the
    call happening at all.

    With a gated sandbox the window between launch and resume is the only
    time the target cannot run unobserved, so resuming even one collector
    early reopens exactly the race the gate exists to close — measured on
    Windows in phase F2, where a CNG provider opened in that window left
    every later operation permanently unnameable.
    """
    sandbox = _FakeSandbox()
    order: list[str] = []

    class _OrderRecordingCollector(_FakeCollector):
        def attach(self, target: AttachTarget) -> None:
            order.append("attach")
            super().attach(target)

    original_resume = sandbox.resume

    def _record_resume(target: AttachTarget) -> None:
        order.append("resume")
        original_resume(target)

    sandbox.resume = _record_resume  # type: ignore[method-assign]

    _runner(sandbox).run_workload(_spec(), [_OrderRecordingCollector(), _OrderRecordingCollector()])

    assert order == ["attach", "attach", "resume"]


def test_a_gated_target_is_resumed_even_when_every_collector_failed_to_attach() -> None:
    """Otherwise an attach failure becomes a timeout: the target stays held
    at its entry point until the wall-clock budget kills it, and the run
    reports truncation instead of the attach failure that actually
    happened."""
    sandbox = _FakeSandbox()

    class _RefusingCollector(_FakeCollector):
        def attach(self, target: AttachTarget) -> None:
            msg = "no"
            raise CollectorAttachError(msg)

    result = _runner(sandbox).run_workload(_spec(), [_RefusingCollector()])

    assert sandbox.resumed
    assert result.coverage.attach_failures


def test_state_does_not_leak_between_runs_of_one_runner() -> None:
    runner = _runner(_FakeSandbox(exit_after_polls=1))
    first = runner.run_workload(_spec(), [_UnattachableCollector()])
    second = runner.run_workload(_spec(), [_FakeCollector([[_event()]])])

    assert len(first.coverage.attach_failures) == 1
    assert second.coverage.attach_failures == ()
    assert second.coverage.agent_crashed is False


def test_dedup_index_rejects_a_non_positive_capacity() -> None:
    with pytest.raises(ValueError, match="capacity must be positive"):
        _DedupIndex(0)


def test_dedup_index_increments_by_the_incoming_occurrence_count() -> None:
    index = _DedupIndex(4)
    index.add(_event(occurrence_count=2))
    index.add(_event(occurrence_count=5))

    assert index.observation_count == 7


def test_events_that_differ_only_in_parameters_are_distinct_observations() -> None:
    base = _event()
    other = replace(base, parameters=DynamicParameters(tls_version="TLS 1.2"))
    index = _DedupIndex(4)
    index.add(base)
    index.add(other)

    assert len(index.events()) == 2
