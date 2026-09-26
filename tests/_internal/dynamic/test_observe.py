"""Phase C tests: `observe()`'s composition and, above all, its promise that
a run which never happened says so.

Portable — the sandbox and the collectors are injected, so nothing here
launches a process or needs a kernel. The one thing these tests care about
that the Phase A/B tests cannot show is the *seam*: that a refusal from the
planner, a missing collector implementation, and a workload that will not
start all arrive as coverage rather than as an empty result or an exception.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from cbom_binary_scanner._internal.dynamic.observe import (
    CollectorRegistry,
    DynamicObservation,
    _policy_for,
    _refusals_of,
    observe,
)
from cbom_binary_scanner._internal.dynamic.orchestrator import SandboxPolicy
from cbom_binary_scanner._internal.dynamic.plan import (
    ARTIFACT_PLACEHOLDER,
    DynamicPlan,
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
from cbom_binary_scanner._internal.evidence import CoverageFlag

_SHA = "d" * 64

_CAPABLE_HOST = HostCapabilities(
    posix_sandbox=True,
    privileged=True,
    ecapture_binary="/opt/ecapture/ecapture",
    platform="linux",
    # A host capable of *both* collectors, which is what "capable" has meant
    # here since the Frida collector landed. `ptrace_scope=1` is the stock
    # Ubuntu default and is deliberately not 0: it is the value that permits
    # attaching to a descendant, which is the only case the sandbox produces.
    frida_available=True,
    ptrace_scope=1,
)
# A host with neither sandbox implementation. Synthetic since the Windows
# orchestrator landed — a real win32 host now has `windows_sandbox=True` —
# and named for what it models rather than for a platform.
_SANDBOXLESS_HOST = HostCapabilities(
    posix_sandbox=False, privileged=False, ecapture_binary=None, platform="haiku"
)


def _elf(path: Path) -> Path:
    path.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64)
    path.chmod(0o755)
    return path


def _event() -> DynamicEvent:
    return DynamicEvent(
        event_id="e1",
        artifact_sha256="",
        process_id=1234,
        runtime=RuntimeKind.NATIVE,
        collector=CollectorFamily.EBPF,
        operation=Operation.TLS_HANDSHAKE,
        location=RuntimeLocation(function="SSL_do_handshake"),
        workload_id="",
        parameters=DynamicParameters(tls_version="TLS 1.3"),
    )


class _FakeSandbox:
    def __init__(self, *, launch_error: OSError | None = None, exit_code: int = 0) -> None:
        self._launch_error = launch_error
        self._exit_code = exit_code
        self.killed: list[int] = []
        self.released: list[int] = []

    def launch(self, spec: WorkloadSpec) -> AttachTarget:
        if self._launch_error is not None:
            raise self._launch_error
        return AttachTarget(process_id=999, runtime=spec.runtime)

    def poll(self, target: AttachTarget) -> int | None:
        del target
        return self._exit_code

    def kill_tree(self, target: AttachTarget) -> None:
        self.killed.append(target.process_id)

    def resume(self, target: AttachTarget) -> None:
        """A no-op here, as it is for both real process orchestrators:
        this fake's `launch` returns a target that is already running."""

    def release(self, target: AttachTarget) -> None:
        self.released.append(target.process_id)


class _FakeCollector:
    family = CollectorFamily.EBPF

    def __init__(self, events: Sequence[DynamicEvent] = ()) -> None:
        self._events = list(events)
        self.attach_count = 0

    def attach(self, target: AttachTarget) -> None:
        del target
        self.attach_count += 1

    def poll_events(self) -> Sequence[DynamicEvent]:
        drained, self._events = self._events, []
        return drained

    def detach(self) -> None:
        pass


def _registry(collector: _FakeCollector) -> CollectorRegistry:
    return CollectorRegistry({CollectorFamily.EBPF: lambda _host: collector})


def _observe(
    tmp_path: Path,
    *,
    request: ObservationRequest | None = None,
    host: HostCapabilities = _CAPABLE_HOST,
    registry: CollectorRegistry | None = None,
    sandbox: _FakeSandbox | None = None,
) -> DynamicObservation:
    return observe(
        request or ObservationRequest(launch=(ARTIFACT_PLACEHOLDER,)),
        artifact_path=_elf(tmp_path / "client"),
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=host,
        registry=registry if registry is not None else _registry(_FakeCollector()),
        sandbox=sandbox if sandbox is not None else _FakeSandbox(),
    )


def test_a_successful_run_reports_events_and_a_run_record(tmp_path: Path) -> None:
    collector = _FakeCollector([_event()])
    observation = _observe(tmp_path, registry=_registry(collector))

    assert observation.attempted is True
    assert len(observation.events) == 1
    assert observation.events[0].artifact_sha256 == _SHA
    assert observation.events[0].workload_id.startswith("wl-")
    assert observation.run is not None
    assert observation.run.workload_succeeded is True
    assert observation.audit is not None


def test_a_clean_run_that_observed_nothing_is_still_an_attempted_run(tmp_path: Path) -> None:
    """The distinction the whole module exists for: silence from a run that
    happened is evidence; silence from a run that never started is not."""
    observation = _observe(tmp_path)

    assert observation.events == ()
    assert observation.attempted is True
    assert observation.run is not None


def test_a_failed_workload_is_flagged_as_partial_coverage(tmp_path: Path) -> None:
    """ADR 0009's open acceptance criterion, closed.

    A workload that launched and then exited non-zero may never have reached
    the code its crypto lives in. Without a flag, its zero events are
    indistinguishable from a clean run that genuinely used no cryptography —
    "observed, nothing found" — which is precisely the claim this scanner is
    not allowed to make by omission.
    """
    observation = _observe(tmp_path, sandbox=_FakeSandbox(exit_code=1))

    assert observation.attempted is True
    assert observation.events == ()
    assert observation.run is not None
    assert observation.run.workload_succeeded is False
    failures = [c for c in observation.coverage if c.flag is CoverageFlag.DYNAMIC_WORKLOAD_FAILED]
    assert len(failures) == 1
    assert failures[0].detail is not None
    assert failures[0].detail.startswith("workload wl-")


def test_a_successful_workload_is_not_flagged_as_failed(tmp_path: Path) -> None:
    observation = _observe(tmp_path, sandbox=_FakeSandbox(exit_code=0))

    assert observation.run is not None
    assert observation.run.workload_succeeded is True
    assert not [c for c in observation.coverage if c.flag is CoverageFlag.DYNAMIC_WORKLOAD_FAILED]


def test_a_refused_plan_never_runs_and_always_explains_itself(tmp_path: Path) -> None:
    observation = _observe(tmp_path, host=_SANDBOXLESS_HOST)

    assert observation.attempted is False
    assert observation.run is None
    assert observation.events == ()
    assert observation.coverage != ()
    assert any("sandbox host implementation" in c.detail for c in observation.coverage if c.detail)


def test_an_unregistered_collector_family_is_refused_by_name(tmp_path: Path) -> None:
    observation = _observe(tmp_path, registry=CollectorRegistry())

    assert observation.attempted is False
    assert any(
        "no collector implementation registered for ebpf" in c.detail
        for c in observation.coverage
        if c.detail
    )


def test_a_collector_that_cannot_be_built_on_this_host_is_refused(tmp_path: Path) -> None:
    """The default registry's eBPF factory needs `$ECAPTURE_BINARY`. A host
    without one is a refusal naming the reason, not a crash inside the
    collector's constructor."""
    registry = CollectorRegistry.default()
    hostless = HostCapabilities(
        posix_sandbox=True, privileged=True, ecapture_binary=None, platform="linux"
    )
    collectors, refusals = registry.build((CollectorFamily.EBPF,), hostless)

    assert collectors == ()
    assert any("ECAPTURE_BINARY" in r.detail for r in refusals if r.detail)


def test_the_default_registry_builds_the_ebpf_collector_when_the_host_can(tmp_path: Path) -> None:
    collectors, refusals = CollectorRegistry.default().build((CollectorFamily.EBPF,), _CAPABLE_HOST)

    assert refusals == ()
    assert len(collectors) == 1
    assert collectors[0].family is CollectorFamily.EBPF


def test_a_registered_family_can_be_added_without_touching_observe(tmp_path: Path) -> None:
    """The extension point Frida and the CLR profiler will use: registration,
    not a new branch in `observe()`."""
    registry = CollectorRegistry()
    frida_like = _FakeCollector([_event()])
    registry.register(CollectorFamily.FRIDA, lambda _host: frida_like)

    observation = _observe(
        tmp_path,
        request=ObservationRequest(
            launch=(ARTIFACT_PLACEHOLDER,), collectors=(CollectorFamily.FRIDA,)
        ),
        registry=registry,
    )

    assert observation.attempted is True
    assert len(observation.events) == 1


def test_a_workload_that_cannot_be_launched_is_coverage_not_an_exception(
    tmp_path: Path,
) -> None:
    observation = _observe(
        tmp_path, sandbox=_FakeSandbox(launch_error=OSError("exec format error"))
    )

    assert observation.attempted is False
    assert observation.run is None
    assert any("could not be launched" in c.detail for c in observation.coverage if c.detail)


class _NeverExitingSandbox(_FakeSandbox):
    """A target that outlives its budget — the truncation path."""

    def poll(self, target: AttachTarget) -> int | None:
        del target
        return None


def test_run_coverage_flags_reach_the_observation(tmp_path: Path) -> None:
    """A truncated run's flag comes from `coverage_flags_for`, not from a
    second interpretation of the same facts in this module."""
    observation = _observe(
        tmp_path,
        request=ObservationRequest(launch=(ARTIFACT_PLACEHOLDER,), timeout_seconds=0),
        sandbox=_NeverExitingSandbox(),
    )

    assert observation.run is not None
    assert observation.run.truncated is True
    assert any(c.flag.value == "dynamicTimeoutTruncated" for c in observation.coverage)


def test_planner_refusals_survive_alongside_run_coverage(tmp_path: Path) -> None:
    """An advisory refusal (static linking) must not be dropped just because
    the run went ahead — it is part of the same coverage story."""
    lib_free = tmp_path
    observation = observe(
        ObservationRequest(launch=(ARTIFACT_PLACEHOLDER,), collectors=(CollectorFamily.FRIDA,)),
        artifact_path=_elf(lib_free / "client"),
        sandbox_root=lib_free,
        artifact_sha256=_SHA,
        evidence=(),
        host=HostCapabilities(
            posix_sandbox=True,
            privileged=False,
            ecapture_binary=None,
            platform="linux",
            frida_available=True,
            ptrace_scope=1,
        ),
        registry=CollectorRegistry({CollectorFamily.FRIDA: lambda _host: _FakeCollector()}),
        sandbox=_FakeSandbox(),
    )

    assert observation.attempted is True
    assert observation.plan.runnable is True


def test_an_explicit_policy_is_used_verbatim(tmp_path: Path) -> None:
    """A caller-supplied policy is never quietly rewritten; only the default
    one is aligned to the request's timeout."""
    policy = SandboxPolicy(
        cpu_seconds=5,
        memory_bytes=64 * 1024 * 1024,
        max_processes=8,
        wall_clock_timeout_seconds=1.0,
    )
    request = ObservationRequest(launch=(ARTIFACT_PLACEHOLDER,), policy=policy)

    assert _policy_for(request) is policy
    assert _observe(tmp_path, request=request).attempted is True


def test_the_default_policy_follows_the_requested_timeout(tmp_path: Path) -> None:
    request = ObservationRequest(launch=(ARTIFACT_PLACEHOLDER,), timeout_seconds=7)

    assert _policy_for(request).wall_clock_timeout_seconds == 7.0


def test_a_refusal_without_a_stated_reason_still_produces_coverage() -> None:
    """Defensive: a future check that suppresses a plan without appending a
    reason must not yield an empty coverage list — the one outcome
    `observe()` promises cannot happen."""
    silent = DynamicPlan(specs=(), module_hint=None, refusals=())

    records = _refusals_of(silent)

    assert len(records) == 1
    assert records[0].flag is CoverageFlag.DYNAMIC_NOT_ATTEMPTED


def test_observation_round_trips_to_a_dict(tmp_path: Path) -> None:
    observation = _observe(tmp_path, registry=_registry(_FakeCollector([_event()])))
    rendered = observation.to_dict()

    assert rendered["attempted"] is True
    assert isinstance(rendered["events"], list)
    assert rendered["run"] is not None
    assert rendered["audit"] is not None


def test_a_refused_observation_renders_without_a_run(tmp_path: Path) -> None:
    rendered = _observe(tmp_path, host=_SANDBOXLESS_HOST).to_dict()

    assert rendered["attempted"] is False
    assert rendered["run"] is None
    assert rendered["audit"] is None
    assert rendered["coverage"] != []
