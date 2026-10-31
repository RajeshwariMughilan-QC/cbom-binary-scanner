"""`observe()`: run a validated plan and return everything it produced.

Glue only: `plan.build_plan` decides whether and what, `runner.DefaultWorkloadRunner`
runs the lifecycle, `coverage.coverage_flags_for` produces coverage records.
This module picks collectors and guarantees a run that never happened is
reported: every early return carries a `CoverageRecord` (unprivileged host,
refused plan, unregistered collector, failed launch).

Collectors come from `CollectorRegistry`, so adding one is a registration.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path

from cbom_binary_scanner._internal.dynamic.collectors.ebpf_native import EbpfNativeCollector
from cbom_binary_scanner._internal.dynamic.collectors.frida_native import FridaNativeCollector
from cbom_binary_scanner._internal.dynamic.coverage import DynamicCoverage, coverage_flags_for
from cbom_binary_scanner._internal.dynamic.devices import (
    ConstrainedDeviceRunner,
    DeviceKind,
    DeviceUnavailable,
    FridaDeviceRunner,
    constraints_for,
    open_device,
)
from cbom_binary_scanner._internal.dynamic.hooks import libraries_for_platform
from cbom_binary_scanner._internal.dynamic.orchestrator import (
    AuditRecord,
    LifecycleRecord,
    PosixProcessOrchestrator,
    SandboxPolicy,
    hash_file,
)
from cbom_binary_scanner._internal.dynamic.orchestrator_windows import (
    WindowsProcessOrchestrator,
)
from cbom_binary_scanner._internal.dynamic.plan import (
    DEFAULT_POLICY,
    DynamicPlan,
    HostCapabilities,
    ObservationRequest,
    build_plan,
)
from cbom_binary_scanner._internal.dynamic.ports import Collector, SandboxRunner
from cbom_binary_scanner._internal.dynamic.runner import (
    DefaultWorkloadRunner,
    WorkloadRunResult,
)
from cbom_binary_scanner._internal.dynamic.schema import (
    CollectorFamily,
    DynamicEvent,
    WorkloadSpec,
)
from cbom_binary_scanner._internal.evidence import (
    CoverageFlag,
    CoverageRecord,
    EvidenceRecord,
)

CollectorFactory = Callable[[HostCapabilities], Collector]


class CollectorRegistry:
    """Map `CollectorFamily` -> factory taking the host (so factories can use host facts)."""

    def __init__(self, factories: Mapping[CollectorFamily, CollectorFactory] | None = None):
        self._factories: dict[CollectorFamily, CollectorFactory] = dict(factories or {})

    def register(self, family: CollectorFamily, factory: CollectorFactory) -> None:
        self._factories[family] = factory

    @classmethod
    def default(cls) -> CollectorRegistry:
        """Registry with eBPF and Frida.

        Unregistered families are refused by name, never substituted. Frida is not
        a fallback for a failed eBPF attach."""
        return cls(
            {
                CollectorFamily.EBPF: _build_ebpf_collector,
                CollectorFamily.FRIDA: _build_frida_collector,
            }
        )

    def build(
        self, families: tuple[CollectorFamily, ...], host: HostCapabilities
    ) -> tuple[tuple[Collector, ...], tuple[CoverageRecord, ...]]:
        """Build collectors: `(collectors, refusals)`.

        Families that cannot be built are refused; the run continues with the rest."""
        collectors: list[Collector] = []
        refusals: list[CoverageRecord] = []
        for family in families:
            factory = self._factories.get(family)
            if factory is None:
                refusals.append(
                    CoverageRecord(
                        flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED,
                        detail=f"no collector implementation registered for {family.value}",
                    )
                )
                continue
            try:
                collectors.append(factory(host))
            except ValueError as exc:
                refusals.append(
                    CoverageRecord(
                        flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED,
                        detail=f"collector {family.value} could not be built: {exc}",
                    )
                )
        return tuple(collectors), tuple(refusals)


def _build_ebpf_collector(host: HostCapabilities) -> Collector:
    if host.ecapture_binary is None:
        msg = "$ECAPTURE_BINARY is not set"
        raise ValueError(msg)
    return EbpfNativeCollector(host.ecapture_binary)


def _sandbox_for(host: HostCapabilities, request: ObservationRequest) -> SandboxRunner:
    """The sandbox this host provides. Only called after `build_plan` accepted the run."""
    policy = _policy_for(request)
    if host.posix_sandbox:
        return PosixProcessOrchestrator(policy)
    return WindowsProcessOrchestrator(policy)


def _device_sandbox_for(
    host: HostCapabilities, request: ObservationRequest
) -> tuple[SandboxRunner | None, tuple[CoverageRecord, ...]]:
    """A spawn-gating runner and any coverage cost of using it.

    Returns `(None, refusals)` if the device cannot be opened. A local device is
    constrained after spawn (job object / `prlimit`); a phone cannot be, and the
    record says which limits are missing.
    """
    assert request.device is not None
    try:
        device = open_device(request.device)
    except DeviceUnavailable as exc:
        return None, (CoverageRecord(flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED, detail=str(exc)),)

    constraints = (
        constraints_for(host.platform) if request.device.kind is DeviceKind.LOCAL else None
    )
    if constraints is not None:
        return (
            ConstrainedDeviceRunner(device, constraints=constraints, policy=_policy_for(request)),
            (),
        )

    return FridaDeviceRunner(device), (
        CoverageRecord(
            flag=CoverageFlag.DYNAMIC_SANDBOX_LIMITS_UNAVAILABLE,
            detail=(
                f"spawn-gated run on a {request.device.kind.value} device: its processes "
                "cannot be constrained from this host, so no CPU, memory or process limit "
                "applies and kill_tree reaches the target but not its descendants"
            ),
        ),
    )


def _build_frida_collector(host: HostCapabilities) -> Collector:
    """Build the Frida collector.

    Re-checks that frida is installed, since an injected registry can bypass the plan."""
    if not host.frida_available:
        msg = "the optional 'frida' package is not installed"
        raise ValueError(msg)
    # The host decides which libraries are worth instrumenting: CNG exists
    # only on Windows, and hooks that can never resolve would fill a coverage
    # record with "missing" entries that say nothing about the target.
    return FridaNativeCollector(
        libraries=libraries_for_platform(host.platform),
        java_bridge_source=_read_java_bridge(host),
    )


def _read_java_bridge(host: HostCapabilities) -> str | None:
    """The operator's compiled `frida-java-bridge`, if named.

    Unreadable counts as absent; the agent reports `DYNAMIC_JAVA_BRIDGE_UNAVAILABLE`
    and native observations still run.
    """
    if host.frida_java_bridge is None:
        return None
    try:
        return Path(host.frida_java_bridge).read_text(encoding="utf-8")
    except OSError:
        return None


@dataclass(frozen=True)
class DynamicObservation:
    """Complete output of one `observe()` call.

    `run is None` means nothing ran (refused, no collector, launch failed);
    `coverage` always says why.
    """

    events: tuple[DynamicEvent, ...]
    coverage: tuple[CoverageRecord, ...]
    plan: DynamicPlan
    run: DynamicCoverage | None = None
    lifecycle: tuple[LifecycleRecord, ...] = ()
    audit: AuditRecord | None = None

    @property
    def attempted(self) -> bool:
        """True if a workload actually ran (even if it observed nothing)."""
        return self.run is not None

    def to_dict(self) -> dict[str, object]:
        return {
            "events": [e.to_dict() for e in self.events],
            "coverage": [c.to_dict() for c in self.coverage],
            "attempted": self.attempted,
            "run": None if self.run is None else self.run.to_dict(),
            "lifecycle": [record.to_dict() for record in self.lifecycle],
            "audit": None if self.audit is None else self.audit.to_dict(),
        }


def observe(
    request: ObservationRequest,
    *,
    artifact_path: Path,
    sandbox_root: Path,
    artifact_sha256: str | None = None,
    evidence: tuple[EvidenceRecord, ...] = (),
    host: HostCapabilities | None = None,
    registry: CollectorRegistry | None = None,
    sandbox: SandboxRunner | None = None,
) -> DynamicObservation:
    """Run `request` against `artifact_path` and report what was observed.

    - `sandbox_root`: bounds what may be launched (see `plan.build_plan`).
    - `artifact_sha256`: computed if omitted.
    - `evidence`: static records, used to tell static linking from a missing library.
    - `host`, `registry`, `sandbox`: injectable; a POSIX orchestrator is never
      built on a host that cannot run one.

    Never raises for an un-runnable target; `coverage` says why.
    """
    resolved_host = host if host is not None else HostCapabilities.detect()
    sha256 = artifact_sha256 if artifact_sha256 is not None else hash_file(str(artifact_path))

    plan = build_plan(
        request,
        artifact_path=artifact_path,
        sandbox_root=sandbox_root,
        artifact_sha256=sha256,
        evidence=evidence,
        host=resolved_host,
    )
    if not plan.runnable:
        return DynamicObservation(events=(), coverage=_refusals_of(plan), plan=plan)

    resolved_registry = registry if registry is not None else CollectorRegistry.default()
    events: list[DynamicEvent] = []
    coverage: list[CoverageRecord] = list(plan.refusals)

    resolved_sandbox: SandboxRunner
    if sandbox is not None:
        resolved_sandbox = sandbox
    elif request.device is not None:
        device_sandbox, device_refusals = _device_sandbox_for(resolved_host, request)
        coverage.extend(device_refusals)
        if device_sandbox is None:
            # A device that could not be opened is a run that never
            # happened, and says so — never an empty result that reads as
            # "observed nothing".
            return DynamicObservation(events=(), coverage=tuple(coverage), plan=plan)
        resolved_sandbox = device_sandbox
    else:
        resolved_sandbox = _sandbox_for(resolved_host, request)

    lifecycle: list[LifecycleRecord] = []
    last_run: DynamicCoverage | None = None
    last_audit: AuditRecord | None = None

    for spec in plan.specs:
        # Collectors are built per spec, not once: a `Collector` is stateful
        # (an attached process, a buffer, a temp keylog path) and `detach`
        # is terminal, so reusing one across workloads would attach a
        # collector that had already been torn down.
        collectors, build_refusals = resolved_registry.build(request.collectors, resolved_host)
        coverage.extend(build_refusals)
        if not collectors:
            coverage.append(
                CoverageRecord(
                    flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED,
                    detail=f"no collector could be built for workload {spec.workload_id}",
                )
            )
            continue

        result = _run_one(spec, collectors, resolved_sandbox, plan, request, sha256, coverage)
        coverage.extend(_java_bridge_flags(collectors))
        if result is None:
            continue
        events.extend(result.events)
        lifecycle.extend(result.lifecycle)
        coverage.extend(coverage_flags_for(result.coverage))
        coverage.extend(_workload_failure_flags(result.coverage))
        last_run = result.coverage
        last_audit = result.audit

    return DynamicObservation(
        events=tuple(events),
        coverage=tuple(coverage),
        plan=plan,
        run=last_run,
        lifecycle=tuple(lifecycle),
        audit=last_audit,
    )


def _java_bridge_flags(collectors: tuple[Collector, ...]) -> tuple[CoverageRecord, ...]:
    """Coverage record when the agent found no reachable Java VM.

    Read with `getattr`, since only Java-bridge collectors have this fact.
    """
    records: list[CoverageRecord] = []
    for collector in collectors:
        if getattr(collector, "java_unavailable", False):
            records.append(
                CoverageRecord(
                    flag=CoverageFlag.DYNAMIC_JAVA_BRIDGE_UNAVAILABLE,
                    detail=(
                        f"collector {collector.family.value} found no reachable Java VM; "
                        "managed-runtime crypto was not observed"
                    ),
                )
            )
    return tuple(records)


def _workload_failure_flags(run: DynamicCoverage) -> tuple[CoverageRecord, ...]:
    """Flag a workload that launched and then failed as partial coverage (ADR 0009).

    Otherwise it would reach the CBOM as "observed, nothing found". Timeouts are
    already flagged `DYNAMIC_TIMEOUT_TRUNCATED` and are not flagged again.
    """
    if run.workload_succeeded or run.truncated:
        return ()
    return (
        CoverageRecord(
            flag=CoverageFlag.DYNAMIC_WORKLOAD_FAILED,
            detail=f"workload {run.workload_id} did not exit cleanly",
        ),
    )


def _run_one(
    spec: WorkloadSpec,
    collectors: tuple[Collector, ...],
    sandbox: SandboxRunner,
    plan: DynamicPlan,
    request: ObservationRequest,
    artifact_sha256: str,
    coverage: list[CoverageRecord],
) -> WorkloadRunResult | None:
    """Run one workload; a launch `OSError` becomes a coverage record.

    Caught here because it happens before any collector or cleanup exists.
    """
    runner = DefaultWorkloadRunner(
        sandbox,
        artifact_sha256=artifact_sha256,
        launched_by=request.launched_by,
        module_hint=plan.module_hint,
    )
    try:
        return runner.run_workload(spec, collectors)
    except OSError as exc:
        coverage.append(
            CoverageRecord(
                flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED,
                detail=f"workload {spec.workload_id} could not be launched: {exc}",
            )
        )
        return None


def _policy_for(request: ObservationRequest) -> SandboxPolicy:
    """The caller's policy, or the default with its budget set to the request's timeout."""
    if request.policy is not None:
        return request.policy
    return replace(DEFAULT_POLICY, wall_clock_timeout_seconds=float(request.timeout_seconds))


def _refusals_of(plan: DynamicPlan) -> tuple[CoverageRecord, ...]:
    """A refused plan's reasons, with a fallback record so the list is never empty."""
    if plan.refusals:
        return plan.refusals
    return (
        CoverageRecord(
            flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED,
            detail="the observation plan produced no runnable workload",
        ),
    )
