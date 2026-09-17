"""`observe()` — the opt-in entry point that runs a validated plan and hands
back everything the run produced.

Composition only: `plan.build_plan` decides *whether and what*,
`runner.DefaultWorkloadRunner` does the lifecycle, `coverage.coverage_flags_for`
turns run facts into the honesty-contract records the rest of the pipeline
already speaks. This module's own job is the seam between them, plus the two
things neither of those can own — choosing collector implementations, and
guaranteeing that a run which never happened is reported as such.

That guarantee is the module's reason to exist. Every early return here
carries a `CoverageRecord` explaining itself: an unprivileged host, a
refused plan, a collector family nobody registered, a workload that would
not start. `DynamicObservation` with no events and no coverage is not a
shape this function can produce.

Collector choice goes through `CollectorRegistry` rather than a branch on
`CollectorFamily`, so adding Frida or the CLR profiler is a registration —
`observe()` and `runner.py` do not learn a new name.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path

from cbom_binary_scanner._internal.dynamic.collectors.ebpf_native import EbpfNativeCollector
from cbom_binary_scanner._internal.dynamic.coverage import DynamicCoverage, coverage_flags_for
from cbom_binary_scanner._internal.dynamic.orchestrator import (
    AuditRecord,
    LifecycleRecord,
    PosixProcessOrchestrator,
    SandboxPolicy,
    hash_file,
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
    """Maps a `CollectorFamily` to something that can build one, given the
    host. The host argument is what lets a factory close over
    host-discovered facts (the eCapture binary path, a Frida server port)
    without `observe()` knowing which facts which collector needs."""

    def __init__(self, factories: Mapping[CollectorFamily, CollectorFactory] | None = None):
        self._factories: dict[CollectorFamily, CollectorFactory] = dict(factories or {})

    def register(self, family: CollectorFamily, factory: CollectorFactory) -> None:
        self._factories[family] = factory

    @classmethod
    def default(cls) -> CollectorRegistry:
        """Only eBPF today — the one collector that exists. A family absent
        here is refused by name at `build`, never silently substituted with
        another implementation that would observe different things and
        report them under the same coverage record."""
        return cls({CollectorFamily.EBPF: _build_ebpf_collector})

    def build(
        self, families: tuple[CollectorFamily, ...], host: HostCapabilities
    ) -> tuple[tuple[Collector, ...], tuple[CoverageRecord, ...]]:
        """Returns `(collectors, refusals)`. A family with no factory, or a
        factory that cannot build on this host, is a refusal — the run
        proceeds with whichever collectors *did* build, exactly as
        `runner.py` proceeds past a collector that failed to attach."""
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


@dataclass(frozen=True)
class DynamicObservation:
    """One `observe()` call's complete output.

    `run is None` means no workload was executed — the plan was refused, no
    collector could be built, or the launch itself failed. `coverage` always
    says which, so the difference between "ran and saw nothing" and "never
    ran" is never left to the reader's inference.
    """

    events: tuple[DynamicEvent, ...]
    coverage: tuple[CoverageRecord, ...]
    plan: DynamicPlan
    run: DynamicCoverage | None = None
    lifecycle: tuple[LifecycleRecord, ...] = ()
    audit: AuditRecord | None = None

    @property
    def attempted(self) -> bool:
        """Whether a workload actually ran. Distinct from `bool(events)`: a
        run that attached cleanly and observed nothing is still a run, and
        its silence is evidence in a way a refusal's silence is not."""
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

    `sandbox_root` bounds what may be launched (see `plan.build_plan`).
    `artifact_sha256` is hashed from the artifact when omitted — the caller
    can pass one it already computed rather than re-reading the file.
    `evidence` is the static pass's records, used only to decide whether a
    missing shared object means static linking.

    `host`, `registry` and `sandbox` are injected rather than constructed
    unconditionally, following this package's existing "caller owns policy"
    convention (`scan`'s `logger`/`temp_dir_factory`) — and because a real
    `PosixProcessOrchestrator` must not be built on a host that has already
    been found incapable of running one.

    Never raises for an un-runnable target: that is a `DynamicObservation`
    whose `coverage` says why.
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
    resolved_sandbox = (
        sandbox if sandbox is not None else PosixProcessOrchestrator(_policy_for(request))
    )

    events: list[DynamicEvent] = []
    coverage: list[CoverageRecord] = list(plan.refusals)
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


def _workload_failure_flags(run: DynamicCoverage) -> tuple[CoverageRecord, ...]:
    """The integration half of `coverage.coverage_flags_for`.

    That function reports only gaps in the run's *mechanics* and leaves
    `workload_succeeded` as a bare fact for its caller — correct there, and
    asserted on purpose by its own tests. This is the caller, and the place
    ADR 0009's open acceptance criterion names: a workload that launched and
    then failed exercised an unknown fraction of its crypto paths, so its
    silence is partial coverage, not absence. Left unflagged it would reach a
    CBOM as "observed, nothing found".

    A truncated run is already explained by `DYNAMIC_TIMEOUT_TRUNCATED`, and
    is not re-flagged here — one outcome, one flag.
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
    """One workload, with launch failure turned into a coverage record.

    A launch that fails (`OSError` — the executable disappeared between
    planning and running, an exec-format error the magic bytes didn't catch)
    happens before any collector attached and before the runner's own
    cleanup can engage, so it is caught here rather than inside the runner,
    where there would be no target to clean up.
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
    """The caller's policy, or the conservative default with its wall-clock
    budget aligned to the request's own timeout — a default policy whose
    budget contradicted the request would silently cap it."""
    if request.policy is not None:
        return request.policy
    return replace(DEFAULT_POLICY, wall_clock_timeout_seconds=float(request.timeout_seconds))


def _refusals_of(plan: DynamicPlan) -> tuple[CoverageRecord, ...]:
    """A refused plan always explains itself. The fallback record exists so
    that a future check which forgets to append a reason still cannot
    produce a silently empty coverage list — the one outcome this module
    promises is impossible."""
    if plan.refusals:
        return plan.refusals
    return (
        CoverageRecord(
            flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED,
            detail="the observation plan produced no runnable workload",
        ),
    )
