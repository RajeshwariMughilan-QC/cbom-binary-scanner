"""Dynamic-run coverage: what makes "not observed" interpretable (architecture doc §10).

A `ports.WorkloadRunner` produces `DynamicCoverage`; `coverage_flags_for`
turns it into ordinary `evidence.CoverageFlag` records.
"""

from __future__ import annotations

from dataclasses import dataclass

from cbom_binary_scanner._internal.evidence import CoverageFlag, CoverageRecord


@dataclass(frozen=True)
class DynamicCoverage:
    """Facts about one dynamic run. Interpreted only by `coverage_flags_for`."""

    workload_id: str
    entry_points_invoked: tuple[str, ...]
    process_tree: tuple[int, ...]
    modules_loaded: tuple[str, ...]
    collectors_attached: tuple[str, ...]  # CollectorFamily.value per hook that fired
    hook_families_loaded: tuple[str, ...]
    event_count: int
    dropped_event_count: int
    attach_failures: tuple[str, ...]  # module/hook identifiers that failed to attach
    agent_crashed: bool
    truncated: bool  # killed on budget, distinct from exiting on its own
    duration_seconds: float
    instrumentation_version: str
    workload_succeeded: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "workload_id": self.workload_id,
            "entry_points_invoked": list(self.entry_points_invoked),
            "process_tree": list(self.process_tree),
            "modules_loaded": list(self.modules_loaded),
            "collectors_attached": list(self.collectors_attached),
            "hook_families_loaded": list(self.hook_families_loaded),
            "event_count": self.event_count,
            "dropped_event_count": self.dropped_event_count,
            "attach_failures": list(self.attach_failures),
            "agent_crashed": self.agent_crashed,
            "truncated": self.truncated,
            "duration_seconds": self.duration_seconds,
            "instrumentation_version": self.instrumentation_version,
            "workload_succeeded": self.workload_succeeded,
        }


def coverage_flags_for(coverage: DynamicCoverage) -> tuple[CoverageRecord, ...]:
    """Coverage flags implied by `coverage`.

    Rules (architecture doc §10):
    - A hook that fired: handled by the correlator, not here.
    - A hook that stayed silent: no conclusion, no flag.
    - Run gaps (attach failure, budget kill, agent crash, dropped events): flagged.
    A failed workload is flagged as partial by `observe._workload_failure_flags` (ADR 0009).
    """
    flags: list[CoverageRecord] = []
    for failure in coverage.attach_failures:
        flags.append(CoverageRecord(flag=CoverageFlag.DYNAMIC_ATTACH_FAILED, detail=failure))
    if coverage.truncated:
        flags.append(
            CoverageRecord(
                flag=CoverageFlag.DYNAMIC_TIMEOUT_TRUNCATED,
                detail=f"killed after {coverage.duration_seconds}s",
            )
        )
    if coverage.agent_crashed:
        flags.append(CoverageRecord(flag=CoverageFlag.DYNAMIC_AGENT_CRASHED))
    if coverage.dropped_event_count > 0:
        flags.append(
            CoverageRecord(
                flag=CoverageFlag.DYNAMIC_EVENT_DROPPED,
                detail=str(coverage.dropped_event_count),
            )
        )
    return tuple(flags)
