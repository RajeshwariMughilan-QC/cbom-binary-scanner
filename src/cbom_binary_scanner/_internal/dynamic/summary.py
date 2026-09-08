"""`DynamicRunSummary` — what a dynamic pass reports *about itself* to the
rest of a scan.

Separate from `DynamicCoverage` (the runner's raw per-run fact sheet) and
from `DynamicObservation` (which also carries events, lifecycle records and
the audit trail) because this is the only one of the three that belongs on a
`ScanResult`: it is small, serializable, free of collector internals, and
answers the question a CBOM consumer actually asks — *was anything observed
at runtime, under what workload, and can I trust the answer to be complete?*

Kept in its own module rather than in `observe.py` so `result.py` can import
it without pulling in the orchestrator and the eBPF collector — a
`ScanResult` must stay constructible anywhere, including on a host where no
dynamic analysis could ever run.
"""

from __future__ import annotations

from dataclasses import dataclass

from cbom_binary_scanner._internal.dynamic.coverage import DynamicCoverage


@dataclass(frozen=True)
class DynamicRunSummary:
    """`attempted=False` means no workload executed at all; every other field
    then carries its neutral value and says nothing. The distinction matters
    more than any single count: an un-run analysis and a run that observed
    nothing are different claims, and a CBOM that blurs them is claiming
    coverage it does not have.
    """

    attempted: bool
    workload_id: str | None = None
    collectors: tuple[str, ...] = ()
    event_count: int = 0
    dropped_event_count: int = 0
    # Events that were observed and validated but map to no named
    # cryptographic asset — an operation with neither a resolved algorithm
    # nor any protocol parameter (see `normalize.to_evidence`, which returns
    # `None` for exactly this case rather than inventing a hypothesis). A
    # real observation, counted here so it is not silently invisible; no
    # `CoverageFlag` is misused to represent it.
    unmapped_event_count: int = 0
    truncated: bool = False
    agent_crashed: bool = False
    workload_succeeded: bool = False
    duration_seconds: float = 0.0
    instrumentation_version: str | None = None

    @classmethod
    def not_attempted(cls) -> DynamicRunSummary:
        return cls(attempted=False)

    @classmethod
    def from_coverage(
        cls, coverage: DynamicCoverage, *, unmapped_event_count: int = 0
    ) -> DynamicRunSummary:
        return cls(
            attempted=True,
            workload_id=coverage.workload_id,
            collectors=coverage.collectors_attached,
            event_count=coverage.event_count,
            dropped_event_count=coverage.dropped_event_count,
            unmapped_event_count=unmapped_event_count,
            truncated=coverage.truncated,
            agent_crashed=coverage.agent_crashed,
            workload_succeeded=coverage.workload_succeeded,
            duration_seconds=coverage.duration_seconds,
            instrumentation_version=coverage.instrumentation_version,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "attempted": self.attempted,
            "workload_id": self.workload_id,
            "collectors": list(self.collectors),
            "event_count": self.event_count,
            "dropped_event_count": self.dropped_event_count,
            "unmapped_event_count": self.unmapped_event_count,
            "truncated": self.truncated,
            "agent_crashed": self.agent_crashed,
            "workload_succeeded": self.workload_succeeded,
            "duration_seconds": self.duration_seconds,
            "instrumentation_version": self.instrumentation_version,
        }
