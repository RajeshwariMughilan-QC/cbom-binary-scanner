"""`DynamicRunSummary`: what a dynamic pass reports about itself on a `ScanResult`.

Smaller than `DynamicCoverage` and `DynamicObservation`; it answers "was
anything observed, under what workload, and is it complete?". In its own
module so `result.py` can import it without the orchestrator or collectors.
"""

from __future__ import annotations

from dataclasses import dataclass

from cbom_binary_scanner._internal.dynamic.coverage import DynamicCoverage


@dataclass(frozen=True)
class DynamicRunSummary:
    """Summary of the dynamic pass.

    `attempted=False` means nothing ran and other fields are neutral; this is
    different from a run that observed nothing.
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
