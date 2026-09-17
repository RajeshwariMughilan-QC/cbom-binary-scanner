"""Dynamic-run coverage — the record that makes "not observed" interpretable
instead of a shrug (architecture doc §10, M6.10; merged plan Phase 6).

`DynamicCoverage` is the raw, per-run fact sheet a `ports.WorkloadRunner`
produces. `coverage_flags_for` turns it into the `evidence.CoverageFlag`
entries the rest of the pipeline already knows how to carry — the same
honesty-contract mechanism M0-M5 use, not a parallel one.
"""

from __future__ import annotations

from dataclasses import dataclass

from cbom_binary_scanner._internal.evidence import CoverageFlag, CoverageRecord


@dataclass(frozen=True)
class DynamicCoverage:
    """What actually happened during one dynamic-analysis run of one
    target. Every field is a fact about the run itself, not an inference —
    the interpretation rules below are the only place facts turn into
    conclusions, and they deliberately conclude very little.
    """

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
    """The `evidence.CoverageFlag` records a `DynamicCoverage` implies.

    Interpretation rules (architecture doc §10, carried forward exactly):
    a hook that fired promotes a finding elsewhere (not this function's
    concern — that's the correlator's job once `normalize.py` exists); a
    hook that stayed silent supports no conclusion at all and gets no flag
    here; only genuine gaps in the run itself — an attach failure, a
    killed-on-budget truncation, a crashed agent, a dropped event — are
    flagged. A failed workload is reported as partial, not absent, coverage —
    but by `observe._workload_failure_flags`, one level up, which knows the
    run is being merged into a `ScanResult` and that an unflagged empty
    result there would read as "observed, nothing found" (ADR 0009).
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
