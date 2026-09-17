"""Tests for dynamic-run coverage recording and its mapping onto the shared
`evidence.CoverageFlag` vocabulary."""

from __future__ import annotations

from cbom_binary_scanner._internal.dynamic.coverage import DynamicCoverage, coverage_flags_for
from cbom_binary_scanner._internal.evidence import CoverageFlag


def _make_coverage(**overrides: object) -> DynamicCoverage:
    defaults: dict[str, object] = {
        "workload_id": "checkout-flow",
        "entry_points_invoked": (),
        "process_tree": (1234,),
        "modules_loaded": ("libcrypto.so.3",),
        "collectors_attached": ("ebpf",),
        "hook_families_loaded": ("openssl",),
        "event_count": 3,
        "dropped_event_count": 0,
        "attach_failures": (),
        "agent_crashed": False,
        "truncated": False,
        "duration_seconds": 4.2,
        "instrumentation_version": "ecapture-v2.5.2",
        "workload_succeeded": True,
    }
    defaults.update(overrides)
    return DynamicCoverage(**defaults)  # type: ignore[arg-type]


def test_clean_run_produces_no_flags() -> None:
    assert coverage_flags_for(_make_coverage()) == ()


def test_truncated_run_is_never_silently_indistinguishable_from_clean() -> None:
    coverage = _make_coverage(truncated=True, duration_seconds=180.0)
    flags = coverage_flags_for(coverage)
    assert any(record.flag == CoverageFlag.DYNAMIC_TIMEOUT_TRUNCATED for record in flags)


def test_attach_failure_is_reported_per_failure() -> None:
    coverage = _make_coverage(attach_failures=("libssl.so.1.1", "libcrypto.so.1.1"))
    flags = coverage_flags_for(coverage)
    attach_flags = [r for r in flags if r.flag == CoverageFlag.DYNAMIC_ATTACH_FAILED]
    assert {r.detail for r in attach_flags} == {"libssl.so.1.1", "libcrypto.so.1.1"}


def test_agent_crash_is_flagged() -> None:
    flags = coverage_flags_for(_make_coverage(agent_crashed=True))
    assert any(record.flag == CoverageFlag.DYNAMIC_AGENT_CRASHED for record in flags)


def test_dropped_events_are_flagged_with_count_not_silently_lost() -> None:
    flags = coverage_flags_for(_make_coverage(dropped_event_count=7))
    dropped = [r for r in flags if r.flag == CoverageFlag.DYNAMIC_EVENT_DROPPED]
    assert len(dropped) == 1
    assert dropped[0].detail == "7"


def test_failed_workload_alone_produces_no_flag_here() -> None:
    # A failed workload is a fact for the correlator to treat as "partial
    # coverage" (architecture doc §10) — this function only flags gaps in
    # the run's own mechanics (attach/timeout/crash/drop), not workload
    # outcome, so a failed-but-otherwise-clean run intentionally yields no
    # flag from this function alone. The flag itself is emitted one level
    # up, by `observe._workload_failure_flags` — see
    # `test_observe.py::test_a_failed_workload_is_flagged_as_partial_coverage`.
    assert coverage_flags_for(_make_coverage(workload_succeeded=False)) == ()


def test_coverage_round_trips_to_plain_types() -> None:
    coverage = _make_coverage()
    as_dict = coverage.to_dict()
    assert as_dict["process_tree"] == [1234]
    assert as_dict["modules_loaded"] == ["libcrypto.so.3"]
