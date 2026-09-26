"""The collector lifecycle — the `ports.WorkloadRunner` implementation that
turns a launched sandbox process plus a set of attached collectors into
validated events and an honest `DynamicCoverage` fact sheet.

This is the piece M6 was missing: `orchestrator.py` could launch and kill a
process, and `collectors/ebpf_native.py` could produce events, but nothing
attached one to the other, stamped the workload/artifact identity a
collector cannot know, or reported what the run actually covered. Its
`instrumentation_version` of `"orchestrator-only (no collector attached)"`
is exactly the gap this module closes.

Deliberately **portable**, unlike `orchestrator.py` and the eBPF collector:
it touches the sandbox and the collectors only through the `ports.py`
protocols, so the whole lifecycle — attach failures, agent crashes,
deduplication, drop counting, truncation, cleanup ordering — is exercisable
with fakes on any OS. Only the real eBPF path underneath it is Linux-only.
It therefore stays in the portable coverage aggregate and must not be added
to `pyproject.toml`'s or `.coveragerc.dynamic`'s module lists.

Failure policy, stated once here because it is the module's whole character:
a run degrades, it does not abort. A collector that fails to attach is
recorded as an attach failure and the run continues with the rest; a
collector that raises mid-poll is recorded as a crashed agent and dropped
from the poll set, but the events it already produced are kept and the
remaining collectors keep running. Every one of those outcomes reaches the
caller as a `DynamicCoverage` fact, never as a silently shorter event list.
"""

from __future__ import annotations

import contextlib
import time
from collections.abc import Sequence
from dataclasses import dataclass, replace

from cbom_binary_scanner._internal.dynamic.coverage import DynamicCoverage
from cbom_binary_scanner._internal.dynamic.orchestrator import (
    AuditRecord,
    LifecycleEvent,
    LifecycleRecord,
)
from cbom_binary_scanner._internal.dynamic.ports import (
    AttachTarget,
    Collector,
    CollectorAttachError,
    SandboxRunner,
)
from cbom_binary_scanner._internal.dynamic.schema import DynamicEvent, WorkloadSpec

# How long the poll loop sleeps between cycles. Small enough that a
# short-lived workload's exit is noticed promptly, large enough that idling
# on a long run costs nothing measurable. Tests inject `0.0`.
DEFAULT_POLL_INTERVAL_SECONDS = 0.05

# Ceiling on *distinct* observations retained from one run. Repeats never
# consume it (see `_DedupIndex`), so this bounds genuinely different
# call-site/parameter combinations — a number a real target reaches only
# when something has gone wrong, at which point the drop count says so.
DEFAULT_MAX_DISTINCT_EVENTS = 4096

INSTRUMENTATION_VERSION = "DefaultWorkloadRunner/1"


class _DedupIndex:
    """Capacity-bounded, keyed index over `DynamicEvent.dedup_key()`, folding
    repeats into a rising `occurrence_count`.

    Not `orchestrator.BoundedEventChannel`, deliberately: that is a queue,
    so a chatty repeated observation would consume capacity and evict
    genuinely distinct ones — the opposite of what a coverage record should
    preserve. Same honesty contract though (drop, never block or grow
    unbounded; count what was dropped), applied to a keyed structure.
    """

    def __init__(self, capacity: int) -> None:
        if capacity <= 0:
            msg = f"capacity must be positive, got {capacity}"
            raise ValueError(msg)
        self._capacity = capacity
        self._events: dict[tuple[object, ...], DynamicEvent] = {}
        self._dropped_count = 0

    def add(self, event: DynamicEvent) -> None:
        key = event.dedup_key()
        existing = self._events.get(key)
        if existing is not None:
            # Increment by the incoming count, not by one: a collector may
            # already have deduplicated on its own side, and folding such an
            # event in as a single occurrence would undercount it.
            self._events[key] = replace(
                existing, occurrence_count=existing.occurrence_count + event.occurrence_count
            )
            return
        if len(self._events) >= self._capacity:
            self._dropped_count += 1
            return
        self._events[key] = event

    def events(self) -> tuple[DynamicEvent, ...]:
        """First-seen order (dict insertion order) — reproducible across
        runs of the same workload, which matters for diffing two scans."""
        return tuple(self._events.values())

    @property
    def dropped_count(self) -> int:
        return self._dropped_count

    @property
    def observation_count(self) -> int:
        """Total observations including repeats, distinct from
        `len(events())` — `DynamicCoverage.event_count` reports this one."""
        return sum(event.occurrence_count for event in self._events.values())


@dataclass(frozen=True)
class WorkloadRunResult:
    """Everything one run produced. `run()` returns only the events, to match
    `ports.WorkloadRunner` exactly; `run_workload()` returns this, because
    coverage, lifecycle and audit are facts the caller needs and a
    protocol-shaped return would drop on the floor. Same "protocol-exact
    method plus a richer sibling" split `PosixProcessOrchestrator` already
    uses for `launch`/`run_workload`."""

    events: tuple[DynamicEvent, ...]
    coverage: DynamicCoverage
    lifecycle: tuple[LifecycleRecord, ...]
    audit: AuditRecord


@dataclass
class _RunState:
    """Mutable bookkeeping for one run. Local to `run_workload`, never
    instance state — a `DefaultWorkloadRunner` is reusable across runs, and
    leaking one run's attach failures into the next would be a silent
    correctness bug in exactly the records that exist to be trusted."""

    index: _DedupIndex
    attached: list[Collector]
    attach_failures: list[str]
    collectors_attached: list[str]
    records: list[LifecycleRecord]
    agent_crashed: bool = False


class DefaultWorkloadRunner:
    """Implements `ports.WorkloadRunner` structurally.

    `artifact_sha256` and `module_hint` are constructor arguments rather than
    per-run ones because they describe the target being observed, which is
    fixed for the lifetime of one plan entry — the runner is constructed per
    target by `observe()`, not shared across artifacts.
    """

    def __init__(
        self,
        sandbox: SandboxRunner,
        *,
        artifact_sha256: str,
        launched_by: str = "unknown",
        module_hint: str | None = None,
        poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS,
        max_distinct_events: int = DEFAULT_MAX_DISTINCT_EVENTS,
        instrumentation_version: str = INSTRUMENTATION_VERSION,
    ) -> None:
        self._sandbox = sandbox
        self._artifact_sha256 = artifact_sha256
        self._launched_by = launched_by
        self._module_hint = module_hint
        self._poll_interval_seconds = poll_interval_seconds
        self._max_distinct_events = max_distinct_events
        self._instrumentation_version = instrumentation_version

    def run(self, spec: WorkloadSpec, collectors: Sequence[Collector]) -> Sequence[DynamicEvent]:
        """`ports.WorkloadRunner.run`. Prefer `run_workload` — this shape
        discards the coverage record, and "no events" without it is exactly
        the un-interpretable answer M6.10 exists to prevent."""
        return self.run_workload(spec, collectors).events

    def run_workload(
        self, spec: WorkloadSpec, collectors: Sequence[Collector]
    ) -> WorkloadRunResult:
        audit = AuditRecord(
            workload_id=spec.workload_id,
            artifact_sha256=self._artifact_sha256,
            launched_by=self._launched_by,
            started_at_unix=time.time(),
            command=spec.launch,
        )
        state = _RunState(
            index=_DedupIndex(self._max_distinct_events),
            attached=[],
            attach_failures=[],
            collectors_attached=[],
            records=[LifecycleRecord(LifecycleEvent.DYNAMIC_STARTED, detail=spec.workload_id)],
        )

        started_at = time.monotonic()
        target = self._sandbox.launch(spec)
        state.records.append(
            LifecycleRecord(LifecycleEvent.PROCESS_LAUNCHED, detail=str(target.process_id))
        )

        return_code: int | None = None
        truncated = False
        try:
            self._attach_all(collectors, target, spec, state)
            # Between attach and poll, never before attach: a spawn-gating
            # sandbox holds the target at its entry point precisely so the
            # hooks are in place first. Called even when every collector
            # failed to attach — a gated target left unresumed would hang
            # until the wall-clock budget killed it, turning an attach
            # failure into a timeout and hiding the real cause.
            self._sandbox.resume(target)
            state.records.append(
                LifecycleRecord(LifecycleEvent.PROCESS_RESUMED, detail=str(target.process_id))
            )
            return_code, truncated = self._poll_until_done(target, spec, state, started_at)
            # One last drain after the target is gone: a collector that
            # buffers (eCapture's line-oriented stdout does) can still be
            # holding the most interesting event of the run.
            self._collect_once(state, spec.workload_id)
        finally:
            self._cleanup(target, state)

        duration_seconds = time.monotonic() - started_at
        events = state.index.events()
        coverage = self._coverage_for(
            spec,
            target,
            state,
            events,
            truncated=truncated,
            return_code=return_code,
            duration_seconds=duration_seconds,
        )
        return WorkloadRunResult(
            events=events,
            coverage=coverage,
            lifecycle=tuple(state.records),
            audit=audit,
        )

    def _attach_all(
        self,
        collectors: Sequence[Collector],
        target: AttachTarget,
        spec: WorkloadSpec,
        state: _RunState,
    ) -> None:
        """Attach each collector independently. A failure is recorded and
        skipped, never propagated — one collector unable to attach (no
        privilege, no matching offset table, target already exited) must not
        cost the run whatever the others could still observe."""
        hinted = replace(target, runtime=spec.runtime, module_hint=self._module_hint)
        for collector in collectors:
            try:
                collector.attach(hinted)
            except CollectorAttachError as exc:
                detail = f"{collector.family.value}: {exc}"
                state.attach_failures.append(detail)
                state.records.append(
                    LifecycleRecord(LifecycleEvent.DYNAMIC_ATTACH_FAILED, detail=detail)
                )
                continue
            state.attached.append(collector)
            state.collectors_attached.append(collector.family.value)
            state.records.append(
                LifecycleRecord(LifecycleEvent.COLLECTOR_ATTACHED, detail=collector.family.value)
            )

    def _poll_until_done(
        self,
        target: AttachTarget,
        spec: WorkloadSpec,
        state: _RunState,
        started_at: float,
    ) -> tuple[int | None, bool]:
        """Returns `(return_code, truncated)`. Collectors are polled before
        the exit check on every cycle, so events produced in the same cycle
        the target exits in are not lost to the loop's own ordering."""
        deadline = started_at + spec.timeout_seconds
        while True:
            self._collect_once(state, spec.workload_id)
            return_code = self._sandbox.poll(target)
            if return_code is not None:
                state.records.append(
                    LifecycleRecord(LifecycleEvent.PROCESS_EXITED, detail=str(return_code))
                )
                return return_code, False
            if time.monotonic() >= deadline:
                state.records.append(
                    LifecycleRecord(
                        LifecycleEvent.DYNAMIC_TIMEOUT,
                        detail=f"killed after {spec.timeout_seconds}s",
                    )
                )
                return None, True
            time.sleep(self._poll_interval_seconds)

    def _collect_once(self, state: _RunState, workload_id: str) -> None:
        """Drain every attached collector once, stamping and folding what
        comes back. A collector raising anything at all here is treated as a
        crashed agent: it is dropped from the poll set (a crashed agent
        polled repeatedly would spam the lifecycle log with one failure) and
        flagged, while its already-collected events stay."""
        crashed: list[Collector] = []
        for collector in state.attached:
            try:
                polled = collector.poll_events()
            except Exception as exc:  # an agent is untrusted input; see docstring
                state.agent_crashed = True
                crashed.append(collector)
                state.records.append(
                    LifecycleRecord(
                        LifecycleEvent.DYNAMIC_AGENT_CRASHED,
                        detail=f"{collector.family.value}: {exc}",
                    )
                )
                continue
            for event in polled:
                state.index.add(self._stamp(event, workload_id))
        for collector in crashed:
            state.attached.remove(collector)

    def _stamp(self, event: DynamicEvent, workload_id: str) -> DynamicEvent:
        """Fill in the workload/artifact identity a `Collector` structurally
        cannot know — it sees a PID, not which artifact of which scan that
        PID belongs to. `collectors/ebpf_native.py` leaves both blank and
        documents that this step is responsible for them."""
        return replace(event, artifact_sha256=self._artifact_sha256, workload_id=workload_id)

    def _cleanup(self, target: AttachTarget, state: _RunState) -> None:
        """Detach every collector, then kill the whole tree, then release the
        handle — in that order, and on every path including an exception.
        Detaching first gives a collector the chance to remove its probes
        from a still-live process; a collector that raises on detach is
        suppressed rather than allowed to skip the kill, because leaving a
        sandboxed process alive is the worse failure."""
        for collector in state.attached:
            with contextlib.suppress(Exception):
                collector.detach()
        self._sandbox.kill_tree(target)
        self._sandbox.release(target)

    def _coverage_for(
        self,
        spec: WorkloadSpec,
        target: AttachTarget,
        state: _RunState,
        events: tuple[DynamicEvent, ...],
        *,
        truncated: bool,
        return_code: int | None,
        duration_seconds: float,
    ) -> DynamicCoverage:
        """Every field here is derived from something the run actually
        produced. Two are deliberately narrower than their names suggest,
        and are documented rather than filled with a guess:

        - `modules_loaded` is the set of modules that appeared *in observed
          events*, not the target's full loaded-module list (which would
          need a `/proc` read this portable module has no business doing).
        - `hook_families_loaded` stays empty: the `Collector` protocol
          reports no per-hook granularity, so anything here would be
          `collectors_attached` under a second name.
        """
        return DynamicCoverage(
            workload_id=spec.workload_id,
            entry_points_invoked=tuple(
                sorted({e.location.function for e in events if e.location.function is not None})
            ),
            process_tree=(target.process_id,),
            modules_loaded=tuple(
                sorted(
                    {e.location.module_path for e in events if e.location.module_path is not None}
                )
            ),
            collectors_attached=tuple(state.collectors_attached),
            hook_families_loaded=(),
            event_count=state.index.observation_count,
            dropped_event_count=state.index.dropped_count,
            attach_failures=tuple(state.attach_failures),
            agent_crashed=state.agent_crashed,
            truncated=truncated,
            duration_seconds=duration_seconds,
            instrumentation_version=self._instrumentation_version,
            workload_succeeded=(not truncated and return_code == 0),
        )
