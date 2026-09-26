"""Collector/sandbox/workload protocols — the seam that keeps a specific
tool (eCapture, Frida, the CLR profiler) from getting hardwired into the
orchestrator, so eBPF and Frida can be interchangeable `Collector`
implementations for the same native target rather than two special-cased
code paths (merged plan §"collector interface").

Nothing implements these yet — Phase 0 (the sandbox/orchestrator) and
Phase 2 (the first real collector, eBPF/eCapture per the Go verdict in
docs/spikes/0001-ecapture-fork-spike.md) are what will. Declaring the
interface first, ahead of any implementation, is deliberate: it is the
thing every later collector must satisfy, not a shape inferred backwards
from whichever one gets built first.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from cbom_binary_scanner._internal.dynamic.schema import (
    CollectorFamily,
    DynamicEvent,
    RuntimeKind,
    WorkloadSpec,
)


class CollectorAttachError(Exception):
    """Raised by `Collector.attach` on failure — attach-time permission
    denial, an unsupported library version with no matching offset table,
    the target having already exited, etc. One shared type across every
    collector implementation so the orchestrator can catch it uniformly and
    turn it into a `DYNAMIC_ATTACH_FAILED` coverage record without needing
    to know which collector family raised it."""


@dataclass(frozen=True)
class AttachTarget:
    """What a `Collector` is asked to attach to — a running process the
    `SandboxRunner` already launched, not a file path. Collectors never
    launch processes themselves; that responsibility stays with the
    sandbox so every collector runs under the same isolation/timeout/
    egress policy regardless of which one is active for a given target."""

    process_id: int
    runtime: RuntimeKind
    module_hint: str | None = None  # e.g. a libssl path, for eBPF's --libssl
    # Which device the pid belongs to. `None` means the host the scanner is
    # running on, which is every case except a `FridaDeviceRunner` pointed at
    # a phone or an emulator — there, a pid is only meaningful together with
    # the device that issued it, and a collector that attached to the local
    # process of the same number would observe something entirely unrelated.
    device_id: str | None = None


class Collector(Protocol):
    """One collector implementation (`collectors/ebpf_native.py`,
    `collectors/frida_native.py`, ...). `family` identifies which one, so a
    `CoverageRecord` can say which collector family actually fired for a
    given hook — never left ambiguous (merged plan, Phase 6 coverage
    record)."""

    family: CollectorFamily

    def attach(self, target: AttachTarget) -> None:
        """Attach to an already-running process. Raises on failure — the
        orchestrator is responsible for turning that into a
        `DYNAMIC_ATTACH_FAILED` coverage record, not this method."""
        ...

    def poll_events(self) -> Sequence[DynamicEvent]:
        """Drain whatever validated events (already past `redact.py`) have
        arrived since the last poll. Never blocks past the orchestrator's
        own budget — a `Collector` implementation must not own its own
        timeout logic."""
        ...

    def detach(self) -> None:
        """Detach cleanly. Must be safe to call after a failed or partial
        `attach()`, and must never raise on a target that already exited —
        the orchestrator calls this unconditionally during cleanup."""
        ...


class SandboxRunner(Protocol):
    """Owns process lifecycle, isolation, and the kill-tree/timeout
    guarantees from Phase 0 — launches the target under egress/resource
    policy, hands the resulting `AttachTarget` to one or more `Collector`s,
    and is the single place that can forcibly end a run."""

    def launch(self, spec: WorkloadSpec) -> AttachTarget: ...

    def poll(self, target: AttachTarget) -> int | None:
        """The target's exit code, or `None` while it is still running.

        Must not block, and must drain whatever the workload has written to
        its stdout/stderr since the last call — a workload that fills the OS
        pipe buffer (64 KiB on Linux) blocks forever in `write`, and a
        healthy-but-chatty target would then be reported as a timeout. The
        drained bytes are the workload's own output, outside
        `redact.validate_raw_agent_event`'s guarantees, and must be
        discarded unread rather than retained, logged, or attached to any
        record (`orchestrator.run_workload` documents the same rule for the
        blocking path).

        This is the non-blocking counterpart of that blocking path, and
        exists because a collector-driven run has to interleave
        `Collector.poll_events` with waiting — it cannot simply
        `communicate()` and block until exit.
        """
        ...

    def resume(self, target: AttachTarget) -> None:
        """Release a target that `launch` deliberately left held at its entry
        point, after collectors have attached.

        **A no-op for a runner whose `launch` returns a running process**, and
        both process orchestrators implement it that way. It exists for the
        opposite kind: `FridaDeviceRunner.launch` spawns the target *gated* —
        created, but not yet executing a single instruction — so that hooks
        are installed before any crypto can happen.

        That ordering is not a refinement. Measured on Windows during phase
        F2: .NET caches CNG algorithm providers, so a provider opened in the
        milliseconds before a collector attached left every later operation
        permanently unnameable. Attach-then-resume is the only way a
        short-lived or eagerly-initialising target is observed completely.

        Must be idempotent and must never raise on a target that already
        exited — `WorkloadRunner` calls it on every path where attach was
        reached, including one where every collector failed to attach.
        """
        ...

    def release(self, target: AttachTarget) -> None:
        """Drop the sandbox's handle on a finished target and reap it. Must
        be idempotent and must never raise on a target that already exited
        or was never launched — a `WorkloadRunner` calls this in a `finally`,
        after `kill_tree`, on every path including a failed launch."""
        ...

    def kill_tree(self, target: AttachTarget) -> None:
        """Terminate the target and every descendant process it spawned —
        not just the parent PID (Phase 0 acceptance gate)."""
        ...


class WorkloadRunner(Protocol):
    """Drives a `WorkloadSpec` to completion (or timeout) against a
    `SandboxRunner` + a set of attached `Collector`s, and produces the
    coverage facts `coverage.py` needs — entry points invoked, process
    tree, modules loaded, per-hook collector attribution, event/drop
    counts, and whether the run finished on its own or was killed on
    budget (`coverage.truncated`)."""

    def run(
        self, spec: WorkloadSpec, collectors: Sequence[Collector]
    ) -> Sequence[DynamicEvent]: ...
