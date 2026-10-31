"""Protocols for collectors, sandboxes and workload runners.

They keep tools (eCapture, Frida, CLR profiler) out of the orchestrator, so
eBPF and Frida are interchangeable `Collector`s for a native target.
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
    """Raised by `Collector.attach` on failure (permission, unsupported library, target exited).

    One type for all collectors, so the orchestrator records `DYNAMIC_ATTACH_FAILED` uniformly."""


@dataclass(frozen=True)
class AttachTarget:
    """A running process the `SandboxRunner` launched, for a `Collector` to attach to.

    Collectors never launch processes; the sandbox does, so every collector
    runs under the same policy."""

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
    """One collector implementation. `family` says which, for coverage records."""

    family: CollectorFamily

    def attach(self, target: AttachTarget) -> None:
        """Attach to a running process. Raises on failure; the orchestrator records it."""
        ...

    def poll_events(self) -> Sequence[DynamicEvent]:
        """Return validated events received since the last poll. Never blocks; no own timeouts."""
        ...

    def detach(self) -> None:
        """Detach. Safe after a failed attach or an exited target; never raises."""
        ...


class SandboxRunner(Protocol):
    """Owns the target process: launch under policy, hand it to collectors, and kill it."""

    def launch(self, spec: WorkloadSpec) -> AttachTarget: ...

    def poll(self, target: AttachTarget) -> int | None:
        """The target's exit code, or `None` while it runs. Never blocks.

        Must drain the workload's stdout/stderr, or a full 64 KiB pipe blocks the
        target and it looks like a timeout. Drained bytes may contain secrets and
        are discarded unread. Needed because a run interleaves waiting with
        `Collector.poll_events`.
        """
        ...

    def resume(self, target: AttachTarget) -> None:
        """Start a target that `launch` held at its entry point, after collectors attach.

        A no-op for runners whose `launch` returns a running process (both
        orchestrators). `FridaDeviceRunner` spawns gated so hooks are in place
        before any crypto runs (.NET caches CNG providers, so an early open stays
        unnamed). Idempotent; never raises on an exited target.
        """
        ...

    def release(self, target: AttachTarget) -> None:
        """Drop the handle and reap the target. Idempotent; never raises.

        Called in a `finally`, after `kill_tree`, even if launch failed."""
        ...

    def kill_tree(self, target: AttachTarget) -> None:
        """Kill the target and all its descendants."""
        ...


class WorkloadRunner(Protocol):
    """Run a `WorkloadSpec` with attached collectors and produce the coverage facts.

    Facts include entry points, process tree, modules, per-hook collector,
    event/drop counts, and whether the run was truncated."""

    def run(
        self, spec: WorkloadSpec, collectors: Sequence[Collector]
    ) -> Sequence[DynamicEvent]: ...
