"""POSIX sandbox host: process lifecycle, limits, kill-tree and timeout (Phase 0).

`PosixProcessOrchestrator` covers Linux native, containers, JVM/server and
Android emulator targets on a Linux control plane (as in CI and spike 0001).
Windows targets need `orchestrator_windows.py`.

Guarantee: launch a binary, kill its whole process tree on timeout, and
record a killed run as truncated, distinct from a clean exit.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import signal
import subprocess
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Generic, TypeVar

from cbom_binary_scanner._internal.dynamic.coverage import DynamicCoverage
from cbom_binary_scanner._internal.dynamic.ports import AttachTarget
from cbom_binary_scanner._internal.dynamic.schema import WorkloadSpec

_T = TypeVar("_T")

# How long `release` waits for an already-killed child to be reaped before
# giving up — cleanup must be bounded, never a place a run can hang.
_RELEASE_REAP_TIMEOUT_SECONDS = 5
_DRAIN_CHUNK_BYTES = 65536


class LifecycleEvent(Enum):
    """Phase 0 lifecycle events. Tests assert the sequence, not just the outcome."""

    DYNAMIC_STARTED = "DYNAMIC_STARTED"
    PROCESS_LAUNCHED = "PROCESS_LAUNCHED"
    # Distinct from PROCESS_LAUNCHED because with a spawn-gating sandbox the
    # two are separated by the entire attach phase, and the gap between them
    # is exactly the window in which a target cannot run unobserved.
    PROCESS_RESUMED = "PROCESS_RESUMED"
    COLLECTOR_ATTACHED = "COLLECTOR_ATTACHED"
    HOOK_LOADED = "HOOK_LOADED"
    PROCESS_EXITED = "PROCESS_EXITED"
    DYNAMIC_TIMEOUT = "DYNAMIC_TIMEOUT"
    DYNAMIC_ATTACH_FAILED = "DYNAMIC_ATTACH_FAILED"
    DYNAMIC_AGENT_CRASHED = "DYNAMIC_AGENT_CRASHED"
    DYNAMIC_PRIVILEGE_DENIED = "DYNAMIC_PRIVILEGE_DENIED"


@dataclass(frozen=True)
class LifecycleRecord:
    event: LifecycleEvent
    detail: str | None = None
    monotonic_timestamp: float = field(default_factory=time.monotonic)

    def to_dict(self) -> dict[str, object]:
        return {
            "event": self.event.value,
            "detail": self.detail,
            "monotonic_timestamp": self.monotonic_timestamp,
        }


@dataclass(frozen=True)
class SandboxPolicy:
    """Per-run resource and isolation limits (§13).

    `max_processes` uses `RLIMIT_NPROC`, which applies per user id, not per
    tree; it is meaningful with a dedicated worker account.
    """

    cpu_seconds: int
    memory_bytes: int
    max_processes: int
    wall_clock_timeout_seconds: float
    allow_network: bool = False


@dataclass(frozen=True)
class AuditRecord:
    """Who ran which artifact and workload, and when (§13)."""

    workload_id: str
    artifact_sha256: str
    launched_by: str
    started_at_unix: float
    command: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "workload_id": self.workload_id,
            "artifact_sha256": self.artifact_sha256,
            "launched_by": self.launched_by,
            "started_at_unix": self.started_at_unix,
            "command": list(self.command),
        }


def hash_file(path: str) -> str:
    """SHA-256 of a file, streamed."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class BoundedEventChannel(Generic[_T]):
    """Fixed-capacity queue that drops (and counts) when full, never blocks or grows."""

    def __init__(self, capacity: int) -> None:
        if capacity <= 0:
            msg = f"capacity must be positive, got {capacity}"
            raise ValueError(msg)
        self._capacity = capacity
        self._items: deque[_T] = deque()
        self._dropped_count = 0

    def put(self, item: _T) -> None:
        if len(self._items) >= self._capacity:
            self._dropped_count += 1
            return
        self._items.append(item)

    def drain(self) -> tuple[_T, ...]:
        drained = tuple(self._items)
        self._items.clear()
        return drained

    @property
    def dropped_count(self) -> int:
        return self._dropped_count


class PosixProcessOrchestrator:
    """Launch a `WorkloadSpec` under `SandboxPolicy` and kill its whole process group on timeout.

    Implements `ports.SandboxRunner`. `Popen` handles are kept internally by
    PID, so `launch` returns just an `AttachTarget` as the protocol requires.
    """

    def __init__(self, policy: SandboxPolicy) -> None:
        self._policy = policy
        self._processes: dict[int, subprocess.Popen[bytes]] = {}

    def _preexec(self) -> None:
        # Runs in the forked child, before exec — new session so the child
        # becomes its own process-group leader, which is what makes
        # `kill_tree` able to signal the whole tree via `os.killpg` in one
        # call rather than having to enumerate descendants itself.
        import resource

        os.setsid()
        resource.setrlimit(
            resource.RLIMIT_CPU, (self._policy.cpu_seconds, self._policy.cpu_seconds)
        )
        resource.setrlimit(
            resource.RLIMIT_AS, (self._policy.memory_bytes, self._policy.memory_bytes)
        )
        resource.setrlimit(
            resource.RLIMIT_NPROC, (self._policy.max_processes, self._policy.max_processes)
        )

    def launch(self, spec: WorkloadSpec) -> AttachTarget:
        process = subprocess.Popen(  # noqa: S603 — workload launch is the module's purpose
            spec.launch,
            env=dict(spec.environment) or None,
            preexec_fn=self._preexec,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self._processes[process.pid] = process
        return AttachTarget(process_id=process.pid, runtime=spec.runtime)

    def poll(self, target: AttachTarget) -> int | None:
        """Exit code, or `None` while running (or after `release`).

        Drains both pipes without blocking (`_drain_without_blocking`)."""
        process = self._processes.get(target.process_id)
        if process is None:
            return None
        self._drain_without_blocking(process)
        return process.poll()

    def resume(self, target: AttachTarget) -> None:
        """No-op: `launch` returns an already-running process."""

    def release(self, target: AttachTarget) -> None:
        """Drop the handle and reap the child. Idempotent.

        Call after `kill_tree`, never before: releasing a live target leaves a
        zombie that looks alive, and blocks up to `_RELEASE_REAP_TIMEOUT_SECONDS`.
        `runner.py` orders detach -> kill -> release.
        """
        process = self._processes.pop(target.process_id, None)
        if process is None:
            return
        self._drain_without_blocking(process)
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                with contextlib.suppress(OSError, ValueError):
                    stream.close()
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=_RELEASE_REAP_TIMEOUT_SECONDS)

    @staticmethod
    def _drain_without_blocking(process: subprocess.Popen[bytes]) -> None:
        """Read and discard buffered stdout/stderr without blocking.

        The output may contain secrets and is outside redaction, so it is never kept."""
        for stream in (process.stdout, process.stderr):
            if stream is None:
                continue
            with contextlib.suppress(OSError, ValueError):
                os.set_blocking(stream.fileno(), False)
                # A non-blocking `read` returns `None` (not `b""`) when no
                # data is ready, so this loop ends on both "nothing buffered
                # right now" and a real EOF.
                while stream.read(_DRAIN_CHUNK_BYTES):
                    pass

    def kill_tree(self, target: AttachTarget) -> None:
        """Kill every process in the target's process group. Safe on an exited target."""
        try:
            pgid = os.getpgid(target.process_id)
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass  # already gone — cleanup must be idempotent, not an error

    def is_tree_alive(self, target: AttachTarget) -> bool:
        """True if any process remains in the target's process group."""
        try:
            pgid = os.getpgid(target.process_id)
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return False
        else:
            return True

    def run_workload(
        self, spec: WorkloadSpec, *, artifact_sha256: str, launched_by: str
    ) -> tuple[DynamicCoverage, tuple[LifecycleRecord, ...], AuditRecord]:
        """Launch, wait, kill the tree on timeout; return coverage and an audit record.

        No collector is attached; this tests the sandbox on its own.
        """
        started_at = time.time()
        audit = AuditRecord(
            workload_id=spec.workload_id,
            artifact_sha256=artifact_sha256,
            launched_by=launched_by,
            started_at_unix=started_at,
            command=spec.launch,
        )
        records = [LifecycleRecord(LifecycleEvent.DYNAMIC_STARTED, detail=spec.workload_id)]
        start = time.monotonic()
        target = self.launch(spec)
        process = self._processes[target.process_id]
        records.append(
            LifecycleRecord(LifecycleEvent.PROCESS_LAUNCHED, detail=str(target.process_id))
        )

        truncated = False
        try:
            # `communicate`, not `wait` — `launch` gives the workload
            # `stdout=PIPE`/`stderr=PIPE`, and a bare `wait` never drains
            # either. A workload that writes more than the OS pipe capacity
            # (64 KiB by default on Linux) then blocks forever in `write`,
            # the wall-clock budget expires, and the run is reported as
            # `DYNAMIC_TIMEOUT`/`truncated` — a *healthy* workload
            # misreported as a timed-out one, purely for being chatty.
            # Measured before the fix: a workload printing 1 MiB that should
            # finish in 0.04s consumed the full budget and came back
            # truncated. Real observed applications (a JVM, a TLS client)
            # exceed 64 KiB of output routinely, so this was not an edge
            # case. `communicate` drains both pipes on reader threads while
            # waiting, which is the documented way to avoid it.
            #
            # The drained bytes are deliberately dropped on the floor. They
            # are the workload's own output, entirely outside the collector
            # path and so outside `redact.validate_raw_agent_event`'s
            # guarantees — a TLS client's stdout may contain key material,
            # plaintext, or tokens. Nothing here may retain, log, or attach
            # it to a record; the drain exists to unblock the writer, not to
            # collect. Only the return code (below) crosses into evidence,
            # which carries no payload.
            process.communicate(timeout=self._policy.wall_clock_timeout_seconds)
            records.append(
                LifecycleRecord(LifecycleEvent.PROCESS_EXITED, detail=str(process.returncode))
            )
        except subprocess.TimeoutExpired:
            self.kill_tree(target)
            # Second drain, post-kill: the pipes may still hold buffered
            # output, and without draining them `communicate` here would be
            # the same trap again on a workload killed mid-write.
            process.communicate()
            truncated = True
            records.append(
                LifecycleRecord(
                    LifecycleEvent.DYNAMIC_TIMEOUT,
                    detail=f"killed after {self._policy.wall_clock_timeout_seconds}s",
                )
            )
        finally:
            del self._processes[target.process_id]

        duration = time.monotonic() - start
        coverage = DynamicCoverage(
            workload_id=spec.workload_id,
            entry_points_invoked=(),
            process_tree=(target.process_id,),
            modules_loaded=(),
            collectors_attached=(),
            hook_families_loaded=(),
            event_count=0,
            dropped_event_count=0,
            attach_failures=(),
            agent_crashed=False,
            truncated=truncated,
            duration_seconds=duration,
            instrumentation_version="orchestrator-only (no collector attached)",
            workload_succeeded=(not truncated and process.returncode == 0),
        )
        return coverage, tuple(records), audit
