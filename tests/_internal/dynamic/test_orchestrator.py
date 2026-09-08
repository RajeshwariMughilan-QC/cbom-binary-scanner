"""Phase 0 acceptance-gate tests: launch a controlled process, kill its
whole tree on timeout, and prove the resulting coverage record is never
silently indistinguishable from a clean exit.

POSIX-only (`resource`, `os.setsid`/`killpg`) — matches CI (`ubuntu-latest`,
`.github/workflows/ci.yml`) and the orchestrator's own documented scope
(module docstring, `orchestrator.py`). Skipped entirely, not failed, on a
host without the `resource` module (e.g. local Windows development).
"""

from __future__ import annotations

import hashlib
import os
import sys
import time
from collections.abc import Callable
from pathlib import Path

import pytest

pytest.importorskip("resource")

from cbom_binary_scanner._internal.dynamic.orchestrator import (
    BoundedEventChannel,
    LifecycleEvent,
    PosixProcessOrchestrator,
    SandboxPolicy,
    hash_file,
)
from cbom_binary_scanner._internal.dynamic.ports import SandboxRunner
from cbom_binary_scanner._internal.dynamic.schema import WorkloadSpec


def _fork_headroom() -> int:
    """A `max_processes` value that leaves room to actually fork on the host
    running the tests.

    `RLIMIT_NPROC` is scoped by the kernel to the *real user id*, counting
    every task that uid already owns system-wide — not to the process tree
    being launched (`SandboxPolicy`'s own docstring says so). The product
    relies on the §13 least-privilege worker account to make a small number
    like 32 meaningful; a test run does not get that luxury — it runs as the
    developer's or the CI runner's own uid, which typically already owns
    100+ tasks.

    So a hardcoded 32 here doesn't test a tight sandbox, it tests nothing:
    the limit is already exceeded at `fork()` time, `sh` dies with "Cannot
    fork" before running a single command, and the assertions fail on a
    detail that has nothing to do with the behaviour under test. Measured
    on a Linux host with ~110 tasks for the uid: 32 fails, 256 passes.

    Derived from the live count rather than a bigger constant, so the tests
    stay honest on a busy CI runner instead of trading one arbitrary number
    for a slightly larger arbitrary number.
    """
    try:
        own_tasks = len(list(Path("/proc").glob("[0-9]*/task/[0-9]*")))
    except OSError:  # pragma: no cover — /proc is present on every POSIX CI host
        own_tasks = 0
    return max(own_tasks, 256) + 512


_GENEROUS_POLICY = SandboxPolicy(
    cpu_seconds=10,
    memory_bytes=512 * 1024 * 1024,
    max_processes=_fork_headroom(),
    wall_clock_timeout_seconds=10.0,
)


def _wait_until(
    predicate: Callable[[], bool], *, timeout: float = 2.0, interval: float = 0.05
) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def test_hash_file_matches_hashlib(tmp_path: Path) -> None:
    path = tmp_path / "sample.bin"
    path.write_bytes(b"cbom-binary-scanner" * 1000)
    expected = hashlib.sha256(path.read_bytes()).hexdigest()
    assert hash_file(str(path)) == expected


def test_bounded_event_channel_drops_and_counts_when_full() -> None:
    channel: BoundedEventChannel[int] = BoundedEventChannel(capacity=3)
    for value in range(5):
        channel.put(value)
    assert channel.drain() == (0, 1, 2)
    assert channel.dropped_count == 2


def test_bounded_event_channel_rejects_nonpositive_capacity() -> None:
    with pytest.raises(ValueError, match="capacity must be positive"):
        BoundedEventChannel(capacity=0)


def test_orchestrator_satisfies_the_sandbox_runner_port() -> None:
    runner: SandboxRunner = PosixProcessOrchestrator(_GENEROUS_POLICY)
    assert runner is not None


def test_clean_exit_is_never_reported_as_truncated() -> None:
    orchestrator = PosixProcessOrchestrator(_GENEROUS_POLICY)
    spec = WorkloadSpec(
        workload_id="clean-exit",
        launch=(sys.executable, "-c", "pass"),
        timeout_seconds=10,
    )
    coverage, records, audit = orchestrator.run_workload(
        spec, artifact_sha256="a" * 64, launched_by="test-suite"
    )

    assert coverage.truncated is False
    assert coverage.workload_succeeded is True
    events = [record.event for record in records]
    assert events == [
        LifecycleEvent.DYNAMIC_STARTED,
        LifecycleEvent.PROCESS_LAUNCHED,
        LifecycleEvent.PROCESS_EXITED,
    ]
    assert audit.workload_id == "clean-exit"
    assert audit.artifact_sha256 == "a" * 64


def test_timeout_kills_the_process_and_marks_coverage_truncated() -> None:
    orchestrator = PosixProcessOrchestrator(
        SandboxPolicy(
            cpu_seconds=10,
            memory_bytes=512 * 1024 * 1024,
            # Same reasoning as `_fork_headroom` — this particular workload
            # only execs (never forks), so a hardcoded 32 happens to survive
            # here, but leaving it would re-plant the same trap for the next
            # person who edits the launch command.
            max_processes=_fork_headroom(),
            wall_clock_timeout_seconds=0.3,
        )
    )
    spec = WorkloadSpec(
        workload_id="hangs-forever",
        launch=(sys.executable, "-c", "import time; time.sleep(30)"),
        timeout_seconds=1,
    )
    coverage, records, _audit = orchestrator.run_workload(
        spec, artifact_sha256="b" * 64, launched_by="test-suite"
    )

    assert coverage.truncated is True
    assert coverage.workload_succeeded is False
    assert LifecycleEvent.DYNAMIC_TIMEOUT in [r.event for r in records]
    assert LifecycleEvent.PROCESS_EXITED not in [r.event for r in records]
    pid = coverage.process_tree[0]
    assert _wait_until(lambda: not _pid_exists(pid))


def test_kill_tree_terminates_the_whole_process_group_not_just_the_leader() -> None:
    orchestrator = PosixProcessOrchestrator(_GENEROUS_POLICY)
    # The shell backgrounds a grandchild `sleep`, prints its PID, then waits
    # on it — so the leader (this shell) is a child of the orchestrator, and
    # the `sleep` is a *grandchild*, exactly the case a naive "kill the
    # parent PID" cleanup misses.
    spec = WorkloadSpec(
        workload_id="tree-kill",
        launch=("sh", "-c", "sleep 30 & echo $!; wait"),
        timeout_seconds=30,
    )
    target = orchestrator.launch(spec)
    process = orchestrator._processes[target.process_id]
    assert process.stdout is not None
    grandchild_pid = int(process.stdout.readline().strip())

    assert orchestrator.is_tree_alive(target) is True
    assert _pid_exists(grandchild_pid)

    orchestrator.kill_tree(target)
    process.wait()

    assert _wait_until(lambda: not orchestrator.is_tree_alive(target))
    assert _wait_until(lambda: not _pid_exists(grandchild_pid))


def test_kill_tree_is_idempotent_on_an_already_exited_target() -> None:
    orchestrator = PosixProcessOrchestrator(_GENEROUS_POLICY)
    spec = WorkloadSpec(
        workload_id="already-exited", launch=(sys.executable, "-c", "pass"), timeout_seconds=10
    )
    target = orchestrator.launch(spec)
    orchestrator._processes[target.process_id].wait()

    orchestrator.kill_tree(target)  # must not raise on an already-gone target
    orchestrator.kill_tree(target)  # a second call must also not raise


def _pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    else:
        return True
