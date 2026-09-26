"""Phase F2 gate: the Windows sandbox host.

Split deliberately in two. Most of the lifecycle — kill-then-release
ordering, idempotent cleanup, what `poll` says about a released target — is
plain logic over the injected `JobApi`, and is tested on every platform.

`launch()` is not, and cannot be: `subprocess.Popen(creationflags=...)`
raises outright on POSIX, and the suspended start is the whole reason the
assignment race is closed rather than merely narrow. Those tests are
Windows-only, and the fake `JobApi` under them records the *order* of calls,
because the ordering is the guarantee: a target assigned after it began
running could already have spawned a descendant outside the job.
"""

from __future__ import annotations

import sys

import pytest

from cbom_binary_scanner._internal.dynamic.orchestrator import SandboxPolicy
from cbom_binary_scanner._internal.dynamic.orchestrator_windows import (
    CREATE_SUSPENDED,
    WindowsProcessOrchestrator,
)
from cbom_binary_scanner._internal.dynamic.ports import AttachTarget
from cbom_binary_scanner._internal.dynamic.schema import RuntimeKind, WorkloadSpec

_POLICY = SandboxPolicy(
    cpu_seconds=30,
    memory_bytes=512 * 1024 * 1024,
    max_processes=16,
    wall_clock_timeout_seconds=10.0,
)


class _FakeJobApi:
    """Records every call in order. The order is the sandbox guarantee, so
    it is what the tests assert on — not merely that each call happened."""

    def __init__(self, *, fail_on: str | None = None) -> None:
        self.calls: list[str] = []
        self.jobs: list[int] = []
        self.terminated: list[int] = []
        self.closed: list[int] = []
        self.active = 1
        self._fail_on = fail_on
        self._next_job = 100

    def _maybe_fail(self, name: str) -> None:
        if self._fail_on == name:
            msg = f"{name} refused by the fake"
            raise OSError(msg)

    def create_job(self, policy: SandboxPolicy) -> int:
        self.calls.append("create_job")
        self._maybe_fail("create_job")
        self._next_job += 1
        self.jobs.append(self._next_job)
        return self._next_job

    def assign(self, job: int, process_id: int) -> None:
        self.calls.append("assign")
        self._maybe_fail("assign")

    def resume(self, process_id: int) -> None:
        self.calls.append("resume")
        self._maybe_fail("resume")

    def terminate_job(self, job: int) -> None:
        self.calls.append("terminate_job")
        self.terminated.append(job)
        self.active = 0

    def active_process_count(self, job: int) -> int:
        self.calls.append("active_process_count")
        return self.active

    def close_job(self, job: int) -> None:
        self.calls.append("close_job")
        self.closed.append(job)


def _spec(*launch: str) -> WorkloadSpec:
    return WorkloadSpec(
        workload_id="wl-windows",
        launch=launch or (sys.executable, "-c", "import time; time.sleep(30)"),
        timeout_seconds=10,
        runtime=RuntimeKind.NATIVE,
    )


# -- portable: lifecycle over the JobApi seam --------------------------------


def test_kill_tree_terminates_the_job_not_just_the_process() -> None:
    """Windows has no process groups: killing the parent leaves its children
    running. The job is the only thing that reaches the whole tree."""
    api = _FakeJobApi()
    orchestrator = WindowsProcessOrchestrator(_POLICY, job_api=api)
    target = AttachTarget(process_id=4321, runtime=RuntimeKind.NATIVE)
    orchestrator._jobs[4321] = 900

    orchestrator.kill_tree(target)

    assert api.terminated == [900]


def test_kill_tree_on_an_unknown_target_is_a_no_op() -> None:
    """Cleanup runs in a `finally` on every path, including one where launch
    never happened."""
    api = _FakeJobApi()
    orchestrator = WindowsProcessOrchestrator(_POLICY, job_api=api)

    orchestrator.kill_tree(AttachTarget(process_id=1, runtime=RuntimeKind.NATIVE))

    assert api.terminated == []


def test_release_closes_the_job_handle() -> None:
    api = _FakeJobApi()
    orchestrator = WindowsProcessOrchestrator(_POLICY, job_api=api)
    target = AttachTarget(process_id=4321, runtime=RuntimeKind.NATIVE)
    orchestrator._jobs[4321] = 900

    orchestrator.release(target)

    assert api.closed == [900]


def test_release_is_idempotent() -> None:
    api = _FakeJobApi()
    orchestrator = WindowsProcessOrchestrator(_POLICY, job_api=api)
    target = AttachTarget(process_id=4321, runtime=RuntimeKind.NATIVE)
    orchestrator._jobs[4321] = 900

    orchestrator.release(target)
    orchestrator.release(target)

    assert api.closed == [900]


def test_poll_returns_none_for_a_target_this_orchestrator_does_not_hold() -> None:
    """What makes calling `poll` after `release` safe rather than an error —
    the same contract `PosixProcessOrchestrator.poll` documents."""
    orchestrator = WindowsProcessOrchestrator(_POLICY, job_api=_FakeJobApi())

    assert orchestrator.poll(AttachTarget(process_id=1, runtime=RuntimeKind.NATIVE)) is None


def test_is_tree_alive_reports_the_jobs_active_process_count() -> None:
    api = _FakeJobApi()
    orchestrator = WindowsProcessOrchestrator(_POLICY, job_api=api)
    target = AttachTarget(process_id=4321, runtime=RuntimeKind.NATIVE)
    orchestrator._jobs[4321] = 900

    assert orchestrator.is_tree_alive(target) is True
    api.active = 0
    assert orchestrator.is_tree_alive(target) is False


def test_is_tree_alive_is_false_for_an_unknown_target() -> None:
    orchestrator = WindowsProcessOrchestrator(_POLICY, job_api=_FakeJobApi())

    assert orchestrator.is_tree_alive(AttachTarget(process_id=1, runtime=RuntimeKind.NATIVE)) is (
        False
    )


# -- Windows-only: launch ----------------------------------------------------

windows_only = pytest.mark.skipif(
    sys.platform != "win32", reason="CREATE_SUSPENDED and Job Objects are Windows-only"
)


@windows_only
def test_launch_creates_the_job_before_the_process_and_assigns_before_resuming() -> None:
    """The ordering *is* the guarantee. A process resumed before assignment
    could spawn a descendant outside the job, and that descendant would
    survive `TerminateJobObject` — silently breaking the one property Phase
    0's acceptance gate exists to provide."""
    api = _FakeJobApi()
    orchestrator = WindowsProcessOrchestrator(_POLICY, job_api=api)

    target = orchestrator.launch(_spec())
    try:
        assert api.calls == ["create_job", "assign", "resume"]
        assert target.process_id > 0
    finally:
        orchestrator.kill_tree(target)
        orchestrator.release(target)


@windows_only
def test_a_target_that_cannot_be_assigned_is_killed_rather_than_resumed() -> None:
    """Running an unsandboxed workload is never the fallback: a target
    outside the job has no memory, CPU or process limit at all."""
    api = _FakeJobApi(fail_on="assign")
    orchestrator = WindowsProcessOrchestrator(_POLICY, job_api=api)

    with pytest.raises(OSError, match="assign refused"):
        orchestrator.launch(_spec())

    assert "resume" not in api.calls
    assert api.terminated and api.closed


@windows_only
def test_a_launch_that_never_starts_still_closes_the_job() -> None:
    """A job handle leaked on every failed launch would accumulate for the
    life of the scanner process."""
    api = _FakeJobApi()
    orchestrator = WindowsProcessOrchestrator(_POLICY, job_api=api)

    with pytest.raises(OSError):
        orchestrator.launch(_spec("this-executable-does-not-exist-anywhere"))

    assert api.closed == api.jobs


@windows_only
def test_the_target_is_created_suspended() -> None:
    """Guards the flag itself: `CREATE_SUSPENDED` is a raw constant because
    `subprocess` exposes no name for it, so nothing else would catch it
    being changed to a different value."""
    assert CREATE_SUSPENDED == 0x00000004


@windows_only
def test_poll_reports_a_real_exit_code() -> None:
    """Uses the *real* `JobApi`, necessarily: the fake records `resume`
    without performing it, so a target launched under it stays suspended
    forever and never produces an exit code at all. Worth stating, because
    it is the one place the fake cannot stand in for Windows."""
    from cbom_binary_scanner._internal.dynamic.orchestrator_windows import Win32JobApi

    orchestrator = WindowsProcessOrchestrator(_POLICY, job_api=Win32JobApi())
    target = orchestrator.launch(_spec(sys.executable, "-c", "raise SystemExit(7)"))
    try:
        deadline = 100
        while deadline and orchestrator.poll(target) is None:
            deadline -= 1
            import time

            time.sleep(0.05)
        assert orchestrator.poll(target) == 7
    finally:
        orchestrator.kill_tree(target)
        orchestrator.release(target)


@windows_only
def test_kill_tree_reaches_a_grandchild_the_target_spawned(tmp_path: object) -> None:
    """The acceptance gate, against the real Win32 API rather than the fake:
    a plain `process.kill()` on Windows leaves the grandchild running, and
    the Job Object is what makes this pass."""
    from pathlib import Path

    from cbom_binary_scanner._internal.dynamic.orchestrator_windows import Win32JobApi

    assert isinstance(tmp_path, Path)
    spawner = tmp_path / "spawner.py"
    spawner.write_text(
        "import subprocess, sys, time\n"
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "time.sleep(60)\n",
        encoding="utf-8",
    )

    orchestrator = WindowsProcessOrchestrator(_POLICY, job_api=Win32JobApi())
    target = orchestrator.launch(_spec(sys.executable, str(spawner)))
    try:
        import time

        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and orchestrator.is_tree_alive(target):
            if orchestrator.poll(target) is not None:
                break
            time.sleep(0.2)
        assert orchestrator.is_tree_alive(target) is True

        orchestrator.kill_tree(target)
        time.sleep(0.5)
        assert orchestrator.is_tree_alive(target) is False
    finally:
        orchestrator.kill_tree(target)
        orchestrator.release(target)
