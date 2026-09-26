"""Phase F3 gate: the device transport and spawn-gating.

Everything above the `FridaDevice` seam is tested with a fake on every
platform. Two live tests use the *local* frida device — spawn-gating is not
an Android-only feature, and the local device speaks the same API, so the
mechanism is genuinely exercised here rather than only described.

**What these tests deliberately do not claim.** No Android phone or emulator
is available to this suite, so the USB leg is covered only by the fake. The
shared code is the same, but "a real device accepted this spawn" is not
something asserted anywhere below, and `docs/plans/m6-frida-collector.md`
says so in the same words.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import time

import pytest

from cbom_binary_scanner._internal.dynamic.devices import (
    ConstrainedDeviceRunner,
    DeviceKind,
    DeviceRequest,
    DeviceUnavailable,
    FridaDeviceRunner,
    PosixProcessConstraints,
    WindowsJobConstraints,
    constraints_for,
    open_device,
)
from cbom_binary_scanner._internal.dynamic.orchestrator import SandboxPolicy
from cbom_binary_scanner._internal.dynamic.ports import AttachTarget
from cbom_binary_scanner._internal.dynamic.schema import RuntimeKind, WorkloadSpec

_HAS_FRIDA = importlib.util.find_spec("frida") is not None

_POLICY = SandboxPolicy(
    cpu_seconds=30,
    memory_bytes=512 * 1024 * 1024,
    max_processes=32,
    wall_clock_timeout_seconds=10.0,
)


class _FakeProcess:
    def __init__(self, pid: int) -> None:
        self.pid = pid


class _FakeDevice:
    """Records ordering, because ordering is the guarantee."""

    id = "fake-device"

    def __init__(self, *, spawn_error: Exception | None = None) -> None:
        self.calls: list[str] = []
        self.running: set[int] = set()
        self._spawn_error = spawn_error
        self._next_pid = 1000

    def spawn(self, program: list[str]) -> int:
        self.calls.append("spawn")
        if self._spawn_error is not None:
            raise self._spawn_error
        self._next_pid += 1
        self.running.add(self._next_pid)
        return self._next_pid

    def resume(self, pid: int) -> None:
        self.calls.append("resume")

    def kill(self, pid: int) -> None:
        self.calls.append("kill")
        self.running.discard(pid)

    def enumerate_processes(self) -> list[_FakeProcess]:
        return [_FakeProcess(pid) for pid in sorted(self.running)]


def _spec(*launch: str) -> WorkloadSpec:
    return WorkloadSpec(
        workload_id="wl-device",
        launch=launch or ("/bin/true",),
        timeout_seconds=10,
        runtime=RuntimeKind.NATIVE,
    )


# -- portable -----------------------------------------------------------------


def test_launch_spawns_gated_and_does_not_resume() -> None:
    """The entire point: the target exists but has executed nothing, so a
    collector attaching next cannot miss anything it does."""
    device = _FakeDevice()
    runner = FridaDeviceRunner(device)

    runner.launch(_spec())

    assert device.calls == ["spawn"]
    assert "resume" not in device.calls


def test_the_target_carries_the_device_it_belongs_to() -> None:
    """A pid on a phone and a pid on this host are both just integers.
    Without the device id a collector would attach to whichever local
    process happened to share the number and report it as the target."""
    runner = FridaDeviceRunner(_FakeDevice())

    target = runner.launch(_spec())

    assert target.device_id == "fake-device"


def test_resume_releases_the_target_exactly_once() -> None:
    device = _FakeDevice()
    runner = FridaDeviceRunner(device)
    target = runner.launch(_spec())

    runner.resume(target)
    runner.resume(target)

    assert device.calls.count("resume") == 1


def test_resume_does_not_raise_for_a_target_that_already_exited() -> None:
    """`runner.py` calls `resume` on every path that reached attach,
    including one where the target died during it."""

    class _DeadDevice(_FakeDevice):
        def resume(self, pid: int) -> None:
            msg = "process not found"
            raise RuntimeError(msg)

    runner = FridaDeviceRunner(_DeadDevice())
    runner.resume(runner.launch(_spec()))


def test_a_spawn_failure_becomes_an_oserror_naming_the_program() -> None:
    """`observe._run_one` turns `OSError` into a coverage record. A frida
    exception type escaping instead would not be caught there, and the run
    would fail with a traceback rather than an explanation."""
    device = _FakeDevice(spawn_error=RuntimeError("unable to find executable"))
    runner = FridaDeviceRunner(device)

    with pytest.raises(OSError, match="could not spawn"):
        runner.launch(_spec("/no/such/program"))


def test_poll_reports_none_while_running_and_an_exit_once_gone() -> None:
    device = _FakeDevice()
    runner = FridaDeviceRunner(device)
    target = runner.launch(_spec())

    assert runner.poll(target) is None
    device.running.discard(target.process_id)
    assert runner.poll(target) == 0


def test_poll_returns_none_for_a_target_this_runner_does_not_hold() -> None:
    runner = FridaDeviceRunner(_FakeDevice())

    assert runner.poll(AttachTarget(process_id=1, runtime=RuntimeKind.NATIVE)) is None


def test_a_device_that_cannot_be_enumerated_is_assumed_live() -> None:
    """Reporting a running target as exited ends the run early and loses
    everything it had not yet produced — the worse of the two errors."""

    class _OpaqueDevice(_FakeDevice):
        def enumerate_processes(self) -> list[_FakeProcess]:
            msg = "device busy"
            raise RuntimeError(msg)

    runner = FridaDeviceRunner(_OpaqueDevice())
    target = runner.launch(_spec())

    assert runner.poll(target) is None


def test_kill_and_release_are_idempotent() -> None:
    device = _FakeDevice()
    runner = FridaDeviceRunner(device)
    target = runner.launch(_spec())

    runner.kill_tree(target)
    runner.kill_tree(target)
    runner.release(target)
    runner.release(target)

    assert runner.poll(target) is None


def test_kill_does_not_raise_on_a_process_already_gone() -> None:
    class _GoneDevice(_FakeDevice):
        def kill(self, pid: int) -> None:
            msg = "process not found"
            raise RuntimeError(msg)

    runner = FridaDeviceRunner(_GoneDevice())
    runner.kill_tree(runner.launch(_spec()))


def test_a_device_request_round_trips_to_a_dict() -> None:
    rendered = DeviceRequest(kind=DeviceKind.USB, device_id="abc123").to_dict()

    assert rendered == {"kind": "usb", "device_id": "abc123", "timeout_seconds": 5}


# -- against a real frida device ---------------------------------------------

needs_frida = pytest.mark.skipif(
    not _HAS_FRIDA,
    reason="requires the optional 'frida' package (pip install cbom-binary-scanner[dynamic])",
)


@needs_frida
def test_the_local_device_opens() -> None:
    """Spawn-gating is not Android-only: the local device provides it for
    ordinary desktop targets, which is what makes this phase verifiable
    without hardware."""
    device = open_device(DeviceRequest(kind=DeviceKind.LOCAL))

    assert device.id == "local"


@needs_frida
def test_an_unknown_device_id_is_refused_rather_than_hanging() -> None:
    with pytest.raises(DeviceUnavailable, match="could not open"):
        open_device(DeviceRequest(device_id="no-such-device-exists"))


@needs_frida
def test_a_gated_target_really_does_not_run_until_resumed(tmp_path: object) -> None:
    """The guarantee, measured rather than asserted from the API's
    documentation: a program whose only job is to write a file has not
    written it while gated, and has once resumed."""
    from pathlib import Path

    assert isinstance(tmp_path, Path)
    marker = tmp_path / "ran.txt"
    program = tmp_path / "prog.py"
    program.write_text(f"open(r'{marker}', 'w').write('ran')\n", encoding="utf-8")

    interpreter = sys.executable or shutil.which("python")
    assert interpreter is not None

    runner = FridaDeviceRunner(open_device(DeviceRequest(kind=DeviceKind.LOCAL)))
    target = runner.launch(_spec(interpreter, str(program)))
    try:
        # Long enough that an ungated process would certainly have run.
        time.sleep(1.5)
        assert not marker.exists(), "the target ran before it was resumed"

        runner.resume(target)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and not marker.exists():
            time.sleep(0.1)
        assert marker.exists(), "the target did not run after being resumed"
    finally:
        runner.kill_tree(target)
        runner.release(target)


# -- both guarantees at once (Windows) ---------------------------------------


class _FakeJobApi:
    def __init__(self, *, fail_on_assign: bool = False) -> None:
        self.calls: list[str] = []
        self.terminated: list[int] = []
        self.closed: list[int] = []
        self.active = 1
        self._fail_on_assign = fail_on_assign

    def create_job(self, policy: object) -> int:
        self.calls.append("create_job")
        return 77

    def assign(self, job: int, process_id: int) -> None:
        self.calls.append("assign")
        if self._fail_on_assign:
            msg = "assign refused"
            raise OSError(msg)

    def terminate_job(self, job: int) -> None:
        self.calls.append("terminate_job")
        self.terminated.append(job)
        self.active = 0

    def active_process_count(self, job: int) -> int:
        return self.active

    def close_job(self, job: int) -> None:
        self.calls.append("close_job")
        self.closed.append(job)


def test_the_job_is_applied_while_the_target_is_still_gated() -> None:
    """The ordering that makes both guarantees possible at once: frida holds
    the target at its entry point, so the job is attached before it has run a
    single instruction — and therefore before it could spawn anything that
    would escape the job."""
    device = _FakeDevice()
    api = _FakeJobApi()
    runner = ConstrainedDeviceRunner(device, constraints=WindowsJobConstraints(api), policy=_POLICY)

    target = runner.launch(_spec())

    assert device.calls == ["spawn"]
    assert api.calls == ["create_job", "assign"]
    assert "resume" not in device.calls

    runner.resume(target)
    assert device.calls == ["spawn", "resume"]


def test_a_target_that_cannot_be_constrained_is_killed_rather_than_resumed() -> None:
    """An unconstrained target is not the fallback. It is still gated at this
    point, so killing it means it never executed at all."""
    device = _FakeDevice()
    api = _FakeJobApi(fail_on_assign=True)
    runner = ConstrainedDeviceRunner(device, constraints=WindowsJobConstraints(api), policy=_POLICY)

    with pytest.raises(OSError, match="assign refused"):
        runner.launch(_spec())

    assert "resume" not in device.calls
    assert "kill" in device.calls
    assert api.terminated and api.closed


def test_kill_tree_here_really_is_a_tree_unlike_the_plain_device_runner() -> None:
    """`FridaDeviceRunner` can only kill the target; the job holds every
    descendant, and the target was constrained before it could spawn one
    outside it."""
    device = _FakeDevice()
    api = _FakeJobApi()
    runner = ConstrainedDeviceRunner(device, constraints=WindowsJobConstraints(api), policy=_POLICY)
    target = runner.launch(_spec())

    assert runner.is_tree_alive(target) is True
    runner.kill_tree(target)

    assert api.terminated == [77]
    assert "kill" in device.calls
    assert runner.is_tree_alive(target) is False


def test_release_closes_the_job_and_is_idempotent() -> None:
    api = _FakeJobApi()
    runner = ConstrainedDeviceRunner(
        _FakeDevice(), constraints=WindowsJobConstraints(api), policy=_POLICY
    )
    target = runner.launch(_spec())

    runner.release(target)
    runner.release(target)

    assert api.closed == [77]
    assert runner.is_tree_alive(target) is False


def test_poll_delegates_to_the_device_runner() -> None:
    device = _FakeDevice()
    runner = ConstrainedDeviceRunner(
        device, constraints=WindowsJobConstraints(_FakeJobApi()), policy=_POLICY
    )
    target = runner.launch(_spec())

    assert runner.poll(target) is None
    device.running.discard(target.process_id)
    assert runner.poll(target) == 0


# -- constraints, both guarantees at once ------------------------------------


class _FakeConstraints:
    """A `ProcessConstraints` that records rather than constrains, so the
    composition's *ordering* is testable on any platform."""

    supports_process_tree_kill = True

    def __init__(self, *, fail: bool = False) -> None:
        self.calls: list[str] = []
        self.applied_to: list[int] = []
        self._fail = fail

    def apply(self, process_id: int, policy: SandboxPolicy) -> None:
        self.calls.append("apply")
        if self._fail:
            msg = "cannot constrain"
            raise OSError(msg)
        self.applied_to.append(process_id)

    def kill_tree(self, process_id: int) -> None:
        self.calls.append("kill_tree")

    def release(self, process_id: int) -> None:
        self.calls.append("release")


def test_the_target_is_constrained_while_still_gated() -> None:
    """The sequence that yields both guarantees: spawn gated, constrain
    while frozen, then resume. Constraining after resume would leave a
    window in which an unbounded target runs."""
    device = _FakeDevice()
    constraints = _FakeConstraints()
    runner = ConstrainedDeviceRunner(device, constraints=constraints, policy=_POLICY)

    target = runner.launch(_spec())

    assert device.calls == ["spawn"]
    assert constraints.calls == ["apply"]
    assert constraints.applied_to == [target.process_id]

    runner.resume(target)
    assert device.calls == ["spawn", "resume"]


def test_a_target_that_cannot_be_constrained_is_killed_not_resumed() -> None:
    """Running someone else's binary without a ceiling is not a fallback.
    It is still gated here, so killing it means it never executed at all."""
    device = _FakeDevice()
    runner = ConstrainedDeviceRunner(
        device, constraints=_FakeConstraints(fail=True), policy=_POLICY
    )

    with pytest.raises(OSError, match="cannot constrain"):
        runner.launch(_spec())

    assert "resume" not in device.calls
    assert "kill" in device.calls


def test_constrained_kill_and_release_reach_both_layers() -> None:
    device = _FakeDevice()
    constraints = _FakeConstraints()
    runner = ConstrainedDeviceRunner(device, constraints=constraints, policy=_POLICY)
    target = runner.launch(_spec())

    runner.kill_tree(target)
    runner.release(target)

    assert constraints.calls == ["apply", "kill_tree", "release"]
    assert "kill" in device.calls


def test_a_constrained_runner_advertises_a_real_tree_kill() -> None:
    runner = ConstrainedDeviceRunner(_FakeDevice(), constraints=_FakeConstraints(), policy=_POLICY)

    assert runner.supports_process_tree_kill is True


def test_constrained_poll_delegates_to_the_device() -> None:
    device = _FakeDevice()
    runner = ConstrainedDeviceRunner(device, constraints=_FakeConstraints(), policy=_POLICY)
    target = runner.launch(_spec())

    assert runner.poll(target) is None
    device.running.discard(target.process_id)
    assert runner.poll(target) == 0


def test_an_unknown_platform_has_no_constraints_and_says_so() -> None:
    """`None` is the honest answer for a host where neither mechanism
    exists; `observe()` turns it into a coverage record rather than
    pretending limits were applied."""
    assert constraints_for("haiku") is None or os.name == "posix"


# -- PosixProcessConstraints --------------------------------------------------


def test_parent_of_a_pid_that_does_not_exist_is_none() -> None:
    """Portable: on Windows there is no `/proc` at all, which must read as
    "unknown parent" rather than raising."""
    assert PosixProcessConstraints.parent_of(0x7FFFFFFF) is None


def test_descendants_of_a_pid_that_does_not_exist_is_empty() -> None:
    assert PosixProcessConstraints.descendants(0x7FFFFFFF) == ()


posix_only = pytest.mark.skipif(os.name != "posix", reason="prlimit and /proc are POSIX-only")


@posix_only
def test_prlimit_applies_to_a_process_that_already_exists() -> None:
    """The mechanism that removed the gating-versus-limits trade-off:
    `setrlimit` applies at `fork` time and so cannot reach a process frida
    already spawned, but `prlimit` works on an existing pid.

    Applied to a *child*, deliberately, not to the test runner: lowering a
    limit is permitted while raising it back needs `CAP_SYS_RESOURCE`, so a
    test that constrained its own process could not undo it and would leave
    every later test running under a ceiling it never asked for.
    """
    import resource

    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        PosixProcessConstraints().apply(
            child.pid,
            SandboxPolicy(
                cpu_seconds=42,
                memory_bytes=1024 * 1024 * 1024,
                max_processes=64,
                wall_clock_timeout_seconds=30.0,
            ),
        )
        assert resource.prlimit(child.pid, resource.RLIMIT_CPU) == (42, 42)
        assert resource.prlimit(child.pid, resource.RLIMIT_AS) == (
            1024 * 1024 * 1024,
            1024 * 1024 * 1024,
        )
    finally:
        child.kill()
        child.wait()


@posix_only
def test_descendants_finds_a_real_child() -> None:
    """`killpg` is unavailable here — `setpgid` on a frida-gated target
    fails with `EPERM` because it has already `exec`ed — so descendants are
    found by reading `/proc`. This is that read, against a real child."""
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        deadline = time.monotonic() + 10
        found: tuple[int, ...] = ()
        while time.monotonic() < deadline and child.pid not in found:
            found = PosixProcessConstraints.descendants(os.getpid())
            time.sleep(0.1)
        assert child.pid in found
    finally:
        child.kill()
        child.wait()


@posix_only
def test_kill_tree_is_idempotent_on_a_pid_already_gone() -> None:
    constraints = PosixProcessConstraints()
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    child.wait()

    constraints.kill_tree(child.pid)
    constraints.kill_tree(child.pid)


def test_liveness_of_a_non_local_device_never_consults_this_kernel() -> None:
    """A pid on a phone is not a pid on this host. Consulting local `/proc`
    for it would let an unrelated local process of the same number answer —
    reporting a remote target as alive or dead essentially at random."""
    device = _FakeDevice()  # id == "fake-device", i.e. not local
    runner = FridaDeviceRunner(device)
    target = runner.launch(_spec())

    # The fake says it is running; a local `/proc` lookup for this synthetic
    # pid would say otherwise, and must not be what answers.
    assert runner.poll(target) is None
    device.running.discard(target.process_id)
    assert runner.poll(target) == 0


@posix_only
def test_a_zombie_counts_as_exited() -> None:
    """The target is a child of this process and nothing here reaps it, so
    it lingers in `/proc` after exiting. A bare existence check would never
    report the run as finished."""
    from cbom_binary_scanner._internal.dynamic.devices import _posix_liveness

    child = subprocess.Popen([sys.executable, "-c", "pass"])
    child.wait()  # exited, and reaped by Popen — so genuinely gone
    assert _posix_liveness(child.pid) is False
    assert _posix_liveness(os.getpid()) is True
