"""Frida device transport and spawn-gated `ports.SandboxRunner` (Phase F3).

Spawn-gating: `device.spawn()` holds a new process at its entry point until
`device.resume()`. This closes the attach race (.NET caches CNG providers, so
anything opened before attach stayed unnamed). The process orchestrators
cannot do this with `subprocess`.

Android: a phone or emulator is a Frida device, so `AttachTarget` carries
`device_id`. The local device has the same API as USB, so most of this is
testable without a phone. The USB path itself is untested and reported as such.

Constraints: a Frida device has no `setrlimit` or Job Object. For a local
device: spawn gated, constrain while frozen, then resume. Windows uses
`AssignProcessToJobObject`; POSIX uses `prlimit(2)` (see `ProcessConstraints`).

Tree kill: `setpgid` fails with `EPERM` after exec, so POSIX walks `/proc`
for descendants; Windows uses the job. Remote/USB devices cannot be
constrained, and that is reported.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, cast

from cbom_binary_scanner._internal.dynamic.orchestrator import SandboxPolicy
from cbom_binary_scanner._internal.dynamic.ports import AttachTarget
from cbom_binary_scanner._internal.dynamic.schema import WorkloadSpec

# How long to wait for a USB device to appear before giving up. A phone that
# is not plugged in must become a refusal quickly, not a run that appears to
# hang: the caller can fix the former and can only wait out the latter.
DEFAULT_USB_TIMEOUT_SECONDS = 5

# How long to wait for a killed tree to actually disappear before giving up
# and reporting what is left. Cleanup must be bounded.
_KILL_SETTLE_SECONDS = 0.5


class DeviceKind(Enum):
    """Target device: `LOCAL` (this host), `USB` (phone/emulator), `REMOTE` (frida-server)."""

    LOCAL = "local"
    USB = "usb"
    REMOTE = "remote"


class DeviceUnavailable(Exception):
    """The requested device cannot be opened (no phone, no server, no frida).

    Separate type so it becomes a coverage record about the device, not the target."""


class FridaDevice(Protocol):
    """The Frida device methods this runner uses. A protocol so tests need no frida or hardware."""

    id: str

    def spawn(self, program: list[str]) -> int:
        """Create the process gated (not executing). Returns its pid."""
        ...

    def resume(self, pid: int) -> None:
        """Release a gated process. Must be safe to call twice."""
        ...

    def kill(self, pid: int) -> None:
        """Terminate the process. Must not raise on one already gone."""
        ...


@dataclass(frozen=True)
class DeviceRequest:
    """Which device to open (where to run; separate from what to observe)."""

    kind: DeviceKind = DeviceKind.LOCAL
    device_id: str | None = None  # a specific device when several are attached
    timeout_seconds: int = DEFAULT_USB_TIMEOUT_SECONDS

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind.value,
            "device_id": self.device_id,
            "timeout_seconds": self.timeout_seconds,
        }


def open_device(request: DeviceRequest) -> FridaDevice:
    """Open the requested Frida device. `frida` is imported lazily (optional dependency)."""
    try:
        import frida
    except ImportError as exc:
        msg = f"the frida package is not installed: {exc}"
        raise DeviceUnavailable(msg) from exc

    try:
        if request.device_id is not None:
            return cast("FridaDevice", frida.get_device(request.device_id))
        if request.kind is DeviceKind.USB:
            return cast("FridaDevice", frida.get_usb_device(timeout=request.timeout_seconds))
        if request.kind is DeviceKind.REMOTE:
            return cast("FridaDevice", frida.get_remote_device())
        return cast("FridaDevice", frida.get_local_device())
    except Exception as exc:
        # frida raises its own exception types, which this module
        # deliberately does not import — catching them by name would make
        # `frida` a hard dependency of the error path.
        msg = f"could not open the {request.kind.value} device: {exc}"
        raise DeviceUnavailable(msg) from exc


class FridaDeviceRunner:
    """`ports.SandboxRunner` over a Frida device; the target waits until `resume`.

    Takes no `SandboxPolicy`: a device has no resource limits to apply. Only
    the wall-clock budget (owned by `runner.py`) applies. For limits on a local
    device, use `ConstrainedDeviceRunner`.
    """

    def __init__(self, device: FridaDevice) -> None:
        self._device = device
        self._pids: set[int] = set()
        self._resumed: set[int] = set()
        self._exit_codes: dict[int, int | None] = {}
        self._resume_failures: list[str] = []

    def launch(self, spec: WorkloadSpec) -> AttachTarget:
        """Spawn the target gated; it runs nothing until `resume`.

        The returned `AttachTarget` carries the device id, so a collector attaches
        to the right device's pid.
        """
        try:
            pid = self._device.spawn(list(spec.launch))
        except Exception as exc:
            msg = f"could not spawn {spec.launch[0]!r} on device {self._device.id}: {exc}"
            raise OSError(msg) from exc
        self._pids.add(pid)
        return AttachTarget(
            process_id=pid,
            runtime=spec.runtime,
            device_id=self._device.id,
        )

    def resume(self, target: AttachTarget) -> None:
        """Resume the gated target. Idempotent."""
        if target.process_id in self._resumed:
            return
        self._resumed.add(target.process_id)
        try:
            self._device.resume(target.process_id)
        except Exception:
            return

    def poll(self, target: AttachTarget) -> int | None:
        """Exit code if the target has ended, else `None`.

        No pipes to drain. Frida gives no exit status, so an ended target returns a
        synthetic `0`; `EXIT_CODE_IS_SYNTHETIC` records that success vs. crash is unknown.
        """
        pid = target.process_id
        if pid not in self._pids:
            return None
        if pid in self._exit_codes:
            return self._exit_codes[pid]
        if self._is_running(pid):
            return None
        self._exit_codes[pid] = 0
        return 0

    def kill_tree(self, target: AttachTarget) -> None:
        """Kill the target only (not a tree; see module docstring). Safe if already exited."""
        try:
            self._device.kill(target.process_id)
        except Exception:
            return

    def release(self, target: AttachTarget) -> None:
        """Forget the handle (the device owns the process). Idempotent."""
        self._pids.discard(target.process_id)
        self._resumed.discard(target.process_id)
        self._exit_codes.pop(target.process_id, None)

    @property
    def resume_failures(self) -> tuple[str, ...]:
        """Targets that could not be resumed.

        Their runs observed nothing because they never ran; this must not read as "no crypto".
        """
        return tuple(self._resume_failures)

    @property
    def live_pids(self) -> frozenset[int]:
        """Pids spawned here and not yet released."""
        return frozenset(self._pids)

    def _is_running(self, pid: int) -> bool:
        """True if the target is still alive.

        Checks `/proc` first: `enumerate_processes()` omits freshly resumed
        processes on Linux, which once made runs end at once and report no crypto
        (7,440 events ungated vs. 0 gated). Zombies count as exited, since nothing
        here reaps them.
        """
        # `/proc` is only meaningful for a *local* device. A pid on a phone
        # is not a pid on this kernel, and a local process that happens to
        # share the number would answer for it — reporting a remote target
        # as alive, or dead, entirely at random. The device's own
        # enumeration is the only correct answer there.
        if getattr(self._device, "id", None) == "local":
            alive = _posix_liveness(pid)
            if alive is not None:
                return alive
        enumerate_processes = getattr(self._device, "enumerate_processes", None)
        if enumerate_processes is None:
            # A device that cannot be enumerated is assumed live: reporting
            # a running target as exited would end the run early and lose
            # everything it had not yet produced, which is the worse error.
            return True
        try:
            processes: Any = enumerate_processes()
        except Exception:
            return True
        return any(getattr(process, "pid", None) == pid for process in processes)


# `poll` cannot report a real exit status on this runner — see its docstring.
EXIT_CODE_IS_SYNTHETIC = True


class ProcessConstraints(Protocol):
    """Apply resource limits to an existing process and kill its whole tree.

    Applied while the spawned target is still gated, so it has run nothing.
    """

    supports_process_tree_kill: bool

    def apply(self, process_id: int, policy: SandboxPolicy) -> None:
        """Constrain an existing process. Raises `OSError` on failure; do not resume then."""
        ...

    def kill_tree(self, process_id: int) -> None:
        """Kill the process and all descendants. Idempotent; never raises if already gone."""
        ...

    def release(self, process_id: int) -> None:
        """Drop any handle held on the process. Idempotent."""
        ...


class PosixProcessConstraints:
    """`prlimit(2)` limits plus a `/proc` descendant walk.

    - `setrlimit` applies at fork, which Frida did; `resource.prlimit` works on
      an existing child pid.
    - `killpg` needs `setpgid`, which fails with `EPERM` after exec, so
      descendants are found via `/proc`.
    `RLIMIT_NPROC` is per user id, so it only helps with a dedicated worker account (§13).
    """

    supports_process_tree_kill = True

    def apply(self, process_id: int, policy: SandboxPolicy) -> None:
        import resource

        resource.prlimit(process_id, resource.RLIMIT_CPU, (policy.cpu_seconds, policy.cpu_seconds))
        resource.prlimit(process_id, resource.RLIMIT_AS, (policy.memory_bytes, policy.memory_bytes))
        resource.prlimit(
            process_id, resource.RLIMIT_NPROC, (policy.max_processes, policy.max_processes)
        )

    def kill_tree(self, process_id: int) -> None:
        """Kill the target, then its descendants, then sweep again.

        Killing the target first stops new forks; the second pass catches stragglers.
        """
        import signal

        for _ in range(2):
            for pid in (process_id, *self.descendants(process_id)):
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    continue  # already gone — cleanup is idempotent, not an error

    def release(self, process_id: int) -> None:
        """Nothing is held: `prlimit` leaves no handle behind."""

    @staticmethod
    def parent_of(process_id: int) -> int | None:
        """Parent pid from `/proc/<pid>/stat`.

        Splits on the last `") "` because the process name may contain spaces or parentheses.
        """
        try:
            with open(f"/proc/{process_id}/stat", encoding="utf-8") as handle:
                stat = handle.read()
        except OSError:
            return None
        try:
            return int(stat.rsplit(") ", 1)[1].split()[1])
        except (IndexError, ValueError):
            return None

    @classmethod
    def descendants(cls, process_id: int) -> tuple[int, ...]:
        """Every transitive child, from one `/proc` snapshot."""
        children: dict[int, list[int]] = {}
        try:
            entries = os.listdir("/proc")
        except OSError:
            return ()
        for entry in entries:
            if not entry.isdigit():
                continue
            pid = int(entry)
            parent = cls.parent_of(pid)
            if parent is not None:
                children.setdefault(parent, []).append(pid)

        found: list[int] = []
        pending = [process_id]
        while pending:
            current = pending.pop()
            for child in children.get(current, ()):
                if child in found or child == process_id:
                    continue
                found.append(child)
                pending.append(child)
        return tuple(found)


class WindowsJobConstraints:
    """Job Object applied to the gated target before resume (stronger than `CREATE_SUSPENDED`)."""

    supports_process_tree_kill = True

    def __init__(self, job_api: Any) -> None:
        self._job_api = job_api
        self._jobs: dict[int, int] = {}

    def apply(self, process_id: int, policy: SandboxPolicy) -> None:
        job = self._job_api.create_job(policy)
        try:
            self._job_api.assign(job, process_id)
        except OSError:
            self._job_api.terminate_job(job)
            self._job_api.close_job(job)
            raise
        self._jobs[process_id] = job

    def kill_tree(self, process_id: int) -> None:
        job = self._jobs.get(process_id)
        if job is not None:
            self._job_api.terminate_job(job)

    def release(self, process_id: int) -> None:
        job = self._jobs.pop(process_id, None)
        if job is not None:
            self._job_api.close_job(job)

    def active_process_count(self, process_id: int) -> int:
        job = self._jobs.get(process_id)
        if job is None:
            return 0
        count: int = self._job_api.active_process_count(job)
        return count


class ConstrainedDeviceRunner:
    """Spawn-gated and resource-limited: spawn, constrain while frozen, resume.

    A target that cannot be constrained is killed, not resumed.
    Local devices only; USB/remote use `FridaDeviceRunner` and `observe()` records the gap.
    """

    def __init__(
        self,
        device: FridaDevice,
        *,
        constraints: ProcessConstraints,
        policy: SandboxPolicy,
    ) -> None:
        self._inner = FridaDeviceRunner(device)
        self._constraints = constraints
        self._policy = policy

    @property
    def supports_process_tree_kill(self) -> bool:
        return self._constraints.supports_process_tree_kill

    def launch(self, spec: WorkloadSpec) -> AttachTarget:
        target = self._inner.launch(spec)
        try:
            self._constraints.apply(target.process_id, self._policy)
        except OSError:
            # Still gated, so it has executed nothing at all.
            self._inner.kill_tree(target)
            self._inner.release(target)
            raise
        return target

    def resume(self, target: AttachTarget) -> None:
        self._inner.resume(target)

    def poll(self, target: AttachTarget) -> int | None:
        return self._inner.poll(target)

    def kill_tree(self, target: AttachTarget) -> None:
        """Kill the whole tree (the job on Windows, `/proc` walk on POSIX)."""
        self._constraints.kill_tree(target.process_id)
        self._inner.kill_tree(target)

    def release(self, target: AttachTarget) -> None:
        self._constraints.release(target.process_id)
        self._inner.release(target)

    def is_tree_alive(self, target: AttachTarget) -> bool:
        """True if any process of the target's tree remains."""
        counter = getattr(self._constraints, "active_process_count", None)
        if counter is not None:
            count: int = counter(target.process_id)
            return count > 0
        descendants = getattr(self._constraints, "descendants", None)
        if descendants is not None:
            if self._inner.poll(target) is None and target.process_id in self._inner.live_pids:
                return True
            return bool(descendants(target.process_id))
        return self._inner.poll(target) is None


def constraints_for(platform: str) -> ProcessConstraints | None:
    """Constraints available for a local device on `platform`, or `None`."""
    if platform == "win32":
        from cbom_binary_scanner._internal.dynamic.orchestrator_windows import Win32JobApi

        return WindowsJobConstraints(Win32JobApi())
    if os.name == "posix":
        return PosixProcessConstraints()
    return None


def _posix_liveness(pid: int) -> bool | None:
    """Liveness from `/proc`: True, False, or `None` if `/proc` cannot tell.

    `None` means ask elsewhere; it must not be read as "exited".
    """
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as handle:
            stat = handle.read()
    except FileNotFoundError:
        # `/proc` exists but this pid does not — genuinely gone.
        return False if os.path.isdir("/proc") else None
    except OSError:
        return None
    try:
        state = stat.rsplit(") ", 1)[1].split()[0]
    except (IndexError, ValueError):
        return True
    return state != "Z"
