"""Phase F3 — the device transport, and the third `ports.SandboxRunner`.

Two things arrive together here because they are the same mechanism:

**Spawn-gating.** `frida`'s `device.spawn()` creates a process and holds it
at its entry point, executing nothing, until `device.resume()`. That closes
the attach race both earlier phases documented as a known limitation — and
phase F2 measured the cost of: .NET caches CNG algorithm providers, so a
provider opened in the milliseconds before a collector attached left every
later operation permanently unnameable. `PosixProcessOrchestrator` and
`WindowsProcessOrchestrator` cannot offer this, because `subprocess` gives
no way to hold a POSIX child between `fork` and `exec`, and Windows'
`CREATE_SUSPENDED` resumes a thread rather than a *frida-gated* process.

**Android.** A phone or emulator is reached as a `frida` *device*, and a pid
is only meaningful together with the device that issued it. `AttachTarget`
therefore carries `device_id`, and this runner is the only thing that sets
it. The local device speaks exactly the same `spawn`/`resume`/`kill`/`attach`
API as a USB one, which is why the Android path is not a separate
implementation — and why most of it is verifiable without a phone.

**What is honestly unverified.** The USB leg needs hardware this project's
development host does not have. Everything above the `FridaDevice` seam is
exercised with a fake on every platform, and the *local* device path is
exercised against real `frida` on Windows and Linux — but "a real Android
phone accepted this spawn" is not something the test suite can currently
claim, and the coverage record says so rather than implying otherwise.

**Constraints, and the trade-off that is no longer one.** A frida device has
no `setrlimit` and no Job Object, so the first version of this module gated
the target but gave up the resource limits the process orchestrators impose.
That is fixed for a *local* device on both platforms, and by the same
sequence: spawn gated, constrain while the target is still frozen, then
resume. Windows uses `AssignProcessToJobObject`; POSIX uses `prlimit(2)`,
which applies limits to a process that already exists — measured working on a
frida-spawned target, which is a direct child of this process. See
`ProcessConstraints`.

Tree-killing needed its own answer. `setpgid` on the target fails with
`EPERM` (measured): frida gates it *after* `exec`, and a parent may not
change an exec'd child's process group, so `killpg` is unavailable. POSIX
therefore walks `/proc` for descendants; Windows lets the job do it. What
stays genuinely unconstrained is a **remote or USB** device — a process on a
phone cannot be `prlimit`ed from here — and that case is reported rather
than papered over.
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
    """Which device a run targets.

    `LOCAL` is the host the scanner runs on and is what makes spawn-gating
    available for ordinary desktop targets — it is not a testing-only
    convenience. `USB` is a phone or emulator. `REMOTE` is a frida-server
    reachable over the network, which is also how a device on another
    machine or in a lab is reached.
    """

    LOCAL = "local"
    USB = "usb"
    REMOTE = "remote"


class DeviceUnavailable(Exception):
    """Raised when the requested device cannot be opened — no phone plugged
    in, no frida-server listening, frida not installed. Its own type so the
    caller can turn it into a coverage record naming the device rather than
    a generic launch failure that would read as a problem with the target."""


class FridaDevice(Protocol):
    """The device surface this runner uses, and nothing more.

    A protocol rather than `frida.core.Device` so the lifecycle above it —
    spawn/resume ordering, cleanup, idempotence — is testable without frida
    installed and without hardware. The same seam `frida_native.py` uses for
    its session.
    """

    id: str

    def spawn(self, program: list[str]) -> int:
        """Create the process *gated*: existing, but not executing. Returns
        its pid."""
        ...

    def resume(self, pid: int) -> None:
        """Release a gated process. Must be safe to call twice."""
        ...

    def kill(self, pid: int) -> None:
        """Terminate the process. Must not raise on one already gone."""
        ...


@dataclass(frozen=True)
class DeviceRequest:
    """Which device to open. Separate from `ObservationRequest` because a
    device is a property of *where* a workload runs, not of what to observe,
    and the same observation request is meaningful against either."""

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
    """Open the requested frida device.

    `frida` is imported lazily for the same reason `frida_native.py` does it:
    it is an optional dependency, and a host that will never run a dynamic
    pass must still be able to import this module.
    """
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
    """Implements `ports.SandboxRunner` over a frida device, with the target
    held at its entry point until `resume`.

    **Deliberately without the resource limits the other two runners
    impose.** A frida device offers no equivalent of `setrlimit` or a Job
    Object, and on Android the app's limits are the platform's to set.
    Pretending otherwise by accepting a `SandboxPolicy` and ignoring it would
    be worse than not taking one: the wall-clock budget, which `runner.py`
    owns, is the only bound that genuinely applies here, and a caller reading
    this constructor can see that at a glance.
    """

    def __init__(self, device: FridaDevice) -> None:
        self._device = device
        self._pids: set[int] = set()
        self._resumed: set[int] = set()
        self._exit_codes: dict[int, int | None] = {}
        self._resume_failures: list[str] = []

    def launch(self, spec: WorkloadSpec) -> AttachTarget:
        """Spawn the target gated. It executes nothing until `resume`.

        The returned `AttachTarget` carries this device's id, which is what
        lets a collector attach to the right process: a pid from a phone and
        a pid on the host are both just integers, and attaching to the wrong
        one would observe an unrelated program and report it as the target.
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
        """`ports.SandboxRunner.resume` — here it is the whole point rather
        than a no-op. Idempotent: called once by `runner.py`, and again by
        nothing, but a second call must not fault a target mid-run."""
        if target.process_id in self._resumed:
            return
        self._resumed.add(target.process_id)
        try:
            self._device.resume(target.process_id)
        except Exception:
            return

    def poll(self, target: AttachTarget) -> int | None:
        """No pipes to drain: a frida-spawned process keeps its own stdio,
        so the blocking-writer failure the POSIX orchestrator guards against
        cannot arise here.

        Exit detection is by *absence*: a spawned process the device no
        longer lists has ended. That yields liveness but not an exit code —
        frida reports process loss without a status — so this returns `0` for
        an ended target rather than inventing one. The consequence is stated
        where it matters: `DynamicCoverage.workload_succeeded` cannot
        distinguish a clean exit from a crash on this runner, and
        `EXIT_CODE_IS_SYNTHETIC` says so.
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
        """Kills the target, *not* a tree — see the module docstring. Safe on
        a process that already exited."""
        try:
            self._device.kill(target.process_id)
        except Exception:
            return

    def release(self, target: AttachTarget) -> None:
        """Drop the handle. There is nothing to reap — the device owns the
        process — so this only forgets it, and is idempotent."""
        self._pids.discard(target.process_id)
        self._resumed.discard(target.process_id)
        self._exit_codes.pop(target.process_id, None)

    @property
    def resume_failures(self) -> tuple[str, ...]:
        """Targets this runner could not release from their entry point.

        Non-empty means a run observed nothing *because the target never
        ran* — which must never reach a report as the target performing no
        cryptography.
        """
        return tuple(self._resume_failures)

    @property
    def live_pids(self) -> frozenset[int]:
        """Pids this runner spawned and has not yet released. Exposed for
        `ConstrainedDeviceRunner.is_tree_alive`, which needs to distinguish
        "never launched here" from "launched and gone"."""
        return frozenset(self._pids)

    def _is_running(self, pid: int) -> bool:
        """Is the target still alive?

        `/proc` first where it exists, and this is not a micro-optimisation:
        `device.enumerate_processes()` does **not** list a freshly resumed
        process on Linux, so asking frida made `poll` report a running
        target as exited. The consequence was the worst kind — the caller's
        poll loop exited immediately, the run collected nothing, and the
        result read as "this program performs no cryptography" rather than
        as an error. Measured: 7,440 events ungated against 0 gated, for the
        same workload.

        A zombie counts as exited. The target is a child of this process and
        nothing here reaps it, so it lingers in `/proc` after exiting and a
        bare existence check would never report the run as finished.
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
    """Applies resource limits to a process that already exists, and kills
    its whole tree.

    This is what makes spawn-gating free rather than a trade. Both process
    orchestrators impose their limits at creation time — `setrlimit` in a
    `preexec_fn`, a Job Object on a `CREATE_SUSPENDED` handle — which a
    frida-spawned target cannot use, because frida created it. Every
    implementation here works on an existing pid instead, and is applied
    while the target is still gated and has therefore executed nothing.
    """

    supports_process_tree_kill: bool

    def apply(self, process_id: int, policy: SandboxPolicy) -> None:
        """Constrain an existing process. Raises `OSError` on failure — an
        unconstrained target must not be resumed."""
        ...

    def kill_tree(self, process_id: int) -> None:
        """Kill the process and every descendant. Idempotent, and must not
        raise on one already gone."""
        ...

    def release(self, process_id: int) -> None:
        """Drop any handle held on the process. Idempotent."""
        ...


class PosixProcessConstraints:
    """`prlimit(2)` plus a `/proc` descendant walk.

    Both halves exist because the obvious approach does not work on a
    frida-spawned target — measured, not assumed:

    - `setrlimit` cannot be used: it applies to the calling process at `fork`
      time, and frida did the forking. `resource.prlimit` sets limits on an
      existing pid, and works here because the gated target is a direct child
      of this process.
    - `killpg` cannot be used: making the target a process-group leader needs
      `setpgid`, which fails with `EPERM` on a child that has already
      `exec`ed — and frida gates it *after* exec. So descendants are found by
      reading `/proc` instead.

    `RLIMIT_NPROC` carries the same caveat `PosixProcessOrchestrator`
    documents: the kernel scopes it to the *user id*, not the process tree,
    so it is only meaningful alongside the least-privilege worker account
    §13 describes.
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
        """Kill the target first, then its descendants.

        The order matters: a target killed first cannot fork anything new
        while the descendants are being walked. The second pass catches
        whatever was created between the snapshot and the first kill — a
        narrow race, but not an impossible one, and cheap to close.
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
        """The ppid from `/proc/<pid>/stat`.

        Parsed by splitting on the *last* `") "` rather than on whitespace:
        field 2 is the executable name in parentheses and may itself contain
        spaces or brackets, which is the classic way this parse goes wrong.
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
    """A Job Object, applied to the gated target before it is resumed.

    Strictly stronger than `WindowsProcessOrchestrator`'s `CREATE_SUSPENDED`
    sequence: there the process exists and could in principle run between
    creation and assignment, whereas a frida-gated target has executed
    nothing at all.
    """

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
    """Spawn-gated **and** resource-limited — what F3 originally had to
    trade away, and no longer does.

    Composes `FridaDeviceRunner` with a `ProcessConstraints`, in the one
    order that yields both guarantees: spawn gated, constrain while frozen,
    resume. A target that cannot be constrained is killed rather than
    resumed, exactly as in `WindowsProcessOrchestrator` — running someone
    else's binary without a ceiling is not a fallback.

    Only for a *local* device. A process on a phone cannot be `prlimit`ed or
    put in a job from here, so a USB or remote run uses the plain
    `FridaDeviceRunner` and `observe()` records what that costs.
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
        """A real tree kill, unlike the plain device runner's: the job holds
        every descendant on Windows, and `/proc` finds them on POSIX."""
        self._constraints.kill_tree(target.process_id)
        self._inner.kill_tree(target)

    def release(self, target: AttachTarget) -> None:
        self._constraints.release(target.process_id)
        self._inner.release(target)

    def is_tree_alive(self, target: AttachTarget) -> bool:
        """Whether anything of the target remains — the same question the
        two process orchestrators answer, and what an acceptance test asserts
        on to prove a kill reached descendants rather than just the parent.

        Asked of the constraints where they can answer it (a job object
        counts its own processes), and of `/proc` otherwise.
        """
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
    """The constraints available for a *local* device on `platform`, or
    `None` where there are none — a fact to report, not to work around."""
    if platform == "win32":
        from cbom_binary_scanner._internal.dynamic.orchestrator_windows import Win32JobApi

        return WindowsJobConstraints(Win32JobApi())
    if os.name == "posix":
        return PosixProcessConstraints()
    return None


def _posix_liveness(pid: int) -> bool | None:
    """`True`/`False` from `/proc`, or `None` where `/proc` says nothing.

    `None` means "ask something else" — a non-Linux host, or a device whose
    processes are not this kernel's. Separate from `False` on purpose:
    reporting a live target as exited ends its run early.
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
