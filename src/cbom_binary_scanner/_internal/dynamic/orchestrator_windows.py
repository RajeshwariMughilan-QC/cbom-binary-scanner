"""Phase F2 — the Windows sandbox host, and the second `ports.SandboxRunner`.

`orchestrator.py` is named `PosixProcessOrchestrator` for a reason its own
docstring states: a Windows *target* needs a Windows *host*, and that is a
separate implementation. This is it. Until it existed, no collector —
including Frida, which runs perfectly well on Windows — could observe a
Windows target, because nothing could launch one under sandbox policy.

**Job Objects are the whole mechanism.** POSIX gets its kill-tree guarantee
from `setsid` + `killpg`: the child becomes a process-group leader and one
signal reaches every descendant. Windows has no process groups in that
sense — a killed parent leaves its children running. A Job Object is the
equivalent primitive: every process the target spawns is in the job by
inheritance, `TerminateJobObject` ends all of them at once, and
`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` means even a crashed scanner does not
leave a sandboxed tree alive.

**The assignment race, and why the target starts suspended.** Assigning a
process to a job *after* it has begun running leaves a window in which it
can spawn a grandchild outside the job — which would then survive
`TerminateJobObject` and quietly break the one guarantee Phase 0's
acceptance gate exists to provide. So the target is created suspended,
assigned, and only then resumed. The window is closed by construction
rather than made small and hoped about.

**Output goes to `DEVNULL`, not a drained pipe.** The POSIX orchestrator
pipes stdout/stderr and discards what it reads, purely to stop a chatty
workload from blocking on a full pipe — a bug that path actually hit. Here
the same end is reached by never creating the pipe: the bytes are discarded
by the OS, the writer can never block, and the workload's output (which may
contain key material, and is outside `redact.py`'s guarantees) never enters
this process at all. Strictly safer than draining, and one fewer failure
mode than the POSIX path carries.

Testability follows `collectors/frida_native.py`'s pattern: every Win32 call
sits behind the injected `JobApi` seam, so the lifecycle — launch ordering,
kill-then-release, idempotent cleanup, limit translation — is exercisable
with a fake on any OS and stays in the portable coverage aggregate. Only
`Win32JobApi` itself is Windows-only.
"""

from __future__ import annotations

import contextlib
import ctypes
import platform
import subprocess
from typing import Any, Protocol

from cbom_binary_scanner._internal.dynamic.orchestrator import SandboxPolicy
from cbom_binary_scanner._internal.dynamic.ports import AttachTarget
from cbom_binary_scanner._internal.dynamic.schema import WorkloadSpec

# CreateProcess flag. Not exposed by `subprocess` as a named constant, but
# `creationflags` is an opaque int, so the raw value is the documented way.
CREATE_SUSPENDED = 0x00000004

# How long `release` waits for an already-terminated child to be reaped.
# Cleanup must be bounded — never a place a run can hang.
_RELEASE_REAP_TIMEOUT_SECONDS = 5


class JobApi(Protocol):
    """The Win32 surface this orchestrator needs, and nothing more.

    A protocol rather than direct `ctypes` calls so the orchestration logic
    above it is testable without Windows — the same reasoning that keeps
    `runner.py` portable while the collectors underneath it are not.
    """

    def create_job(self, policy: SandboxPolicy) -> int:
        """Create a job object with `policy`'s limits applied, returning an
        opaque handle. Raises `OSError` on failure."""
        ...

    def assign(self, job: int, process_id: int) -> None:
        """Put a process into a job. Raises `OSError` on failure — a target
        that could not be assigned is not sandboxed, and must not be run."""
        ...

    def resume(self, process_id: int) -> None:
        """Resume a process created suspended. Raises `OSError` on failure."""
        ...

    def terminate_job(self, job: int) -> None:
        """Kill every process in the job. Must be idempotent and must not
        raise on a job whose processes have already exited."""
        ...

    def active_process_count(self, job: int) -> int:
        """How many processes remain in the job — the direct way to prove a
        kill got the whole tree, not just the parent."""
        ...

    def close_job(self, job: int) -> None:
        """Release the handle. Idempotent."""
        ...


class WindowsProcessOrchestrator:
    """Launches a `WorkloadSpec` inside a Job Object and guarantees the whole
    tree dies with it. Implements `ports.SandboxRunner` structurally.

    Mirrors `PosixProcessOrchestrator`'s shape exactly — including keeping
    live handles internally rather than returning them, so `launch(spec) ->
    AttachTarget` matches the protocol rather than being a superset a
    generic caller could not use.
    """

    def __init__(self, policy: SandboxPolicy, *, job_api: JobApi | None = None) -> None:
        self._policy = policy
        self._job_api = job_api if job_api is not None else Win32JobApi()
        self._processes: dict[int, subprocess.Popen[bytes]] = {}
        self._jobs: dict[int, int] = {}

    def launch(self, spec: WorkloadSpec) -> AttachTarget:
        """Create the job, start the target suspended, assign it, resume it.

        That order is the sandbox guarantee: a target that ran even briefly
        before assignment could have spawned a descendant outside the job.
        If assignment fails the process is killed rather than resumed —
        running an unsandboxed workload is never the fallback.
        """
        job = self._job_api.create_job(self._policy)
        try:
            process = subprocess.Popen(  # noqa: S603 — workload launch is the module's purpose
                spec.launch,
                env=dict(spec.environment) or None,
                stdin=subprocess.DEVNULL,
                # See the module docstring: never a pipe, so a chatty
                # workload cannot block and its output never reaches us.
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_SUSPENDED,
            )
        except OSError:
            self._job_api.close_job(job)
            raise

        try:
            self._job_api.assign(job, process.pid)
            self._job_api.resume(process.pid)
        except OSError:
            # Never resume an unassigned target: it would run outside every
            # limit this class exists to impose.
            process.kill()
            process.wait(timeout=_RELEASE_REAP_TIMEOUT_SECONDS)
            self._job_api.terminate_job(job)
            self._job_api.close_job(job)
            raise

        self._processes[process.pid] = process
        self._jobs[process.pid] = job
        return AttachTarget(process_id=process.pid, runtime=spec.runtime)

    def poll(self, target: AttachTarget) -> int | None:
        """`ports.SandboxRunner.poll`. No draining step, because there is no
        pipe to drain — the protocol requires that a chatty workload cannot
        block, and `DEVNULL` satisfies it at the OS level.

        `None` for a target this orchestrator no longer holds, which is what
        makes calling it after `release` safe rather than an error.
        """
        process = self._processes.get(target.process_id)
        if process is None:
            return None
        return process.poll()

    def resume(self, target: AttachTarget) -> None:
        """`ports.SandboxRunner.resume` — deliberately a no-op.

        This orchestrator's `launch` returns a process that is already
        running, so there is nothing held back to release. Implemented
        explicitly rather than omitted so the protocol is satisfied by
        intent rather than by a caller remembering to check.
        """

    def release(self, target: AttachTarget) -> None:
        """Drop the handles and reap the child. Idempotent.

        Call after `kill_tree`, never before — same ordering rule as the
        POSIX orchestrator, for the same reason: reaping a still-live target
        blocks for the full timeout waiting for an exit that is not coming.
        Closing the job handle last is deliberate: with
        `KILL_ON_JOB_CLOSE` set, that close is itself a backstop kill for
        anything `kill_tree` somehow missed.
        """
        process = self._processes.pop(target.process_id, None)
        if process is not None:
            # Bounded *and* total: a target that will not reap is a sandbox
            # problem to report elsewhere, never a reason for cleanup to
            # raise out of a `finally`.
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=_RELEASE_REAP_TIMEOUT_SECONDS)
        job = self._jobs.pop(target.process_id, None)
        if job is not None:
            self._job_api.close_job(job)

    def kill_tree(self, target: AttachTarget) -> None:
        """Terminate every process in the target's job — the direct Windows
        equivalent of `killpg`, and safe on an already-exited target."""
        job = self._jobs.get(target.process_id)
        if job is None:
            return
        self._job_api.terminate_job(job)

    def is_tree_alive(self, target: AttachTarget) -> bool:
        """Whether any process remains in the job. The parallel of the POSIX
        orchestrator's method of the same name, and the thing an acceptance
        test asserts on to prove a kill reached descendants rather than just
        the parent."""
        job = self._jobs.get(target.process_id)
        if job is None:
            return False
        return self._job_api.active_process_count(job) > 0


class _BasicLimits(ctypes.Structure):
    """`JOBOBJECT_BASIC_LIMIT_INFORMATION`.

    Declared with plain `ctypes` scalars rather than `ctypes.wintypes`
    aliases on purpose: importing `wintypes` fails outright on a non-Windows
    host, which would make this module unimportable — and therefore
    untypecheckable and untestable — everywhere the project's own `mypy`
    configuration runs (`platform = "linux"`). `DWORD` is `c_uint32`,
    `SIZE_T`/`ULONG_PTR` are `c_size_t`, `LARGE_INTEGER` is `c_int64`; the
    layout is identical, and only the name is lost.
    """

    _fields_ = (
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    )


class _IoCounters(ctypes.Structure):
    """`IO_COUNTERS` — never read, but part of the extended-limit layout, so
    its size has to be right or every field after it is misaligned."""

    _fields_ = tuple(
        (name, ctypes.c_uint64)
        for name in (
            "ReadOperationCount",
            "WriteOperationCount",
            "OtherOperationCount",
            "ReadTransferCount",
            "WriteTransferCount",
            "OtherTransferCount",
        )
    )


class _ExtendedLimits(ctypes.Structure):
    """`JOBOBJECT_EXTENDED_LIMIT_INFORMATION`."""

    _fields_ = (
        ("BasicLimitInformation", _BasicLimits),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    )


class _BasicAccounting(ctypes.Structure):
    """`JOBOBJECT_BASIC_ACCOUNTING_INFORMATION` — `ActiveProcesses` is the
    only field read, and it is what proves a kill reached the whole tree."""

    _fields_ = (
        ("TotalUserTime", ctypes.c_int64),
        ("TotalKernelTime", ctypes.c_int64),
        ("ThisPeriodTotalUserTime", ctypes.c_int64),
        ("ThisPeriodTotalKernelTime", ctypes.c_int64),
        ("TotalPageFaultCount", ctypes.c_uint32),
        ("TotalProcesses", ctypes.c_uint32),
        ("ActiveProcesses", ctypes.c_uint32),
        ("TotalTerminatedProcesses", ctypes.c_uint32),
    )


class _ThreadEntry(ctypes.Structure):
    """`THREADENTRY32`, for finding the suspended target's threads."""

    _fields_ = (
        ("dwSize", ctypes.c_uint32),
        ("cntUsage", ctypes.c_uint32),
        ("th32ThreadID", ctypes.c_uint32),
        ("th32OwnerProcessID", ctypes.c_uint32),
        ("tpBasePri", ctypes.c_long),
        ("tpDeltaPri", ctypes.c_long),
        ("dwFlags", ctypes.c_uint32),
    )


# Win32 constants, named rather than inlined so a reader can check them
# against the SDK headers without decoding hex at each call site.
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION = 1

_JOB_OBJECT_LIMIT_JOB_TIME = 0x00000004
_JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
_JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
_JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

_PROCESS_TERMINATE = 0x0001
_PROCESS_SET_QUOTA = 0x0100
_THREAD_SUSPEND_RESUME = 0x0002
_TH32CS_SNAPTHREAD = 0x00000004
_INVALID_HANDLE_VALUE = -1
_RESUME_THREAD_FAILED = 0xFFFFFFFF


class Win32JobApi:
    """The real `JobApi`, via `ctypes`. Windows-only, and the only part of
    this module that is.

    No new dependency: `ctypes` is stdlib, and the Job Object calls plus the
    thread-resume dance are a small, stable, documented surface —
    considerably less machinery than a third-party process-control package
    would add for the same result.
    """

    _kernel32: Any
    _last_error: Any

    def __init__(self) -> None:
        # `platform.system()` rather than `sys.platform`: the project's mypy
        # runs with `platform = "linux"` pinned, and a `sys.platform` test
        # would be narrowed to a constant there, making this whole class
        # statically unreachable and therefore unchecked.
        if platform.system() != "Windows":
            msg = f"Win32JobApi requires a Windows host; this host is {platform.system()}"
            raise OSError(msg)
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
        self._last_error = ctypes.get_last_error  # type: ignore[attr-defined]

    def _raise_last_error(self, call: str) -> None:
        code = int(self._last_error())
        msg = f"{call} failed (Win32 error {code})"
        raise OSError(code, msg)

    def create_job(self, policy: SandboxPolicy) -> int:
        job = self._kernel32.CreateJobObjectW(None, None)
        if not job:
            self._raise_last_error("CreateJobObjectW")

        limits = _ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = (
            _JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | _JOB_OBJECT_LIMIT_JOB_MEMORY
            | _JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | _JOB_OBJECT_LIMIT_JOB_TIME
            | _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        )
        limits.BasicLimitInformation.ActiveProcessLimit = policy.max_processes
        # `PerJobUserTimeLimit` counts in 100-nanosecond units, and is the
        # nearest Windows analogue of `RLIMIT_CPU`: user time across the
        # whole tree rather than per process, which is arguably the more
        # useful bound for a sandbox anyway.
        limits.BasicLimitInformation.PerJobUserTimeLimit = policy.cpu_seconds * 10_000_000
        limits.JobMemoryLimit = policy.memory_bytes
        limits.ProcessMemoryLimit = policy.memory_bytes

        ok = self._kernel32.SetInformationJobObject(
            job,
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(limits),
            ctypes.sizeof(limits),
        )
        if not ok:
            self._kernel32.CloseHandle(job)
            self._raise_last_error("SetInformationJobObject")
        return int(job)

    def assign(self, job: int, process_id: int) -> None:
        handle = self._kernel32.OpenProcess(
            _PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, process_id
        )
        if not handle:
            self._raise_last_error("OpenProcess")
        try:
            if not self._kernel32.AssignProcessToJobObject(job, handle):
                self._raise_last_error("AssignProcessToJobObject")
        finally:
            self._kernel32.CloseHandle(handle)

    def resume(self, process_id: int) -> None:
        """Resume every thread of a suspended process.

        Python's `subprocess` closes the thread handle `CreateProcess`
        returns, so there is nothing to resume directly — the threads have to
        be found. A process created with `CREATE_SUSPENDED` has exactly one,
        but the loop does not assume that: resuming none of them would hang
        the run, and there is no cost to being general.
        """
        snapshot = self._kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPTHREAD, 0)
        if snapshot == _INVALID_HANDLE_VALUE:
            self._raise_last_error("CreateToolhelp32Snapshot")

        resumed = 0
        try:
            entry = _ThreadEntry()
            entry.dwSize = ctypes.sizeof(_ThreadEntry)
            more = self._kernel32.Thread32First(snapshot, ctypes.byref(entry))
            while more:
                if entry.th32OwnerProcessID == process_id:
                    resumed += self._resume_thread(entry.th32ThreadID)
                more = self._kernel32.Thread32Next(snapshot, ctypes.byref(entry))
        finally:
            self._kernel32.CloseHandle(snapshot)

        if resumed == 0:
            msg = f"no thread of pid {process_id} could be resumed"
            raise OSError(msg)

    def _resume_thread(self, thread_id: int) -> int:
        thread = self._kernel32.OpenThread(_THREAD_SUSPEND_RESUME, False, thread_id)
        if not thread:
            return 0
        try:
            return 1 if self._kernel32.ResumeThread(thread) != _RESUME_THREAD_FAILED else 0
        finally:
            self._kernel32.CloseHandle(thread)

    def terminate_job(self, job: int) -> None:
        # Deliberately unchecked: terminating a job whose processes have
        # already exited is the normal cleanup path, not a failure, and
        # `kill_tree` must be idempotent rather than merely effective once.
        self._kernel32.TerminateJobObject(job, 1)

    def active_process_count(self, job: int) -> int:
        accounting = _BasicAccounting()
        ok = self._kernel32.QueryInformationJobObject(
            job,
            _JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION,
            ctypes.byref(accounting),
            ctypes.sizeof(accounting),
            None,
        )
        if not ok:
            self._raise_last_error("QueryInformationJobObject")
        return int(accounting.ActiveProcesses)

    def close_job(self, job: int) -> None:
        self._kernel32.CloseHandle(job)
