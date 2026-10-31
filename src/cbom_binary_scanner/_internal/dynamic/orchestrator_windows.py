"""Windows sandbox host (Phase F2), the second `ports.SandboxRunner`.

Without it, no collector could observe a Windows target.

- Job Objects replace POSIX process groups: every child inherits the job,
  `TerminateJobObject` kills all, and `KILL_ON_JOB_CLOSE` cleans up even if
  the scanner crashes.
- The target starts suspended, is assigned to the job, then resumed, so it
  cannot spawn anything outside the job first.
- Output goes to `DEVNULL`: it can never block and never enters this
  process (it may hold secrets).

All Win32 calls go through the injectable `JobApi`, so the lifecycle is
tested on any OS; only `Win32JobApi` is Windows-only.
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
    """The Win32 calls this orchestrator needs. A protocol so the logic is testable off Windows."""

    def create_job(self, policy: SandboxPolicy) -> int:
        """Create a job with `policy`'s limits; return its handle. Raises `OSError`."""
        ...

    def assign(self, job: int, process_id: int) -> None:
        """Put a process in a job. Raises `OSError`; an unassigned target must not run."""
        ...

    def resume(self, process_id: int) -> None:
        """Resume a process created suspended. Raises `OSError` on failure."""
        ...

    def terminate_job(self, job: int) -> None:
        """Kill every process in the job. Idempotent; never raises if already exited."""
        ...

    def active_process_count(self, job: int) -> int:
        """Number of processes left in the job."""
        ...

    def close_job(self, job: int) -> None:
        """Release the handle. Idempotent."""
        ...


class WindowsProcessOrchestrator:
    """Launch a `WorkloadSpec` in a Job Object; the whole tree dies with it.

    Implements `ports.SandboxRunner` with the same shape as `PosixProcessOrchestrator`.
    """

    def __init__(self, policy: SandboxPolicy, *, job_api: JobApi | None = None) -> None:
        self._policy = policy
        self._job_api = job_api if job_api is not None else Win32JobApi()
        self._processes: dict[int, subprocess.Popen[bytes]] = {}
        self._jobs: dict[int, int] = {}

    def launch(self, spec: WorkloadSpec) -> AttachTarget:
        """Create the job, start the target suspended, assign it, resume it.

        If assignment fails, the process is killed, never resumed unsandboxed.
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
        """Exit code, or `None` while running (or after `release`). Output goes to `DEVNULL`."""
        process = self._processes.get(target.process_id)
        if process is None:
            return None
        return process.poll()

    def resume(self, target: AttachTarget) -> None:
        """No-op: `launch` returns an already-running process."""

    def release(self, target: AttachTarget) -> None:
        """Drop handles and reap the child. Idempotent. Call after `kill_tree`.

        The job handle is closed last; with `KILL_ON_JOB_CLOSE` that is a backstop kill.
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
        """Terminate every process in the job. Safe on an exited target."""
        job = self._jobs.get(target.process_id)
        if job is None:
            return
        self._job_api.terminate_job(job)

    def is_tree_alive(self, target: AttachTarget) -> bool:
        """True if any process remains in the job."""
        job = self._jobs.get(target.process_id)
        if job is None:
            return False
        return self._job_api.active_process_count(job) > 0


class _BasicLimits(ctypes.Structure):
    """`JOBOBJECT_BASIC_LIMIT_INFORMATION`.

    Uses plain `ctypes` types, not `ctypes.wintypes`, which fails to import off
    Windows (mypy runs with `platform = "linux"`). DWORD = `c_uint32`,
    SIZE_T/ULONG_PTR = `c_size_t`, LARGE_INTEGER = `c_int64`.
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
    """`IO_COUNTERS`. Unused, but needed for the extended-limit struct layout."""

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
    """`JOBOBJECT_BASIC_ACCOUNTING_INFORMATION`; only `ActiveProcesses` is read."""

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
    """`JobApi` via `ctypes` (stdlib). The only Windows-only part of this module."""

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

        `subprocess` closes the thread handle, so threads are enumerated.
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
