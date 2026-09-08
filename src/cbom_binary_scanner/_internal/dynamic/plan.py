"""What to run, and whether this host can honestly run it — the validating
step between a caller's stated intent and any process being launched.

`ObservationRequest` is caller intent; `DynamicPlanBuilder` is the only place
that decides whether that intent is runnable *here*. When it isn't, that is a
`CoverageRecord` in the returned plan, never an exception and never a silent
skip: `specs=()` with a populated `refusals` is a normal, successful return,
and it is what makes "dynamic analysis found nothing" distinguishable from
"dynamic analysis never ran".

**`scan()` never invents a launch command.** The caller names what to run;
this module validates and enriches it. That is a safety property, not a
convenience one — the alternative is a scanner that executes binaries it
found inside someone's archive because it guessed at an entry point.
Auto-derivation, if it ever lands, becomes a second strategy producing the
same `DynamicPlan` and passing through the same checks below, rather than a
parallel path around them.

Pure logic: no subprocess, no eBPF, no privilege needed to *evaluate* a plan
(only to run one). That is what keeps this module portable and fully
testable on any OS — see `runner.py`'s docstring for the same reasoning
applied to the lifecycle.
"""

from __future__ import annotations

import hashlib
import os
import sys
from dataclasses import dataclass
from pathlib import Path

from cbom_binary_scanner._internal.dispatch.router import AnalyzerTarget, route
from cbom_binary_scanner._internal.dynamic.orchestrator import SandboxPolicy
from cbom_binary_scanner._internal.dynamic.schema import (
    CollectorFamily,
    RuntimeKind,
    WorkloadSpec,
)
from cbom_binary_scanner._internal.evidence import (
    CoverageFlag,
    CoverageRecord,
    EvidenceRecord,
)

# The token a caller writes in `launch` to mean "the artifact being scanned".
# It exists because the thing worth running is usually not the file handed to
# `scan()`: scanning `app.tar` extracts its contents to a temp path chosen at
# runtime, which the caller cannot possibly name in advance.
ARTIFACT_PLACEHOLDER = "{artifact}"

# Which collector families can serve which runtimes (merged plan's collector
# matrix; docs/spikes/0001-ecapture-fork-spike.md for why eBPF stays primary
# on Linux native). A combination absent here is refused up front rather than
# attempted and reported as an attach failure — the caller learns the request
# was wrong, not that the target was uncooperative.
_SUPPORTED_RUNTIMES: dict[CollectorFamily, frozenset[RuntimeKind]] = {
    CollectorFamily.EBPF: frozenset({RuntimeKind.NATIVE}),
    CollectorFamily.FRIDA: frozenset({RuntimeKind.NATIVE, RuntimeKind.JVM, RuntimeKind.ANDROID}),
    CollectorFamily.CLR_PROFILER: frozenset({RuntimeKind.DOTNET}),
    # A PKCS#11 provider sits below the runtime rather than inside it, so it
    # is not runtime-specific the way the in-process collectors are.
    CollectorFamily.PKCS11: frozenset(RuntimeKind),
}

_RUNTIME_BY_TARGET: dict[AnalyzerTarget, RuntimeKind] = {
    AnalyzerTarget.NATIVE: RuntimeKind.NATIVE,
    AnalyzerTarget.MANAGED_JVM: RuntimeKind.JVM,
    AnalyzerTarget.MANAGED_DOTNET: RuntimeKind.DOTNET,
    AnalyzerTarget.MANAGED_DEX: RuntimeKind.ANDROID,
}

# Basenames that identify the OpenSSL-family shared object eCapture wants
# pointed at via `--libssl`. Matched as a prefix on the basename so real
# sonames (`libssl.so.3`, `libssl.so.1.1`) hit without a version list.
_SSL_MODULE_PREFIXES = ("libssl.so", "libcrypto.so")

# Library names whose presence in static evidence means "this target does TLS
# through an OpenSSL-family implementation". Used only to decide whether a
# missing `--libssl` module means static linking (a real, flag-worthy
# condition) or simply a target that does no OpenSSL TLS at all.
_OPENSSL_FAMILY_NAMES = frozenset({"openssl", "boringssl", "libressl", "wolfssl"})

_VALID_PEER_VALUES = frozenset({"none", "stub-tls"})
_CUSTOM_PEER_PREFIX = "custom:"

# A conservative default for a caller who doesn't supply one: enough CPU and
# memory for a TLS client to complete a handshake, not enough for a workload
# to become a resource problem on the host.
DEFAULT_POLICY = SandboxPolicy(
    cpu_seconds=60,
    memory_bytes=2 * 1024 * 1024 * 1024,
    max_processes=256,
    wall_clock_timeout_seconds=30.0,
)


@dataclass(frozen=True)
class HostCapabilities:
    """What this host can actually do, established once before any launch.

    Separated from the checks that consume it so a test can state a host
    outright instead of simulating one, and so `observe()` can report the
    same facts in a preflight without running anything.
    """

    posix_sandbox: bool
    privileged: bool
    ecapture_binary: str | None
    platform: str

    @classmethod
    def detect(cls) -> HostCapabilities:
        """`ecapture_binary` comes from `$ECAPTURE_BINARY` — the same
        variable the collector's own privileged test already uses, so there
        is one way to name a build, not two.

        `privileged` is a euid-0 check, deliberately not a `CAP_BPF`
        capability probe: reading a thread's effective capability set needs
        either `libcap` or `/proc/self/status` parsing, and getting that
        subtly wrong would produce a *confidently* wrong answer. Root is the
        condition the eCapture spike actually validated under. A capability
        probe can refine this later; until then a non-root host with
        `CAP_BPF` is reported as unprivileged, which fails toward a refusal
        rather than toward a run that cannot work.
        """
        geteuid = getattr(os, "geteuid", None)
        return cls(
            posix_sandbox=hasattr(os, "setsid"),
            privileged=(geteuid() == 0 if geteuid is not None else False),
            ecapture_binary=os.environ.get("ECAPTURE_BINARY"),
            platform=sys.platform,
        )


@dataclass(frozen=True)
class ObservationRequest:
    """What the caller wants observed. Deliberately *not* a `WorkloadSpec`:
    it carries no `workload_id`, no resolved paths and no module hints,
    because those are conclusions this module reaches, not inputs it trusts.

    ``target`` names which file inside the scanned artifact to run, as a
    containment-chain render (e.g. ``"app.tar!/usr/bin/client"``); ``None``
    means the scanned artifact itself. Resolving it to a concrete extracted
    path is the caller's job (the pipeline knows the extraction tree; this
    module deliberately does not).
    """

    launch: tuple[str, ...]
    target: str | None = None
    timeout_seconds: int = 30
    runtime: RuntimeKind | None = None
    environment: tuple[tuple[str, str], ...] = ()
    peer: str = "stub-tls"
    collectors: tuple[CollectorFamily, ...] = (CollectorFamily.EBPF,)
    policy: SandboxPolicy | None = None
    launched_by: str = "unknown"

    def to_dict(self) -> dict[str, object]:
        return {
            "launch": list(self.launch),
            "target": self.target,
            "timeout_seconds": self.timeout_seconds,
            "runtime": None if self.runtime is None else self.runtime.value,
            "environment": dict(self.environment),
            "peer": self.peer,
            "collectors": [c.value for c in self.collectors],
            "launched_by": self.launched_by,
        }


@dataclass(frozen=True)
class DynamicPlan:
    """The builder's whole output. `specs=()` with a populated `refusals` is
    a successful "this cannot run here, and here is exactly why" — the shape
    that keeps an un-run analysis from looking like an empty one."""

    specs: tuple[WorkloadSpec, ...]
    module_hint: str | None
    refusals: tuple[CoverageRecord, ...]

    @property
    def runnable(self) -> bool:
        return bool(self.specs)


def build_plan(
    request: ObservationRequest,
    *,
    artifact_path: Path,
    sandbox_root: Path,
    artifact_sha256: str,
    evidence: tuple[EvidenceRecord, ...] = (),
    host: HostCapabilities | None = None,
) -> DynamicPlan:
    """Validate and enrich `request` into a runnable plan, or refuse it with
    reasons.

    `sandbox_root` bounds where a launch command may point — the extraction
    tree during a scan, the artifact's own directory for a standalone
    `observe()`. Checks run in order of cost and of how conclusively they
    settle the question, and every refusal that is *blocking* suppresses the
    spec while still being reported alongside any advisory ones.
    """
    resolved_host = host if host is not None else HostCapabilities.detect()
    refusals: list[CoverageRecord] = []

    blocking = _check_host(request, resolved_host, refusals)
    launch = _resolve_launch(request, artifact_path, sandbox_root, refusals)
    if launch is None:
        blocking = True

    runtime = _resolve_runtime(request, artifact_path, refusals)
    if runtime is None or not _check_collector_matrix(request, runtime, refusals):
        blocking = True

    if not _check_peer(request, refusals):
        blocking = True

    module_hint = _module_hint(sandbox_root)
    _note_static_linking(request, resolved_host, module_hint, evidence, refusals)

    if blocking or launch is None or runtime is None:
        return DynamicPlan(specs=(), module_hint=module_hint, refusals=tuple(refusals))

    spec = WorkloadSpec(
        workload_id=_workload_id(artifact_sha256, launch, request.timeout_seconds),
        launch=launch,
        timeout_seconds=request.timeout_seconds,
        runtime=runtime,
        environment=request.environment,
        expected_modules=() if module_hint is None else (module_hint,),
        peer=request.peer,
    )
    return DynamicPlan(specs=(spec,), module_hint=module_hint, refusals=tuple(refusals))


def _check_host(
    request: ObservationRequest,
    host: HostCapabilities,
    refusals: list[CoverageRecord],
) -> bool:
    """Returns True when the host blocks the run. Checked first and without
    touching the filesystem: a Windows caller should get an immediate,
    explicit answer, not an attach failure thirty seconds into a run."""
    blocking = False
    if not host.posix_sandbox:
        refusals.append(
            CoverageRecord(
                flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED,
                detail=(
                    f"dynamic analysis needs a POSIX sandbox host; this host is {host.platform}"
                ),
            )
        )
        blocking = True
    if CollectorFamily.EBPF in request.collectors:
        if not host.privileged:
            refusals.append(
                CoverageRecord(
                    flag=CoverageFlag.DYNAMIC_BLOCKED_BY_HOST_PRIVILEGE,
                    detail="eBPF collection requires root (CAP_BPF); this host is unprivileged",
                )
            )
            blocking = True
        if host.ecapture_binary is None:
            refusals.append(
                CoverageRecord(
                    flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED,
                    detail="eBPF collection requires $ECAPTURE_BINARY to name an ecapture build",
                )
            )
            blocking = True
    return blocking


def _resolve_launch(
    request: ObservationRequest,
    artifact_path: Path,
    sandbox_root: Path,
    refusals: list[CoverageRecord],
) -> tuple[str, ...] | None:
    """Substitute `{artifact}`, then prove the resulting command names a real
    executable inside `sandbox_root`.

    The containment check is the load-bearing one: without it a request could
    point `launch[0]` at any binary on the host and this module would happily
    hand it to a sandbox that runs it. A scan may execute what the scan
    itself extracted, and nothing else.
    """
    if not request.launch:
        refusals.append(
            CoverageRecord(
                flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED,
                detail="observation request has an empty launch command",
            )
        )
        return None

    substituted = tuple(
        part.replace(ARTIFACT_PLACEHOLDER, str(artifact_path)) for part in request.launch
    )
    executable = Path(substituted[0])

    try:
        resolved_executable = executable.resolve(strict=True)
        resolved_root = sandbox_root.resolve(strict=True)
    except OSError as exc:
        refusals.append(
            CoverageRecord(
                flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED,
                detail=f"launch target {executable.name!r} could not be resolved: {exc}",
            )
        )
        return None

    if not resolved_executable.is_relative_to(resolved_root):
        refusals.append(
            CoverageRecord(
                flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED,
                detail=(
                    f"launch target {executable.name!r} is outside the scanned tree — "
                    "a scan may only run what it extracted"
                ),
            )
        )
        return None

    if not resolved_executable.is_file():
        refusals.append(
            CoverageRecord(
                flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED,
                detail=f"launch target {executable.name!r} is not a regular file",
            )
        )
        return None

    if not os.access(resolved_executable, os.X_OK):
        refusals.append(
            CoverageRecord(
                flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED,
                detail=f"launch target {executable.name!r} is not executable",
            )
        )
        return None

    return (str(resolved_executable), *substituted[1:])


def _resolve_runtime(
    request: ObservationRequest,
    artifact_path: Path,
    refusals: list[CoverageRecord],
) -> RuntimeKind | None:
    """The caller's declared runtime wins; otherwise infer it from the same
    content-based router the static pipeline uses, so dynamic and static
    analysis can never disagree about what a file is."""
    if request.runtime is not None:
        return request.runtime
    try:
        plan = route(artifact_path)
    except OSError as exc:
        refusals.append(
            CoverageRecord(
                flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED,
                detail=f"could not read {artifact_path.name!r} to infer its runtime: {exc}",
            )
        )
        return None
    for target in plan.targets:
        runtime = _RUNTIME_BY_TARGET.get(target)
        if runtime is not None:
            return runtime
    refusals.append(
        CoverageRecord(
            flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED,
            detail=f"no runtime could be inferred for {artifact_path.name!r} ({plan.reason})",
        )
    )
    return None


def _check_collector_matrix(
    request: ObservationRequest,
    runtime: RuntimeKind,
    refusals: list[CoverageRecord],
) -> bool:
    """Every requested collector must be able to serve the resolved runtime.
    Refused here rather than attempted: an eBPF collector pointed at a .NET
    target would attach to a CLR host process and observe nothing, which
    reads as "no crypto found" instead of "wrong collector"."""
    if not request.collectors:
        refusals.append(
            CoverageRecord(
                flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED,
                detail="observation request names no collectors",
            )
        )
        return False
    unsupported = [
        family
        for family in request.collectors
        if runtime not in _SUPPORTED_RUNTIMES.get(family, frozenset())
    ]
    if unsupported:
        names = ", ".join(family.value for family in unsupported)
        refusals.append(
            CoverageRecord(
                flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED,
                detail=f"collector(s) {names} cannot observe a {runtime.value} runtime",
            )
        )
        return False
    return True


def _check_peer(request: ObservationRequest, refusals: list[CoverageRecord]) -> bool:
    """Validates the *form* of `peer`, and nothing more.

    Note what this deliberately does not do: infer whether the target is a
    client or a server in order to decide whether a stub TLS peer is
    warranted. Nothing in static evidence distinguishes the two reliably — a
    binary that links OpenSSL and calls `SSL_new` looks identical either way
    — so inferring it would be a guess dressed as a decision. The caller
    declares the role by choosing `peer`; this module only rejects a value
    it could not act on.
    """
    peer = request.peer
    if peer in _VALID_PEER_VALUES:
        return True
    if peer.startswith(_CUSTOM_PEER_PREFIX) and len(peer) > len(_CUSTOM_PEER_PREFIX):
        return True
    refusals.append(
        CoverageRecord(
            flag=CoverageFlag.DYNAMIC_NOT_ATTEMPTED,
            detail=(
                f"unrecognized peer {peer!r} — expected 'none', 'stub-tls', or 'custom:<spec>'"
            ),
        )
    )
    return False


def _module_hint(sandbox_root: Path) -> str | None:
    """The OpenSSL-family shared object to point eCapture's `--libssl` at.

    Found by walking what the scan extracted, because that is where the
    answer actually is: a shared object present in the tree is the one the
    target will load. Deterministic (sorted) so two runs of the same
    artifact produce the same hint and therefore comparable coverage
    records; `None` when the tree contains no such module, which is a fact
    `_note_static_linking` then interprets.
    """
    candidates: list[Path] = []
    for path in sorted(sandbox_root.rglob("*")):
        if not path.is_file():
            continue
        if path.name.startswith(_SSL_MODULE_PREFIXES):
            candidates.append(path)
    if not candidates:
        return None
    # `libssl` before `libcrypto` — the TLS-level hooks are the ones the
    # collector reads a negotiated version from.
    candidates.sort(key=lambda p: (not p.name.startswith("libssl.so"), str(p)))
    return str(candidates[0])


def _note_static_linking(
    request: ObservationRequest,
    host: HostCapabilities,
    module_hint: str | None,
    evidence: tuple[EvidenceRecord, ...],
    refusals: list[CoverageRecord],
) -> None:
    """Advisory, never blocking. Fires only in the exact condition the flag
    documents: static evidence says an OpenSSL-family implementation is
    present, there is no shared object to hook, *and* eBPF is not available
    on this host — the case where Frida cannot cheaply reach a statically
    linked, stripped library and reporting parity would be a lie.

    With eBPF available the same situation is fine (offset resolution is
    precisely what the eCapture path exists for), so nothing is recorded.
    """
    if module_hint is not None:
        return
    ebpf_available = (
        CollectorFamily.EBPF in request.collectors
        and host.privileged
        and host.ecapture_binary is not None
    )
    if ebpf_available:
        return
    if not _has_openssl_family_evidence(evidence):
        return
    refusals.append(
        CoverageRecord(
            flag=CoverageFlag.DYNAMIC_STATIC_LINK_REQUIRES_EBPF,
            detail=(
                "static evidence reports an OpenSSL-family library but the tree has no "
                "shared object to hook; reaching a statically linked build needs eBPF"
            ),
        )
    )


def _has_openssl_family_evidence(evidence: tuple[EvidenceRecord, ...]) -> bool:
    for record in evidence:
        names = (
            record.library,
            None if record.provided_by is None else record.provided_by.name,
        )
        if any(name is not None and name.lower() in _OPENSSL_FAMILY_NAMES for name in names):
            return True
    return False


def _workload_id(artifact_sha256: str, launch: tuple[str, ...], timeout_seconds: int) -> str:
    """Deterministic, so the same artifact + command + budget produces the
    same id on every run — which is what makes two coverage records and two
    audit records comparable across scans. A random uuid would make every
    run look like a different workload."""
    digest = hashlib.sha256()
    digest.update(artifact_sha256.encode("utf-8"))
    for part in launch:
        digest.update(b"\x00")
        digest.update(part.encode("utf-8"))
    digest.update(f"\x00{timeout_seconds}".encode())
    return f"wl-{digest.hexdigest()[:16]}"
