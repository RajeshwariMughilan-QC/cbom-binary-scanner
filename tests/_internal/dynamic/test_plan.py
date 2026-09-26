"""Phase B tests: the validating step between caller intent and any launch.

Portable — `build_plan` evaluates a plan without running one, so every check
(host capability, launch containment, runtime inference, collector matrix,
peer form, module hints) is testable on any OS. The `HostCapabilities` a
test wants is stated outright rather than simulated, which is why that type
is a parameter instead of something `build_plan` detects internally.
"""

from __future__ import annotations

import os
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from cbom_binary_scanner._internal.dynamic.plan import (
    ARTIFACT_PLACEHOLDER,
    HostCapabilities,
    ObservationRequest,
    build_plan,
)
from cbom_binary_scanner._internal.dynamic.schema import CollectorFamily, RuntimeKind
from cbom_binary_scanner._internal.evidence import (
    Confidence,
    CoverageFlag,
    EvidenceRecord,
    EvidenceType,
    Location,
    ProvidedBy,
    SpecificAlgorithm,
    SpecificAlgorithmTier,
)

_SHA = "c" * 64

_CAPABLE_HOST = HostCapabilities(
    posix_sandbox=True,
    privileged=True,
    ecapture_binary="/opt/ecapture/ecapture",
    platform="linux",
    # A host capable of *both* collectors, which is what "capable" has meant
    # here since the Frida collector landed. `ptrace_scope=1` is the stock
    # Ubuntu default and is deliberately not 0: it is the value that permits
    # attaching to a descendant, which is the only case the sandbox produces.
    frida_available=True,
    ptrace_scope=1,
)


def _elf(path: Path) -> Path:
    """A minimal file the content router classifies as ELF — enough for
    runtime inference, which reads magic bytes, not a whole program."""
    path.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64)
    path.chmod(0o755)
    return path


def _request(**kwargs: object) -> ObservationRequest:
    params: dict[str, object] = {"launch": (ARTIFACT_PLACEHOLDER,)}
    params.update(kwargs)
    return ObservationRequest(**params)  # type: ignore[arg-type]


def _flags(plan: object) -> list[CoverageFlag]:
    return [r.flag for r in plan.refusals]  # type: ignore[attr-defined]


def _openssl_evidence() -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id="E1",
        artifact_path="/scan/app",
        containment_chain=("app",),
        location=Location(),
        hypothesis=SpecificAlgorithm(name="AES"),
        evidence_type=EvidenceType.STATIC,
        producer_module="M5",
        producer_tier=SpecificAlgorithmTier.LIBRARY_DECLARED,
        confidence=Confidence.LOW,
        provided_by=ProvidedBy(name="OpenSSL", ecosystem="native", version="3.0.13"),
    )


def test_a_valid_request_produces_one_runnable_spec(tmp_path: Path) -> None:
    target = _elf(tmp_path / "client")
    plan = build_plan(
        _request(launch=(ARTIFACT_PLACEHOLDER, "--connect", "example.com:443")),
        artifact_path=target,
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=_CAPABLE_HOST,
    )

    assert plan.runnable is True
    assert plan.refusals == ()
    spec = plan.specs[0]
    assert spec.launch == (str(target.resolve()), "--connect", "example.com:443")
    assert spec.runtime is RuntimeKind.NATIVE


def test_workload_id_is_deterministic_across_identical_requests(tmp_path: Path) -> None:
    target = _elf(tmp_path / "client")
    ids = {
        build_plan(
            _request(),
            artifact_path=target,
            sandbox_root=tmp_path,
            artifact_sha256=_SHA,
            host=_CAPABLE_HOST,
        )
        .specs[0]
        .workload_id
        for _ in range(2)
    }

    assert len(ids) == 1
    assert next(iter(ids)).startswith("wl-")


def test_workload_id_changes_with_the_command(tmp_path: Path) -> None:
    target = _elf(tmp_path / "client")

    def _id(*launch: str) -> str:
        plan = build_plan(
            _request(launch=launch),
            artifact_path=target,
            sandbox_root=tmp_path,
            artifact_sha256=_SHA,
            host=_CAPABLE_HOST,
        )
        return plan.specs[0].workload_id

    assert _id(ARTIFACT_PLACEHOLDER) != _id(ARTIFACT_PLACEHOLDER, "--tls1.3")


def test_a_host_with_no_sandbox_refuses_before_anything_is_resolved(tmp_path: Path) -> None:
    """Neither sandbox implementation available. Synthetic since the Windows
    orchestrator landed — every platform the scanner runs on now has one —
    but the check is what stands between a future platform and a run that
    cannot possibly work."""
    plan = build_plan(
        _request(),
        artifact_path=_elf(tmp_path / "client"),
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=HostCapabilities(
            posix_sandbox=False, privileged=False, ecapture_binary=None, platform="haiku"
        ),
    )

    assert plan.runnable is False
    assert CoverageFlag.DYNAMIC_NOT_ATTEMPTED in _flags(plan)
    assert any("haiku" in r.detail for r in plan.refusals if r.detail)


def test_a_windows_host_can_run_frida_but_not_ebpf(tmp_path: Path) -> None:
    """The F2 change, stated as the two halves it actually has: Windows now
    has a sandbox, so a Frida request is runnable — and eBPF is refused for
    *being eBPF on Windows*, not for the host lacking a sandbox."""
    windows = HostCapabilities(
        posix_sandbox=False,
        privileged=False,
        ecapture_binary=None,
        platform="win32",
        frida_available=True,
        windows_sandbox=True,
    )

    frida_plan = build_plan(
        _request(collectors=(CollectorFamily.FRIDA,)),
        artifact_path=_elf(tmp_path / "client"),
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=windows,
    )
    assert frida_plan.runnable is True

    ebpf_plan = build_plan(
        _request(collectors=(CollectorFamily.EBPF,)),
        artifact_path=_elf(tmp_path / "client"),
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=windows,
    )
    assert ebpf_plan.runnable is False
    details = " | ".join(r.detail or "" for r in ebpf_plan.refusals)
    assert "eBPF collection requires a Linux host" in details
    assert "sandbox host implementation" not in details


def test_ebpf_without_privilege_is_blocked_by_host_privilege(tmp_path: Path) -> None:
    plan = build_plan(
        _request(),
        artifact_path=_elf(tmp_path / "client"),
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=HostCapabilities(
            posix_sandbox=True,
            privileged=False,
            ecapture_binary="/opt/ecapture/ecapture",
            platform="linux",
        ),
    )

    assert plan.runnable is False
    assert CoverageFlag.DYNAMIC_BLOCKED_BY_HOST_PRIVILEGE in _flags(plan)


def test_ebpf_without_an_ecapture_binary_is_not_attempted(tmp_path: Path) -> None:
    plan = build_plan(
        _request(),
        artifact_path=_elf(tmp_path / "client"),
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=HostCapabilities(
            posix_sandbox=True, privileged=True, ecapture_binary=None, platform="linux"
        ),
    )

    assert plan.runnable is False
    assert any("ECAPTURE_BINARY" in r.detail for r in plan.refusals if r.detail)


def test_a_launch_outside_the_scanned_tree_is_refused(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    inside = tmp_path / "inside"
    inside.mkdir()
    stray = _elf(outside / "evil")

    plan = build_plan(
        _request(launch=(str(stray),)),
        artifact_path=_elf(inside / "client"),
        sandbox_root=inside,
        artifact_sha256=_SHA,
        host=_CAPABLE_HOST,
    )

    assert plan.runnable is False
    assert any("outside the scanned tree" in r.detail for r in plan.refusals if r.detail)


def test_a_launch_target_that_does_not_exist_is_refused(tmp_path: Path) -> None:
    plan = build_plan(
        _request(launch=(str(tmp_path / "missing"),)),
        artifact_path=_elf(tmp_path / "client"),
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=_CAPABLE_HOST,
    )

    assert plan.runnable is False
    assert any("could not be resolved" in r.detail for r in plan.refusals if r.detail)


def test_a_directory_is_not_a_launch_target(tmp_path: Path) -> None:
    directory = tmp_path / "subdir"
    directory.mkdir()

    plan = build_plan(
        _request(launch=(str(directory),)),
        artifact_path=_elf(tmp_path / "client"),
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=_CAPABLE_HOST,
    )

    assert plan.runnable is False
    assert any("not a regular file" in r.detail for r in plan.refusals if r.detail)


@pytest.mark.skipif(
    sys.platform.startswith("win"),
    reason="Windows has no executable bit — os.access(X_OK) is true for any readable file",
)
def test_a_non_executable_launch_target_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "data.bin"
    target.write_bytes(b"\x7fELF\x02\x01\x01\x00")
    target.chmod(0o644)

    plan = build_plan(
        _request(launch=(str(target),)),
        artifact_path=target,
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=_CAPABLE_HOST,
    )

    assert plan.runnable is False
    assert any("not executable" in r.detail for r in plan.refusals if r.detail)


def test_an_empty_launch_command_is_refused(tmp_path: Path) -> None:
    plan = build_plan(
        _request(launch=()),
        artifact_path=_elf(tmp_path / "client"),
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=_CAPABLE_HOST,
    )

    assert plan.runnable is False
    assert any("empty launch command" in r.detail for r in plan.refusals if r.detail)


def test_runtime_is_inferred_from_content_not_extension(tmp_path: Path) -> None:
    # Named `.dll`, actually an ELF — the router reads magic bytes, and the
    # dynamic path must reach the same conclusion the static one does.
    target = _elf(tmp_path / "client.dll")
    plan = build_plan(
        _request(),
        artifact_path=target,
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=_CAPABLE_HOST,
    )

    assert plan.specs[0].runtime is RuntimeKind.NATIVE


def test_an_unrecognized_format_refuses_rather_than_guessing_native(tmp_path: Path) -> None:
    target = tmp_path / "mystery"
    target.write_bytes(b"not a known magic at all")
    target.chmod(0o755)

    plan = build_plan(
        _request(),
        artifact_path=target,
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=_CAPABLE_HOST,
    )

    assert plan.runnable is False
    assert any("no runtime could be inferred" in r.detail for r in plan.refusals if r.detail)


def test_a_declared_runtime_wins_over_inference(tmp_path: Path) -> None:
    target = _elf(tmp_path / "client")
    plan = build_plan(
        _request(runtime=RuntimeKind.JVM, collectors=(CollectorFamily.FRIDA,)),
        artifact_path=target,
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=_CAPABLE_HOST,
    )

    assert plan.specs[0].runtime is RuntimeKind.JVM


def test_a_collector_that_cannot_serve_the_runtime_is_refused(tmp_path: Path) -> None:
    plan = build_plan(
        _request(runtime=RuntimeKind.DOTNET),  # default collector is eBPF
        artifact_path=_elf(tmp_path / "client"),
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=_CAPABLE_HOST,
    )

    assert plan.runnable is False
    assert any("cannot observe a dotnet runtime" in r.detail for r in plan.refusals if r.detail)


def test_the_clr_profiler_can_serve_a_dotnet_runtime(tmp_path: Path) -> None:
    plan = build_plan(
        _request(runtime=RuntimeKind.DOTNET, collectors=(CollectorFamily.CLR_PROFILER,)),
        artifact_path=_elf(tmp_path / "client"),
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=_CAPABLE_HOST,
    )

    assert plan.runnable is True


def test_a_request_with_no_collectors_is_refused(tmp_path: Path) -> None:
    plan = build_plan(
        _request(collectors=()),
        artifact_path=_elf(tmp_path / "client"),
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=_CAPABLE_HOST,
    )

    assert plan.runnable is False
    assert any("names no collectors" in r.detail for r in plan.refusals if r.detail)


@pytest.mark.parametrize("peer", ["none", "stub-tls", "custom:./peer.py"])
def test_accepted_peer_forms(tmp_path: Path, peer: str) -> None:
    plan = build_plan(
        _request(peer=peer),
        artifact_path=_elf(tmp_path / "client"),
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=_CAPABLE_HOST,
    )

    assert plan.runnable is True
    assert plan.specs[0].peer == peer


@pytest.mark.parametrize("peer", ["fake-server", "custom:", ""])
def test_rejected_peer_forms(tmp_path: Path, peer: str) -> None:
    plan = build_plan(
        _request(peer=peer),
        artifact_path=_elf(tmp_path / "client"),
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=_CAPABLE_HOST,
    )

    assert plan.runnable is False
    assert any("unrecognized peer" in r.detail for r in plan.refusals if r.detail)


def test_a_shared_openssl_in_the_tree_becomes_the_module_hint(tmp_path: Path) -> None:
    lib = tmp_path / "lib"
    lib.mkdir()
    (lib / "libssl.so.3").write_bytes(b"\x7fELF")
    (lib / "libcrypto.so.3").write_bytes(b"\x7fELF")

    plan = build_plan(
        _request(),
        artifact_path=_elf(tmp_path / "client"),
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=_CAPABLE_HOST,
    )

    assert plan.module_hint is not None
    assert plan.module_hint.endswith("libssl.so.3")  # libssl preferred over libcrypto
    assert plan.specs[0].expected_modules == (plan.module_hint,)


def test_static_linking_is_flagged_only_when_ebpf_is_unavailable(tmp_path: Path) -> None:
    target = _elf(tmp_path / "client")
    # Unprivileged, no eCapture, but Frida present — precisely the host the
    # Frida collector exists to serve, and the one where the static-linking
    # note is worth making.
    unprivileged = HostCapabilities(
        posix_sandbox=True,
        privileged=False,
        ecapture_binary=None,
        platform="linux",
        frida_available=True,
        ptrace_scope=1,
    )

    flagged = build_plan(
        _request(collectors=(CollectorFamily.FRIDA,)),
        artifact_path=target,
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        evidence=(_openssl_evidence(),),
        host=unprivileged,
    )
    assert CoverageFlag.DYNAMIC_STATIC_LINK_REQUIRES_EBPF in _flags(flagged)
    # Advisory, not blocking — Frida may still observe something useful.
    assert flagged.runnable is True

    with_ebpf = build_plan(
        _request(),
        artifact_path=target,
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        evidence=(_openssl_evidence(),),
        host=_CAPABLE_HOST,
    )
    assert CoverageFlag.DYNAMIC_STATIC_LINK_REQUIRES_EBPF not in _flags(with_ebpf)


def test_static_linking_is_not_flagged_without_openssl_evidence(tmp_path: Path) -> None:
    plan = build_plan(
        _request(collectors=(CollectorFamily.FRIDA,)),
        artifact_path=_elf(tmp_path / "client"),
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        evidence=(),
        host=HostCapabilities(
            posix_sandbox=True, privileged=False, ecapture_binary=None, platform="linux"
        ),
    )

    assert CoverageFlag.DYNAMIC_STATIC_LINK_REQUIRES_EBPF not in _flags(plan)


def test_every_refusal_is_reported_not_just_the_first(tmp_path: Path) -> None:
    """A caller fixing one problem should not have to re-run to discover the
    next one — the checks are independent and all of them report."""
    plan = build_plan(
        _request(launch=(str(tmp_path / "missing"),), peer="nonsense"),
        artifact_path=_elf(tmp_path / "client"),
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=HostCapabilities(
            posix_sandbox=False, privileged=False, ecapture_binary=None, platform="haiku"
        ),
    )

    details = " | ".join(r.detail or "" for r in plan.refusals)
    assert "sandbox host implementation" in details
    assert "could not be resolved" in details
    assert "unrecognized peer" in details


def test_an_unreadable_artifact_refuses_instead_of_raising(tmp_path: Path) -> None:
    """Runtime inference reads the file. A path it cannot open (here, a
    directory) has to come back as a refusal — `build_plan` never raises at
    a caller who asked a reasonable question badly."""
    unreadable = tmp_path / "adirectory"
    unreadable.mkdir()

    plan = build_plan(
        _request(launch=(str(_elf(tmp_path / "client")),)),
        artifact_path=unreadable,
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        host=_CAPABLE_HOST,
    )

    assert plan.runnable is False
    assert any("to infer its runtime" in r.detail for r in plan.refusals if r.detail)


def test_static_linking_also_reads_the_library_field_not_only_provided_by(
    tmp_path: Path,
) -> None:
    """Two producers name a library two different ways — M5 fills
    `provided_by`, others fill `library`. Both count, or the flag would fire
    for some producers and silently not for others."""
    record = replace(_openssl_evidence(), provided_by=None, library="wolfSSL", evidence_id="E2")

    plan = build_plan(
        _request(collectors=(CollectorFamily.FRIDA,)),
        artifact_path=_elf(tmp_path / "client"),
        sandbox_root=tmp_path,
        artifact_sha256=_SHA,
        evidence=(record,),
        host=HostCapabilities(
            posix_sandbox=True, privileged=False, ecapture_binary=None, platform="linux"
        ),
    )

    assert CoverageFlag.DYNAMIC_STATIC_LINK_REQUIRES_EBPF in _flags(plan)


def test_detect_reports_this_host_without_running_anything() -> None:
    host = HostCapabilities.detect()

    assert host.platform == sys.platform
    assert host.posix_sandbox is hasattr(os, "setsid")


def test_request_round_trips_to_a_dict() -> None:
    request = _request(runtime=RuntimeKind.NATIVE, environment=(("TLS_DEBUG", "1"),))

    assert request.to_dict()["runtime"] == "native"
    assert request.to_dict()["environment"] == {"TLS_DEBUG": "1"}
    assert request.to_dict()["collectors"] == ["ebpf"]
