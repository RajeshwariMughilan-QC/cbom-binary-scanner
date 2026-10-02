"""The routing exception table (architecture doc §5/§10), made executable.

Identifies a file by its actual content — never by extension, which is
unreliable and easily spoofed — and emits a **work plan**: a list of
analyzer targets, not a single choice. Several formats route to more than
one target simultaneously (mixed-mode .NET assemblies split across managed
and native; every format still gets considered by M4/artifact-scanning and
M5/SCA in parallel regardless of what this router decides, per the
architecture doc's "M2/M3/M4/M5 run in parallel, not as routing
alternatives" decision — that parallelism is the caller's concern, not this
router's; this router answers only "is this managed bytecode, native code,
or both".

Every check here is bounds-checked against the actual byte count read —
a truncated or hostile file degrades to UNRECOGNIZED_FORMAT, never an
exception.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from cbom_binary_scanner._internal.dispatch.pe import PeManagedStatus, classify_pe
from cbom_binary_scanner._internal.evidence import CoverageFlag, CoverageRecord

_MAGIC_READ_SIZE = 8
# Bounded scan window for marker-string heuristics (Go/Rust/GraalVM) and for
# PE structural parsing — not the whole file, per "bounded everything". A
# CLR/COR20 header and buildinfo markers are conventionally near the start
# of a binary; a match beyond this window is a documented, accepted miss,
# not a silent one (see docs/ingestion.md).
_SCAN_WINDOW_BYTES = 4 * 1024 * 1024

_ZIP_MAGIC = b"PK\x03\x04"
_ZIP_EMPTY_MAGIC = b"PK\x05\x06"
_CAFEBABE = b"\xca\xfe\xba\xbe"
_WASM_MAGIC = b"\x00asm"
_OAT_MAGIC = b"oat\n"
_DEX_MAGIC = b"dex\n"  # Android Dalvik bytecode — distinct from OAT's "oat\n" above,
# no ambiguity between the two despite the similar-looking magics.
_ELF_MAGIC = b"\x7fELF"
_MZ_MAGIC = b"MZ"
_AR_MAGIC = b"!<arch>\n"  # Unix ar archive — static libraries (.a), found during
# the gap-closure pipeline work: a real .a is neither ELF/PE/Mach-O nor a zip/tar,
# so without this it silently fell to UNRECOGNIZED_FORMAT and never reached any
# native tier — confirmed by a failing end-to-end test against a real corpus
# libsodium.a before this branch existed.
_MACHO_THIN_MAGICS = (
    b"\xfe\xed\xfa\xce",  # 32-bit BE
    b"\xce\xfa\xed\xfe",  # 32-bit LE
    b"\xfe\xed\xfa\xcf",  # 64-bit BE
    b"\xcf\xfa\xed\xfe",  # 64-bit LE
)
_FAT_ARCH_COUNT_MIN = 1
_FAT_ARCH_COUNT_MAX = 30  # QDrishti's proven heuristic for CAFEBABE disambiguation


class AnalyzerTarget(Enum):
    MANAGED_JVM = "managed_jvm"
    MANAGED_DOTNET = "managed_dotnet"
    MANAGED_DEX = "managed_dex"
    NATIVE = "native"


@dataclass(frozen=True)
class RuntimeHint:
    """Best-effort, non-authoritative metadata about a NATIVE-routed file.
    Never used for routing itself (routing is structural/magic-byte only) —
    consumed by later analysis phases (M3) as a hint about which
    specialised recovery to try first. A false negative here just means the
    generic native path runs instead of a specialised one; it never causes
    a file to be dropped from the work plan."""

    go_marker: bool = False
    rust_marker: bool = False
    graalvm_marker: bool = False


_NO_HINT = RuntimeHint()


@dataclass(frozen=True)
class WorkPlan:
    targets: tuple[AnalyzerTarget, ...]
    reason: str
    runtime_hint: RuntimeHint = _NO_HINT
    coverage: tuple[CoverageRecord, ...] = ()


def _scan_markers(data: bytes) -> RuntimeHint:
    return RuntimeHint(
        go_marker=b"Go build ID:" in data or b"runtime.buildVersion" in data,
        rust_marker=b"rustc" in data and b".rs" in data,
        graalvm_marker=b"com.oracle.svm" in data or b"org.graalvm" in data,
    )


def _route_native(path: Path, reason: str) -> WorkPlan:
    with path.open("rb") as f:
        window = f.read(_SCAN_WINDOW_BYTES)
    return WorkPlan((AnalyzerTarget.NATIVE,), reason=reason, runtime_hint=_scan_markers(window))


def _route_pe(path: Path) -> WorkPlan:
    with path.open("rb") as f:
        window = f.read(_SCAN_WINDOW_BYTES)
    status = classify_pe(window)
    hint = _scan_markers(window)
    if status is PeManagedStatus.MANAGED_ONLY:
        return WorkPlan(
            (AnalyzerTarget.MANAGED_DOTNET,),
            reason="PE with a CLR header and COMIMAGE_FLAGS_ILONLY set — pure managed .NET",
            runtime_hint=hint,
        )
    if status is PeManagedStatus.MIXED:
        return WorkPlan(
            (AnalyzerTarget.MANAGED_DOTNET, AnalyzerTarget.NATIVE),
            reason=(
                "PE with a CLR header but ILONLY not set — mixed-mode (C++/CLI) or "
                "ReadyToRun; split and send both ways (architecture doc §5)"
            ),
            runtime_hint=hint,
        )
    if status is PeManagedStatus.NATIVE_ONLY:
        return WorkPlan(
            (AnalyzerTarget.NATIVE,),
            reason="PE with no CLR header — native, possibly .NET NativeAOT (architecture doc §5)",
            runtime_hint=hint,
        )
    # UNPARSEABLE / NOT_A_PE despite the MZ magic: never silently drop the
    # file from the work plan — default to native rather than nothing.
    return WorkPlan(
        (AnalyzerTarget.NATIVE,),
        reason=f"MZ magic present but PE structure did not parse ({status.value}); "
        "defaulting to native rather than dropping the file",
        runtime_hint=hint,
    )


def route(path: Path, *, display_name: str | None = None) -> WorkPlan:
    """``display_name`` is how a coverage detail names the file — the
    containment path the user knows (`app.jar!/lib/x.bin`), not the
    extraction temp path, which differs every run and leaks a local path
    into the CBOM."""
    with path.open("rb") as f:
        head = f.read(_MAGIC_READ_SIZE)

    if head[:4] == _CAFEBABE:
        if len(head) >= 8:
            (nfat_arch,) = struct.unpack_from(">I", head, 4)
            if _FAT_ARCH_COUNT_MIN <= nfat_arch <= _FAT_ARCH_COUNT_MAX:
                return _route_native(
                    path, reason="Mach-O fat binary (CAFEBABE, plausible arch count)"
                )
        return WorkPlan(
            (AnalyzerTarget.MANAGED_JVM,),
            reason="JVM classfile (CAFEBABE, not a plausible Mach-O fat arch count)",
        )

    if head.startswith(_WASM_MAGIC):
        return _route_native(
            path,
            reason="WebAssembly module — native family, not managed bytecode (architecture doc §5)",
        )

    if head.startswith(_ZIP_MAGIC) or head.startswith(_ZIP_EMPTY_MAGIC):
        return WorkPlan(
            (AnalyzerTarget.MANAGED_JVM,),
            reason="zip container (jar/war/ear/aar/apk/appx/nupkg family)",
        )

    if head.startswith(_OAT_MAGIC):
        return _route_native(
            path,
            reason="Android OAT — AOT-compiled native code, not Android bytecode "
            "(architecture doc §10)",
        )

    if head.startswith(_DEX_MAGIC):
        # Gap-closure roadmap Phase 1: routed to a real analyzer
        # (managed/dex_resolver.py) rather than dropped — the optional
        # `androguard` dependency's absence is handled by the analyzer
        # itself (ANDROID_LIB_MISSING), not by silently declining to route
        # here, so a WorkPlan with no androguard installed still routes
        # correctly and degrades honestly at analysis time.
        return WorkPlan(
            (AnalyzerTarget.MANAGED_DEX,),
            reason="Android DEX (Dalvik bytecode)",
        )

    if head[:4] in _MACHO_THIN_MAGICS:
        return _route_native(path, reason="Mach-O thin binary")

    if head.startswith(_ELF_MAGIC):
        return _route_native(path, reason="ELF binary")

    if head.startswith(_MZ_MAGIC):
        return _route_pe(path)

    if head == _AR_MAGIC:
        return _route_native(
            path, reason="Unix ar archive (static library, .a) — scanned as native"
        )

    return WorkPlan(
        (),
        reason="no known format matched",
        coverage=(
            CoverageRecord(CoverageFlag.UNRECOGNIZED_FORMAT, detail=display_name or str(path)),
        ),
    )
