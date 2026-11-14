"""Routing table (architecture doc §5, §10).

Identifies a file by content, never by extension, and returns a work plan:
managed, native, or both (mixed-mode .NET). M4 and M5 run on every file
regardless; that is the caller's job.

All reads are bounds-checked; bad input gives UNRECOGNIZED_FORMAT, never raises.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from cbom_binary_scanner._internal.dispatch.documents import is_document
from cbom_binary_scanner._internal.dispatch.pe import PeManagedStatus, classify_pe
from cbom_binary_scanner._internal.evidence import CoverageFlag, CoverageRecord
from cbom_binary_scanner._internal.managed.jar_metadata import is_jar_metadata
from cbom_binary_scanner._internal.python.magic import classify as classify_pyc_magic
from cbom_binary_scanner._internal.python.source import MAX_SOURCE_BYTES, classify_source
from cbom_binary_scanner._internal.scripts.detect import MAX_SCRIPT_BYTES, script_language
from cbom_binary_scanner._internal.scripts.gem_metadata import is_gem_member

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
    MANAGED_PYTHON = "managed_python"  # .pyc bytecode or a .py script (dossier 0024)
    SCRIPT = "script"  # JavaScript / TypeScript, PHP, Ruby source (dossier 0034)
    NATIVE = "native"


@dataclass(frozen=True)
class RuntimeHint:
    """Hint for M3 about which specialised recovery to try first on a native file.

    Not used for routing. A miss just means the generic path runs."""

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
    """Build the work plan for `data`.

    `display_name` is the containment path shown in coverage details
    (`app.jar!/lib/x.bin`), not the temp extraction path."""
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

    pyc = classify_pyc_magic(head[:4])
    if pyc is not None:
        version = f"{pyc.version[0]}.{pyc.version[1]}"
        return WorkPlan(
            (AnalyzerTarget.MANAGED_PYTHON,),
            reason=(
                f"Python bytecode (.pyc magic {pyc.magic}, Python {version}, {pyc.status.value})"
            ),
        )

    if path.stat().st_size <= MAX_SCRIPT_BYTES:  # before Python: `x = 1` is both
        name = display_name or path.name
        language = script_language(name.rsplit("/", 1)[-1], path.read_bytes()[:65536])
        if language is not None:
            return WorkPlan(
                (AnalyzerTarget.SCRIPT,),
                reason=f"{language} source (by its extension or shebang; dossier 0034)",
            )

    if path.stat().st_size <= MAX_SOURCE_BYTES:
        name = display_name or path.name
        verdict = classify_source(path.read_bytes(), name.rsplit("/", 1)[-1])
        if verdict.is_python:
            return WorkPlan(
                (AnalyzerTarget.MANAGED_PYTHON,),
                reason="Python source (a python shebang, or text that compiles; dossier 0024)",
            )

    if display_name and is_jar_metadata(display_name):
        # Read for bundled libraries in pipeline.py; not code, so not a gap (jar_metadata.py).
        return WorkPlan((), reason="JVM archive metadata (META-INF)")
    if display_name and is_gem_member(tuple(display_name.split("!/"))):
        # Read for the gem's name and version in pipeline.py (scripts/gem_metadata.py).
        return WorkPlan((), reason="RubyGems package metadata")
    if display_name and is_document(display_name):
        # A licence, README or stylesheet: known, with nothing to analyse (documents.py).
        return WorkPlan((), reason="a document shipped in the package")

    return WorkPlan(
        (),
        reason="no known format matched",
        coverage=(
            CoverageRecord(CoverageFlag.UNRECOGNIZED_FORMAT, detail=display_name or str(path)),
        ),
    )
