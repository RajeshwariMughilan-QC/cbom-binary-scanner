"""Router tests.

Magic-byte cases use minimal headers (only the first bytes are read). The
CAFEBABE and native-PE cases also use this machine's `python.exe`."""

from __future__ import annotations

import struct
import sys
import zipfile
from pathlib import Path

from cbom_binary_scanner._internal.dispatch.router import AnalyzerTarget, route
from cbom_binary_scanner._internal.evidence import CoverageFlag
from tests._internal.dispatch.test_pe import _build_pe


def _write(tmp_path: Path, name: str, data: bytes) -> Path:
    p = tmp_path / name
    p.write_bytes(data)
    return p


def test_java_classfile_cafebabe_not_a_plausible_fat_arch_count(tmp_path: Path) -> None:
    # minor_version=0, major_version=52 (Java 8) -> BE u32 at offset 4 is 52,
    # outside the 1-30 plausible-fat-arch-count window.
    data = b"\xca\xfe\xba\xbe" + struct.pack(">HH", 0, 52) + b"\x00" * 8
    path = _write(tmp_path, "Foo.class", data)

    plan = route(path)

    assert plan.targets == (AnalyzerTarget.MANAGED_JVM,)


def test_macho_fat_cafebabe_plausible_fat_arch_count(tmp_path: Path) -> None:
    # nfat_arch = 2, a plausible Mach-O fat binary architecture count.
    data = b"\xca\xfe\xba\xbe" + struct.pack(">I", 2) + b"\x00" * 16
    path = _write(tmp_path, "universal", data)

    plan = route(path)

    assert plan.targets == (AnalyzerTarget.NATIVE,)


def test_wasm_module_routes_to_native_family(tmp_path: Path) -> None:
    data = b"\x00asm\x01\x00\x00\x00"
    path = _write(tmp_path, "module.wasm", data)

    plan = route(path)

    assert plan.targets == (AnalyzerTarget.NATIVE,)


def test_zip_container_routes_to_managed_jvm(tmp_path: Path) -> None:
    path = tmp_path / "app.jar"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("Foo.class", b"stub")

    plan = route(path)

    assert plan.targets == (AnalyzerTarget.MANAGED_JVM,)


def test_android_oat_routes_to_native_not_managed(tmp_path: Path) -> None:
    """OAT is AOT-compiled native code, so it routes to native (architecture doc §10)."""
    data = b"oat\n079\x00" + b"\x00" * 32
    path = _write(tmp_path, "boot.oat", data)

    plan = route(path)

    assert plan.targets == (AnalyzerTarget.NATIVE,)


def test_elf_magic_routes_to_native(tmp_path: Path) -> None:
    data = b"\x7fELF" + b"\x00" * 32
    path = _write(tmp_path, "libfoo.so", data)

    plan = route(path)

    assert plan.targets == (AnalyzerTarget.NATIVE,)


def test_ar_archive_magic_routes_to_native(tmp_path: Path) -> None:
    """A `.a` static library routes to native (it used to be UNRECOGNIZED_FORMAT)."""
    data = b"!<arch>\n" + b"padding-that-looks-like-ar-member-headers"
    path = _write(tmp_path, "libfoo.a", data)

    plan = route(path)

    assert plan.targets == (AnalyzerTarget.NATIVE,)


def test_macho_thin_64_routes_to_native(tmp_path: Path) -> None:
    data = b"\xcf\xfa\xed\xfe" + b"\x00" * 32  # 64-bit LE thin Mach-O
    path = _write(tmp_path, "libfoo.dylib", data)

    plan = route(path)

    assert plan.targets == (AnalyzerTarget.NATIVE,)


def test_unrecognized_format_yields_empty_targets_and_a_coverage_flag(tmp_path: Path) -> None:
    path = _write(tmp_path, "mystery.bin", b"not a known format at all")

    plan = route(path)

    assert plan.targets == ()
    assert any(c.flag is CoverageFlag.UNRECOGNIZED_FORMAT for c in plan.coverage)


def test_real_native_windows_executable_routes_to_native() -> None:
    """This interpreter's `python.exe` (native PE, no CLR header) routes to native."""
    real_exe = Path(sys.executable)
    assert real_exe.exists()

    plan = route(real_exe)

    assert plan.targets == (AnalyzerTarget.NATIVE,)


def test_go_marker_string_sets_runtime_hint_on_native_target(tmp_path: Path) -> None:
    data = b"\x7fELF" + b"\x00" * 64 + b"runtime.buildVersion" + b"\x00" * 64
    path = _write(tmp_path, "gobinary", data)

    plan = route(path)

    assert plan.targets == (AnalyzerTarget.NATIVE,)
    assert plan.runtime_hint.go_marker is True
    assert plan.runtime_hint.rust_marker is False


_REAL_RUST_LIB = (
    Path(__file__).parent.parent.parent / "fixtures" / "native" / "libtestrust_x86_64.so"
)
_REAL_DEX = Path(__file__).parent.parent.parent / "fixtures" / "native" / "classes.dex"


def test_real_rust_binary_sets_runtime_hint_on_native_target() -> None:
    """A real `rustc -O --crate-type=cdylib` library sets the Rust runtime hint."""
    plan = route(_REAL_RUST_LIB)

    assert plan.targets == (AnalyzerTarget.NATIVE,)
    assert plan.runtime_hint.rust_marker is True


def test_real_dex_bytecode_is_recognized_not_unrecognized() -> None:
    """Real Dalvik bytecode (built with `d8`) routes to MANAGED_DEX."""
    plan = route(_REAL_DEX)

    assert plan.targets == (AnalyzerTarget.MANAGED_DEX,)
    assert not any(c.flag is CoverageFlag.UNRECOGNIZED_FORMAT for c in plan.coverage)


def test_dex_and_oat_magics_remain_distinguishable(tmp_path: Path) -> None:
    """`dex\\n` and `oat\\n` magics are told apart."""
    dex_path = _write(tmp_path, "classes.dex", b"dex\n035\x00" + b"\x00" * 32)
    oat_path = _write(tmp_path, "boot.oat", b"oat\n079\x00" + b"\x00" * 32)

    dex_plan = route(dex_path)
    oat_plan = route(oat_path)

    assert dex_plan.targets == (AnalyzerTarget.MANAGED_DEX,)
    assert oat_plan.targets == (AnalyzerTarget.NATIVE,)


def test_managed_dotnet_pe_routes_to_managed_dotnet_only(tmp_path: Path) -> None:
    data = _build_pe(pe_plus=False, with_clr=True, ilonly=True)
    path = _write(tmp_path, "Managed.dll", data)

    plan = route(path)

    assert plan.targets == (AnalyzerTarget.MANAGED_DOTNET,)


def test_mixed_mode_pe_routes_to_both_managed_and_native(tmp_path: Path) -> None:
    """A mixed-mode PE routes to both managed and native (architecture doc §5)."""
    data = _build_pe(pe_plus=False, with_clr=True, ilonly=False)
    path = _write(tmp_path, "Mixed.dll", data)

    plan = route(path)

    assert plan.targets == (AnalyzerTarget.MANAGED_DOTNET, AnalyzerTarget.NATIVE)


def test_native_only_pe_routes_to_native_only(tmp_path: Path) -> None:
    data = _build_pe(pe_plus=False, with_clr=False, ilonly=False)
    path = _write(tmp_path, "native.exe", data)

    plan = route(path)

    assert plan.targets == (AnalyzerTarget.NATIVE,)
