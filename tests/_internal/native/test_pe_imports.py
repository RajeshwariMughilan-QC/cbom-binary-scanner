"""PE import-table tests on real binaries.

- `CryptoIl.dll` (tracked): full parse path on every platform; one import.
- `python.exe`: many imports across DLLs; Windows only (on Linux it is ELF).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from cbom_binary_scanner._internal.native.binary_image import ImageFormat, read_image

PYTHON_EXE = Path(sys.executable)
# Tracked in git (unlike corpus/build/, which is .gitignored and absent on a
# fresh CI checkout) — so this fixture is available on every host.
_REAL_PE = (
    Path(__file__).parent.parent.parent / "fixtures" / "managed" / "dotnet_dll" / "CryptoIl.dll"
)


def _imports(data: bytes) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(linked DLLs, imported names) of a PE; empty for anything else."""
    image = read_image(data)
    if image is None or image.format is not ImageFormat.PE:
        return (), ()
    return image.needed_libraries, image.imported_names


_WINDOWS_ONLY = pytest.mark.skipif(
    sys.platform != "win32",
    reason="python.exe is only a PE on Windows; see module docstring",
)


def test_real_tracked_pe_import_table_is_walked_on_any_platform() -> None:
    # A managed PE still carries a genuine unmanaged import table: the CLR
    # bootstrap stub. One DLL, one function — verified against the real
    # fixture, not assumed — which is exactly enough to prove the descriptor
    # walk and RVA translation work end to end.
    dlls, functions = _imports(_REAL_PE.read_bytes())
    assert dlls == ("mscoree.dll",)
    assert functions == ("_CorDllMain",)


def _corrupt(name: bytes) -> bytes:
    data = bytearray(_REAL_PE.read_bytes())
    at = data.index(name + b"\x00")
    data[at] = 0x01  # a control byte where the ASCII name should start
    return bytes(data)


def test_a_damaged_import_name_is_dropped_not_reported_as_junk() -> None:
    """Non-ASCII import names are dropped (a damaged apphost once gave 365 junk imports)."""
    dlls, functions = _imports(_corrupt(b"_CorDllMain"))

    assert dlls == ("mscoree.dll",)
    assert functions == ()


def test_a_descriptor_without_a_valid_dll_name_is_skipped_whole() -> None:
    dlls, functions = _imports(_corrupt(b"mscoree.dll"))

    assert dlls == ()
    assert functions == ()  # its thunks are not trusted either


@_WINDOWS_ONLY
def test_real_python_exe_links_kernel32() -> None:
    dlls, _ = _imports(PYTHON_EXE.read_bytes())
    assert any(dll.lower() == "kernel32.dll" for dll in dlls)


@_WINDOWS_ONLY
def test_real_python_exe_imports_known_kernel32_functions() -> None:
    _, functions = _imports(PYTHON_EXE.read_bytes())
    assert "GetCommandLineW" in functions
    assert "GetCurrentProcess" in functions


def test_non_pe_bytes_yield_empty_result() -> None:
    dlls, functions = _imports(b"not a pe file")
    assert dlls == ()
    assert functions == ()


def test_pe_with_no_import_directory_yields_empty_result() -> None:
    # A managed-only PE fixture (from test_pe.py's builder) has no import
    # directory populated in our minimal construction — exercises the
    # "well-formed PE, but nothing in the import directory" path.
    from tests._internal.dispatch.test_pe import _build_pe

    data = _build_pe(pe_plus=False, with_clr=True, ilonly=True)
    dlls, functions = _imports(data)
    assert dlls == ()
    assert functions == ()
