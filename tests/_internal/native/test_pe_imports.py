"""Real-PE fixtures for the import-table parser, on two tiers.

`CryptoIl.dll` is a tracked-in-git real PE, so it exercises the full parse
path — DOS header, PE header, data directories, import descriptor, RVA-to-
file-offset translation, hint/name resolution — on *every* platform,
including Linux CI. Its import table is small (one DLL, one function), which
is enough to prove the walk works but not that it scales.

python.exe (this interpreter's own executable) is the complex, production
counterpart: dozens of imports across several DLLs, zero setup cost. It is
necessarily Windows-only, and is guarded as such — on Linux `sys.executable`
is an ELF, `parse_pe_imports` correctly returns empty, and the assertions
below would fail on a platform difference rather than on the behaviour under
test. That guard was missing until a full Linux run surfaced it: the module
docstring already said "wherever tests run on Windows", but nothing enforced
it, so both tests failed on the project's own declared CI platform
(`ubuntu-latest`). The `CryptoIl.dll` tier exists so that guard doesn't
leave Linux with no real-PE coverage at all.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from cbom_binary_scanner._internal.native.pe_imports import parse_pe_imports

PYTHON_EXE = Path(sys.executable)
# Tracked in git (unlike corpus/build/, which is .gitignored and absent on a
# fresh CI checkout) — so this fixture is available on every host.
_REAL_PE = (
    Path(__file__).parent.parent.parent / "fixtures" / "managed" / "dotnet_dll" / "CryptoIl.dll"
)

_WINDOWS_ONLY = pytest.mark.skipif(
    sys.platform != "win32",
    reason="python.exe is only a PE on Windows; see module docstring",
)


def test_real_tracked_pe_import_table_is_walked_on_any_platform() -> None:
    # A managed PE still carries a genuine unmanaged import table: the CLR
    # bootstrap stub. One DLL, one function — verified against the real
    # fixture, not assumed — which is exactly enough to prove the descriptor
    # walk and RVA translation work end to end.
    result = parse_pe_imports(_REAL_PE.read_bytes())
    assert result.linked_dlls == ("mscoree.dll",)
    assert result.imported_functions == ("_CorDllMain",)


@_WINDOWS_ONLY
def test_real_python_exe_links_kernel32() -> None:
    result = parse_pe_imports(PYTHON_EXE.read_bytes())
    assert any(dll.lower() == "kernel32.dll" for dll in result.linked_dlls)


@_WINDOWS_ONLY
def test_real_python_exe_imports_known_kernel32_functions() -> None:
    result = parse_pe_imports(PYTHON_EXE.read_bytes())
    assert "GetCommandLineW" in result.imported_functions
    assert "GetCurrentProcess" in result.imported_functions


def test_non_pe_bytes_yield_empty_result() -> None:
    result = parse_pe_imports(b"not a pe file")
    assert result.linked_dlls == ()
    assert result.imported_functions == ()


def test_pe_with_no_import_directory_yields_empty_result() -> None:
    # A managed-only PE fixture (from test_pe.py's builder) has no import
    # directory populated in our minimal construction — exercises the
    # "well-formed PE, but nothing in the import directory" path.
    from tests._internal.dispatch.test_pe import _build_pe

    data = _build_pe(pe_plus=False, with_clr=True, ilonly=True)
    result = parse_pe_imports(data)
    assert result.linked_dlls == ()
    assert result.imported_functions == ()
