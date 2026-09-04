"""python.exe (this interpreter's own executable) is a real, complex,
production PE — a genuine real-world fixture for the import-table parser,
zero setup cost, always available wherever tests run on Windows."""

from __future__ import annotations

import sys
from pathlib import Path

from cbom_binary_scanner._internal.native.pe_imports import parse_pe_imports

PYTHON_EXE = Path(sys.executable)


def test_real_python_exe_links_kernel32() -> None:
    result = parse_pe_imports(PYTHON_EXE.read_bytes())
    assert any(dll.lower() == "kernel32.dll" for dll in result.linked_dlls)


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
