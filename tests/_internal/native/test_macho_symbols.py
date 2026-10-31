"""Phase L2 on Mach-O: offset -> function name.

`nlist` has no size field, so bounding a symbol by the next one would be
nearest-preceding guessing. `LC_FUNCTION_STARTS` gives exact function
starts, so code extents are derived. Data symbols match only their own
address. Uses the real dylib fixtures from `test_macho.py`.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from cbom_binary_scanner._internal.native.macho import lief_available
from cbom_binary_scanner._internal.native.symbols import build_symbol_index, is_macho

_FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "native"
_CRYPTO = _FIXTURES / "libcryptofixture.dylib"
_HELPER = _FIXTURES / "libhelpercrypto.dylib"

_needs_lief = pytest.mark.skipif(not lief_available(), reason="lief is not installed")


def test_mach_o_magics_are_recognised_and_others_are_not() -> None:
    assert is_macho(b"\xcf\xfa\xed\xfe" + b"\x00" * 32) is True  # 64-bit LE
    assert is_macho(b"\xca\xfe\xba\xbe" + b"\x00" * 32) is True  # fat
    assert is_macho(b"\x7fELF" + b"\x00" * 32) is False
    assert is_macho(b"MZ" + b"\x00" * 32) is False
    assert is_macho(b"") is False


@_needs_lief
def test_a_function_resolves_by_address_in_a_real_dylib() -> None:
    data = _CRYPTO.read_bytes()
    index = build_symbol_index(data)

    names = {
        symbol.name for offset in range(0, len(data), 4) if (symbol := index.at(offset)) is not None
    }

    assert "_fixture_encrypt" in names


@_needs_lief
def test_function_extents_come_from_LC_FUNCTION_STARTS() -> None:
    """Function extents come from `LC_FUNCTION_STARTS`, not guessing."""
    data = _CRYPTO.read_bytes()
    index = build_symbol_index(data)

    entry = next(
        symbol
        for offset in range(0, len(data), 4)
        if (symbol := index.at(offset)) is not None and symbol.name == "_fixture_encrypt"
    )

    assert entry.is_function is True
    assert entry.size > 0, "a function with no extent means function_starts was not read"


@_needs_lief
def test_a_second_dylib_resolves_independently() -> None:
    data = _HELPER.read_bytes()
    index = build_symbol_index(data)

    names = {
        symbol.name for offset in range(0, len(data), 4) if (symbol := index.at(offset)) is not None
    }

    assert "_helper_noop" in names
    assert "_fixture_encrypt" not in names


@_needs_lief
def test_imported_symbols_are_not_treated_as_locations() -> None:
    """Undefined imports (`_CCCryptorCreate`) are not locations."""
    data = _CRYPTO.read_bytes()
    index = build_symbol_index(data)

    names = {
        symbol.name for offset in range(0, len(data), 4) if (symbol := index.at(offset)) is not None
    }

    assert "_CCCryptorCreate" not in names
    assert "dyld_stub_binder" not in names


@_needs_lief
def test_a_truncated_mach_o_yields_an_empty_index_rather_than_raising() -> None:
    truncated = _CRYPTO.read_bytes()[:64]

    assert build_symbol_index(truncated).at(0) is None


def test_a_mach_o_magic_with_no_body_is_handled() -> None:
    """Reached with or without LIEF: the magic check runs first."""
    assert build_symbol_index(b"\xcf\xfa\xed\xfe" + b"\x00" * 16).at(0) is None
