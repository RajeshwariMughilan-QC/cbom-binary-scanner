"""Phase L2 on Mach-O — a different format problem, not a port of the ELF one.

An ELF symbol carries `st_size`, so containment is exact. Mach-O's `nlist`
has **no size field at all**, so bounding a symbol by the next one would be
nearest-preceding under another name — which `symbols.py` refuses everywhere
else, for the reason D14 made concrete.

`LC_FUNCTION_STARTS` resolves it for code: the linker emits every function's
exact start so a debugger can recover boundaries without guessing, which
makes the extent derived rather than inferred. Data symbols have no
equivalent, so they match their own address and nothing more — a narrower
claim, and the honest one.

Run against the two real `.dylib` fixtures, cross-compiled with clang+lld
(see `test_macho.py`), not against anything synthesised here.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from cbom_binary_scanner._internal.native.macho import lief_available
from cbom_binary_scanner._internal.native.symbols import build_symbol_index, is_macho

_FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "native"
_CRYPTO = _FIXTURES / "libcryptofixture.dylib"
_HELPER = _FIXTURES / "libhelpercrypto.dylib"

_needs_lief = pytest.mark.skipif(not lief_available(), reason="the `macho` extra is absent")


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
    """The whole point: a function covers a range, not just its entry point,
    and that range is read from the load command rather than guessed."""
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
    """`_CCCryptorCreate` is undefined here — it names a dependency, not a
    place in this binary, and reporting it as a location would be wrong."""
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
