"""Phases L1/L2 on real corpus archives: place an offset and name its function.

Real compiler output, not hand-built headers (dossier 0002: a parser can
pass its own fixture and fail on real binaries). Skipped without `corpus/build`.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from cbom_binary_scanner._internal.native.ar_archive import archive_members
from cbom_binary_scanner._internal.native.binary_image import read_image
from cbom_binary_scanner._internal.native.placement import (
    Placement,
    resolve,
    sections_of,
)
from cbom_binary_scanner._internal.native.symbols import (
    Symbol,
    _containing,
    build_symbol_index,
    resolve_symbol,
    symbols_of,
)
from cbom_binary_scanner._internal.native.xrefs import _index_member, build_xref_index

_CORPUS = Path(__file__).parent.parent.parent.parent / "corpus" / "build"
_ARCHIVE = _CORPUS / "openssl" / "gcc-O2" / "libcrypto.a"
_MISSING = "corpus/build absent — run `make corpus`"

_needs_archive = pytest.mark.skipif(not _ARCHIVE.is_file(), reason=_MISSING)


# --------------------------------------------------------------- containment


def _symbol(name: str, value: int, size: int) -> Symbol:
    return Symbol(name=name, section_index=1, value=value, size=size, is_function=True)


def test_an_offset_inside_a_sized_symbol_resolves_to_it() -> None:
    candidates = [_symbol("a", 0x00, 0x10), _symbol("b", 0x10, 0x10)]

    assert _containing(candidates, 0x00) is candidates[0]
    assert _containing(candidates, 0x0F) is candidates[0]
    assert _containing(candidates, 0x10) is candidates[1]
    assert _containing(candidates, 0x1F) is candidates[1]


def test_an_offset_past_a_symbols_declared_extent_resolves_to_nothing() -> None:
    """An offset past a symbol's extent resolves to nothing."""
    candidates = [_symbol("AES_encrypt", 0x00, 0x10)]

    assert _containing(candidates, 0x10) is None
    assert _containing(candidates, 0x1000) is None


def test_a_zero_sized_symbol_matches_only_its_own_address() -> None:
    """A zero-sized symbol matches only its own address."""
    candidates = [_symbol("label", 0x20, 0)]

    assert _containing(candidates, 0x20) is candidates[0]
    assert _containing(candidates, 0x21) is None


def test_an_empty_candidate_list_resolves_to_nothing() -> None:
    assert _containing([], 0) is None


# ------------------------------------------------------------------ L1: ELF


@_needs_archive
def test_archive_offsets_resolve_to_a_member_and_a_section() -> None:
    """An archive offset resolves to a member and section (no address)."""
    data = _ARCHIVE.read_bytes()

    placed = [resolve(data, off) for off in range(0, len(data), len(data) // 400)]
    useful = [p for p in placed if p is not None and p.section]

    assert len(useful) > 100
    for placement in useful:
        assert placement.member and placement.member.endswith(".o")
        assert placement.section is not None
        assert placement.section.startswith(".")
        assert placement.section_offset is not None
        # Relocatable objects are unplaced in the address space, and saying
        # `0x0` would be a lie rather than an absence.
        assert placement.virtual_address is None


@_needs_archive
def test_a_relocatable_object_reports_no_virtual_address() -> None:
    data = _ARCHIVE.read_bytes()

    for section in sections_of(data):  # a bare archive has no top-level sections
        raise AssertionError(f"unexpected section {section.name}")

    placement = next(
        p
        for p in (resolve(data, off) for off in range(0, len(data), 4096))
        if p is not None and p.section
    )
    assert placement.virtual_address is None
    assert "unplaced" not in placement.describe()


def test_an_unknown_container_resolves_to_nothing() -> None:
    assert resolve(b"not a binary" * 500, 10) is None
    assert sections_of(b"not a binary" * 500) == ()


def test_an_out_of_range_offset_resolves_to_nothing() -> None:
    assert resolve(b"\x7fELF" + b"\x00" * 1000, 99999) is None
    assert resolve(b"\x7fELF" + b"\x00" * 1000, -1) is None


def test_describe_is_readable_and_says_so_when_it_cannot_place() -> None:
    unplaced = Placement(
        section=None, section_offset=None, virtual_address=None, member=None, member_offset=None
    )
    placed = Placement(
        section=".rodata",
        section_offset=0x12C0,
        virtual_address=0x4A12C0,
        member="aes.o",
        member_offset=0x40,
    )

    assert unplaced.describe() == "unplaced"
    assert placed.describe() == "aes.o .rodata+0x12c0 0x4a12c0"


# ----------------------------------------------------------------- L2: names


@_needs_archive
def test_symbols_resolve_to_real_names_inside_archive_members() -> None:
    data = _ARCHIVE.read_bytes()
    index = build_symbol_index(data)

    named = []
    for offset in range(0, len(data), len(data) // 2000):
        symbol = index.at(offset)
        if symbol is not None:
            named.append(symbol)

    assert len(named) > 200
    assert any(s.is_function for s in named)
    assert all(s.name and not s.name.startswith("\x00") for s in named)


@_needs_archive
def test_the_prebuilt_index_agrees_with_the_one_shot_lookup() -> None:
    """`build_symbol_index` agrees with `resolve_symbol`."""
    data = _ARCHIVE.read_bytes()
    index = build_symbol_index(data)

    for offset in range(0, len(data), len(data) // 300):
        fast = index.at(offset)
        slow = resolve_symbol(data, offset)
        assert (fast.name if fast else None) == (slow.name if slow else None), hex(offset)


@_needs_archive
def test_a_known_constant_table_is_named() -> None:
    """`DES_SPtrans` (OpenSSL's DES table in `.rodata`) is named."""
    data = _ARCHIVE.read_bytes()
    index = build_symbol_index(data)

    found = {
        symbol.name
        for offset in range(0, len(data), 256)
        if (symbol := index.at(offset)) is not None
    }

    assert "DES_SPtrans" in found


def test_a_non_elf_artifact_yields_an_empty_but_usable_index() -> None:
    """A non-ELF artifact gives an empty index, not an error."""
    index = build_symbol_index(b"MZ" + b"\x00" * 4096)

    assert index.at(0) is None
    assert symbols_of(b"MZ" + b"\x00" * 4096) == ()


# ------------------------------------------------------- L3: cross-references


@_needs_archive
def test_a_global_constant_table_names_the_functions_that_use_it() -> None:
    """`DES_SPtrans` is used by `DES_encrypt1` and `DES_encrypt2`."""
    data = _ARCHIVE.read_bytes()
    symbols = build_symbol_index(data)
    xrefs = build_xref_index(data)

    users: tuple[str, ...] = ()
    for offset in range(0, len(data), 128):
        symbol = symbols.at(offset)
        if symbol is not None and symbol.name == "DES_SPtrans":
            users = xrefs.users_of(offset, symbol.name)
            if users:
                break

    assert set(users) == {"DES_encrypt1", "DES_encrypt2"}


@_needs_archive
def test_file_local_tables_resolve_through_section_plus_addend() -> None:
    """`static` tables (e.g. ARIA S-boxes) resolve through section + addend (9 -> 217 users)."""
    data = _ARCHIVE.read_bytes()
    symbols = build_symbol_index(data)
    xrefs = build_xref_index(data)

    aria: dict[str, tuple[str, ...]] = {}
    for offset in range(0, len(data), 512):
        symbol = symbols.at(offset)
        if symbol is None or symbol.is_function or symbol.name not in ("S1", "S2", "X1", "X2"):
            continue
        users = xrefs.users_of(offset, symbol.name)
        if users and any("aria" in u for u in users):
            aria[symbol.name] = users

    assert aria, "expected ARIA's file-local S-boxes to resolve"
    for users in aria.values():
        assert any(u.startswith("ossl_aria") for u in users)


@_needs_archive
def test_references_do_not_leak_between_archive_members() -> None:
    """References do not leak between archive members."""
    data = _ARCHIVE.read_bytes()
    symbols = build_symbol_index(data)
    xrefs = build_xref_index(data)

    by_member: dict[str, set[str]] = {}
    for offset in range(0, len(data) // 4, 256):
        symbol = symbols.at(offset)
        placement = resolve(data, offset)
        if symbol is None or placement is None or placement.member is None:
            continue
        if symbol.name != "__func__.0":  # a name many objects define
            continue
        users = xrefs.users_of(offset, symbol.name)
        if users:
            by_member.setdefault(placement.member, set()).update(users)

    if len(by_member) > 1:
        # No member may report every other member's callers.
        everything = set().union(*by_member.values())
        assert all(users != everything for users in by_member.values())


def test_a_linked_image_has_no_relocations_to_invert() -> None:
    """A linked image has no relocations, so references are unknown, not false."""
    index = build_xref_index(b"MZ" + b"\x00" * 4096)

    assert index.users_of(0, "anything") == ()
    assert index.is_referenced(0, "anything") is None


_FIXTURE_ARCHIVE = (
    Path(__file__).parent.parent.parent / "fixtures" / "native" / "libcrypto_openssl_3_5_8_x86_64.a"
)


@pytest.mark.skipif(
    importlib.util.find_spec("capstone") is None, reason="capstone (the disasm extra) absent"
)
def test_an_x86_64_pc_relative_reference_resolves_to_the_table_not_its_neighbour() -> None:
    """An x86-64 PC-relative reference resolves to its table, not the one before it.

    `lea SM4_SBOX_T1(%rip)` is relocated as `.rodata + (offset - 4)`. Checked
    against sm4.c, and against objdump on 105,005 (table, function) pairs."""
    data = _FIXTURE_ARCHIVE.read_bytes()
    member = next(m for m in archive_members(data) if m.name == "libcrypto-lib-sm4.o")
    xrefs = _index_member(data, read_image(data, member.start, member.size), member.name)

    assert xrefs is not None
    rounds = {"ossl_sm4_encrypt", "ossl_sm4_decrypt"}
    for table in ("SM4_SBOX_T0", "SM4_SBOX_T1", "SM4_SBOX_T2", "SM4_SBOX_T3"):
        assert xrefs.users[table] == rounds, table
    assert xrefs.users["SM4_S"] == rounds | {"ossl_sm4_set_key"}
    assert xrefs.users["CK.0"] == {"ossl_sm4_set_key"}
