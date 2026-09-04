"""classify_pe is tested against hand-built, structurally-valid minimal PE
byte layouts rather than compiled binaries — this environment has no C/C++
toolchain that can produce a genuine mixed-mode (C++/CLI) assembly (that
needs MSVC specifically), so all three cases (native/managed/mixed) are
built the same way for consistency. This is standard practice for exact
binary-format field-offset testing: each byte is placed deliberately so the
test proves the *parser's* offset arithmetic, not a compiler's output.
See docs/ingestion.md for the real-fixture gap this leaves (native-toolchain
CI) and why it's an accepted, documented one rather than a silent gap.
"""

from __future__ import annotations

import struct

from cbom_binary_scanner._internal.dispatch.pe import PeManagedStatus, classify_pe

_COM_DESCRIPTOR_INDEX = 14
_ILONLY = 0x00000001


def _build_pe(*, pe_plus: bool, with_clr: bool, ilonly: bool) -> bytes:
    e_lfanew = 0x80
    dos_stub = bytearray(e_lfanew)
    dos_stub[0:2] = b"MZ"
    struct.pack_into("<I", dos_stub, 0x3C, e_lfanew)

    data_dir_offset_in_optional = 112 if pe_plus else 96
    number_of_data_dirs = 16
    size_of_optional_header = data_dir_offset_in_optional + number_of_data_dirs * 8

    coff_header = struct.pack(
        "<HHIIIHH",
        0x8664 if pe_plus else 0x14C,  # Machine
        1,  # NumberOfSections
        0,  # TimeDateStamp
        0,  # PointerToSymbolTable
        0,  # NumberOfSymbols
        size_of_optional_header,
        0x0102,  # Characteristics
    )

    optional_header = bytearray(size_of_optional_header)
    struct.pack_into("<H", optional_header, 0, 0x20B if pe_plus else 0x10B)  # Magic
    struct.pack_into("<I", optional_header, data_dir_offset_in_optional - 4, number_of_data_dirs)

    section_raw_data_size = 0x1000
    raw_data_offset = e_lfanew + 4 + 20 + size_of_optional_header + 40
    virtual_address = 0x2000

    if with_clr:
        clr_size = 72
        entry_offset = data_dir_offset_in_optional + _COM_DESCRIPTOR_INDEX * 8
        struct.pack_into("<II", optional_header, entry_offset, virtual_address, clr_size)

    section_header = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        section_raw_data_size,  # VirtualSize
        virtual_address,  # VirtualAddress
        section_raw_data_size,  # SizeOfRawData
        raw_data_offset,  # PointerToRawData
        0,
        0,
        0,
        0,
        0,
    )

    cor20 = bytearray(72)
    struct.pack_into("<I", cor20, 0, 72)  # cb
    struct.pack_into("<H", cor20, 4, 2)  # MajorRuntimeVersion
    struct.pack_into("<H", cor20, 6, 5)  # MinorRuntimeVersion
    struct.pack_into("<I", cor20, 16, _ILONLY if ilonly else 0)  # Flags

    section_data = bytes(cor20) + b"\x00" * (section_raw_data_size - len(cor20))

    pe_header = b"PE\x00\x00" + coff_header + bytes(optional_header) + section_header
    return bytes(dos_stub) + pe_header + section_data


def test_pe32_with_no_clr_header_is_native_only() -> None:
    data = _build_pe(pe_plus=False, with_clr=False, ilonly=False)
    assert classify_pe(data) is PeManagedStatus.NATIVE_ONLY


def test_pe32_with_clr_header_and_ilonly_is_managed_only() -> None:
    data = _build_pe(pe_plus=False, with_clr=True, ilonly=True)
    assert classify_pe(data) is PeManagedStatus.MANAGED_ONLY


def test_pe32_with_clr_header_and_ilonly_unset_is_mixed() -> None:
    """Mixed-mode C++/CLI or ReadyToRun — architecture doc §5's explicit
    "split it and send both ways" case."""
    data = _build_pe(pe_plus=False, with_clr=True, ilonly=False)
    assert classify_pe(data) is PeManagedStatus.MIXED


def test_pe32_plus_data_directory_offset_is_also_handled() -> None:
    data = _build_pe(pe_plus=True, with_clr=True, ilonly=True)
    assert classify_pe(data) is PeManagedStatus.MANAGED_ONLY


def test_non_pe_bytes_are_not_a_pe() -> None:
    assert classify_pe(b"not a pe file at all") is PeManagedStatus.NOT_A_PE


def test_truncated_dos_header_is_not_a_pe() -> None:
    assert classify_pe(b"MZ\x00\x00") is PeManagedStatus.NOT_A_PE


def test_truncated_after_valid_dos_and_pe_signature_is_unparseable() -> None:
    e_lfanew = 0x80
    dos_stub = bytearray(e_lfanew)
    dos_stub[0:2] = b"MZ"
    struct.pack_into("<I", dos_stub, 0x3C, e_lfanew)
    truncated = bytes(dos_stub) + b"PE\x00\x00" + b"\x00" * 5  # far short of a full COFF header
    assert classify_pe(truncated) is PeManagedStatus.UNPARSEABLE
