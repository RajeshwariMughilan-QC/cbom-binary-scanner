"""Shared low-level PE header parsing, used by both ``pe.py`` (managed/
native/mixed classification) and ``native/pe_imports.py`` (N2 import-table
reading). Extracted so both consumers parse the COFF/optional headers and
section table exactly once, the same way, rather than drifting apart.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

_MZ_MAGIC = b"MZ"
_PE_SIGNATURE = b"PE\x00\x00"
PE32_MAGIC = 0x10B
PE32_PLUS_MAGIC = 0x20B


@dataclass(frozen=True)
class SectionHeader:
    virtual_address: int
    virtual_size: int
    raw_data_offset: int


@dataclass(frozen=True)
class PeHeaders:
    magic: int  # PE32_MAGIC or PE32_PLUS_MAGIC
    data_directories: tuple[tuple[int, int], ...]  # (rva, size) per directory, in index order
    sections: tuple[SectionHeader, ...]


def rva_to_offset(rva: int, sections: tuple[SectionHeader, ...]) -> int | None:
    for section in sections:
        if section.virtual_address <= rva < section.virtual_address + section.virtual_size:
            return section.raw_data_offset + (rva - section.virtual_address)
    return None


def has_valid_pe_signature(data: bytes) -> bool:
    """True iff ``data`` has the MZ magic and a confirmed "PE\\0\\0" signature
    at the offset the DOS header points to. Callers use this to distinguish
    "not a PE at all" from "a PE whose headers are truncated/hostile" —
    ``parse_pe_headers`` returning ``None`` alone can't disambiguate those
    two cases, and they warrant different results (NOT_A_PE vs UNPARSEABLE)."""
    if len(data) < 0x40 or not data.startswith(_MZ_MAGIC):
        return False
    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    return e_lfanew + 4 <= len(data) and data[e_lfanew : e_lfanew + 4] == _PE_SIGNATURE


def parse_pe_headers(data: bytes) -> PeHeaders | None:
    """Returns None for anything that isn't a well-formed-enough PE to read
    a data directory and section table from — never raises."""
    if len(data) < 0x40 or not data.startswith(_MZ_MAGIC):
        return None

    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    if e_lfanew + 4 > len(data) or data[e_lfanew : e_lfanew + 4] != _PE_SIGNATURE:
        return None

    coff_header_offset = e_lfanew + 4
    if coff_header_offset + 20 > len(data):
        return None
    (
        _machine,
        number_of_sections,
        _timestamp,
        _ptr_sym,
        _num_sym,
        size_of_optional_header,
        _characteristics,
    ) = struct.unpack_from("<HHIIIHH", data, coff_header_offset)

    optional_header_offset = coff_header_offset + 20
    if optional_header_offset + 2 > len(data):
        return None
    (magic,) = struct.unpack_from("<H", data, optional_header_offset)
    if magic == PE32_MAGIC:
        data_dir_offset = optional_header_offset + 96
    elif magic == PE32_PLUS_MAGIC:
        data_dir_offset = optional_header_offset + 112
    else:
        return None

    number_of_rva_and_sizes_offset = data_dir_offset - 4
    if number_of_rva_and_sizes_offset + 4 > len(data):
        return None
    (number_of_dirs,) = struct.unpack_from("<I", data, number_of_rva_and_sizes_offset)
    number_of_dirs = min(number_of_dirs, 16)  # 16 is the standard maximum

    directories = []
    for i in range(number_of_dirs):
        entry_offset = data_dir_offset + i * 8
        if entry_offset + 8 > len(data):
            break
        directories.append(struct.unpack_from("<II", data, entry_offset))

    section_table_offset = optional_header_offset + size_of_optional_header
    sections = []
    for i in range(number_of_sections):
        entry_offset = section_table_offset + i * 40
        if entry_offset + 40 > len(data):
            break
        virtual_size, virtual_address = struct.unpack_from("<II", data, entry_offset + 8)
        raw_data_offset = struct.unpack_from("<I", data, entry_offset + 20)[0]
        sections.append(SectionHeader(virtual_address, virtual_size, raw_data_offset))

    return PeHeaders(magic=magic, data_directories=tuple(directories), sections=tuple(sections))
