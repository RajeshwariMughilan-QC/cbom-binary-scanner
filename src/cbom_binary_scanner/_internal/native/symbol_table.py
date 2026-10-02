"""The names a binary's own symbol tables hold — the input to scan-time
attribution (W1b P3, docs/plans/w1b-general-attribution.md).

Only *structured* tables are read: an `ar` archive's index or its members'
`.symtab`, an ELF's `.symtab` and `.dynsym` (defined and imported names alike —
importing `EVP_aes_128_cbc` is using AES), a PE's export and import name
tables, and a Mach-O's imported symbols. Never identifier-shaped strings found
elsewhere in the file: help text, name tables and error messages are where
every false attribution W1 found came from, so they are not symbols here.

Every reader is bounds-checked and returns what it could read; malformed input
yields fewer names, never an exception.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from cbom_binary_scanner._internal.dispatch.pe_structure import parse_pe_headers, rva_to_offset
from cbom_binary_scanner._internal.native.ar_archive import _members as _archive_members
from cbom_binary_scanner._internal.native.ar_archive import is_archive, read_symbols
from cbom_binary_scanner._internal.native.macho import lief_available, looks_like_macho, parse_macho
from cbom_binary_scanner._internal.native.pe_imports import parse_pe_imports

_SHT_SYMTAB = 2
_SHT_DYNSYM = 11
_SYM64_SIZE = 24
_SYM32_SIZE = 16
_EXPORT_DIRECTORY_INDEX = 0
_MAX_PE_EXPORTS = 1_000_000  # far above any real DLL (OpenSSL's libcrypto: ~5,000)
_MAX_NAME = 4096


@dataclass(frozen=True)
class SymbolTable:
    names: frozenset[str]
    source: str  # which table(s) produced them: "archive", "elf", "pe", "macho", "none"


def symbol_table(data: bytes) -> SymbolTable:
    if is_archive(data):
        # The archive index lists only globals; each member's `.symtab` also
        # holds its static functions (wolfSSL's `RsaPad_OAEP`), which are as
        # much real code names as any export.
        archived = set(read_symbols(data).names)
        for _member, body in _archive_members(data):
            archived.update(_elf_symbols(body))
        return SymbolTable(frozenset(archived), "archive" if archived else "none")
    if data.startswith(b"\x7fELF"):
        names = _elf_symbols(data)
        return SymbolTable(names, "elf" if names else "none")
    if data.startswith(b"MZ"):
        names = _pe_symbols(data)
        return SymbolTable(names, "pe" if names else "none")
    if looks_like_macho(data) and lief_available():
        names = frozenset(parse_macho(data).imported_symbols)
        return SymbolTable(names, "macho" if names else "none")
    return SymbolTable(frozenset(), "none")


def _elf_symbols(obj: bytes) -> frozenset[str]:
    """Names from every `SHT_SYMTAB` and `SHT_DYNSYM`: a stripped shared
    object keeps `.dynsym` — exactly its exports and imports."""
    if len(obj) < 64:
        return frozenset()
    is64 = obj[4] == 2
    endian = "<" if obj[5] == 1 else ">"
    try:
        if is64:
            shoff = struct.unpack_from(endian + "Q", obj, 40)[0]
            shentsize, shnum = struct.unpack_from(endian + "HH", obj, 58)
        else:
            shoff = struct.unpack_from(endian + "I", obj, 32)[0]
            shentsize, shnum = struct.unpack_from(endian + "HH", obj, 46)
    except struct.error:
        return frozenset()

    def section(index: int) -> tuple[int, int, int, int] | None:
        start = shoff + index * shentsize
        if index >= shnum or start + shentsize > len(obj):
            return None
        try:
            if is64:
                sh_type = struct.unpack_from(endian + "I", obj, start + 4)[0]
                offset, size = struct.unpack_from(endian + "QQ", obj, start + 24)
                link = struct.unpack_from(endian + "I", obj, start + 40)[0]
            else:
                sh_type = struct.unpack_from(endian + "I", obj, start + 4)[0]
                offset, size = struct.unpack_from(endian + "II", obj, start + 16)
                link = struct.unpack_from(endian + "I", obj, start + 24)[0]
        except struct.error:
            return None
        return sh_type, offset, size, link

    names: set[str] = set()
    entry_size = _SYM64_SIZE if is64 else _SYM32_SIZE
    for index in range(shnum):
        header = section(index)
        if header is None or header[0] not in (_SHT_SYMTAB, _SHT_DYNSYM):
            continue
        _type, offset, size, link = header
        strings_header = section(link)
        if strings_header is None:
            continue
        strings = obj[strings_header[1] : strings_header[1] + strings_header[2]]
        for entry in range(offset, min(offset + size, len(obj)) - entry_size + 1, entry_size):
            (st_name,) = struct.unpack_from(endian + "I", obj, entry)
            name = _cstring(strings, st_name)
            if name:
                names.add(name)
    return frozenset(names)


def _pe_symbols(data: bytes) -> frozenset[str]:
    names = set(parse_pe_imports(data).imported_functions)
    headers = parse_pe_headers(data)
    if headers is None or len(headers.data_directories) <= _EXPORT_DIRECTORY_INDEX:
        return frozenset(names)
    export_rva, export_size = headers.data_directories[_EXPORT_DIRECTORY_INDEX]
    directory = rva_to_offset(export_rva, headers.sections) if export_rva and export_size else None
    if directory is None:
        return frozenset(names)
    try:
        # IMAGE_EXPORT_DIRECTORY: NumberOfNames at +24, AddressOfNames at +32
        count, names_rva = (
            struct.unpack_from("<I", data, directory + 24)[0],
            struct.unpack_from("<I", data, directory + 32)[0],
        )
    except struct.error:
        return frozenset(names)
    table = rva_to_offset(names_rva, headers.sections)
    if table is None or count > _MAX_PE_EXPORTS:
        return frozenset(names)
    for index in range(count):
        try:
            name_rva = struct.unpack_from("<I", data, table + 4 * index)[0]
        except struct.error:
            break
        offset = rva_to_offset(name_rva, headers.sections)
        if offset is not None:
            name = _cstring(data[offset : offset + _MAX_NAME], 0)
            if name:
                names.add(name)
    return frozenset(names)


def _cstring(blob: bytes, offset: int) -> str:
    if offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset, offset + _MAX_NAME)
    raw = blob[offset:end] if end != -1 else blob[offset : offset + _MAX_NAME]
    return raw.decode("ascii", "replace")
