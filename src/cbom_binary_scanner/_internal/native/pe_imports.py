"""PE import table (N2): which DLLs a PE links against, and which functions
it imports from each — the closest Windows analogue to ELF's DT_NEEDED +
undefined dynamic symbols. Builds on ``dispatch/pe_structure.py`` (the same
section-table/data-directory parsing ``pe.py`` uses for CLR classification).

Reads the import directory (IMAGE_DIRECTORY_ENTRY_IMPORT, index 1): an array
of IMAGE_IMPORT_DESCRIPTOR entries, each naming one DLL and pointing at an
Import Address Table / Import Lookup Table of thunks — one per imported
function, either a name (via IMAGE_IMPORT_BY_NAME) or an ordinal (no name
available, skipped here since ordinal-only imports can't be matched against
crypto API name lists anyway).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from cbom_binary_scanner._internal.dispatch.pe_structure import parse_pe_headers, rva_to_offset

_IMPORT_DIRECTORY_INDEX = 1
_ORDINAL_FLAG_32 = 0x80000000
_ORDINAL_FLAG_64 = 0x8000000000000000


@dataclass(frozen=True)
class PeImports:
    linked_dlls: tuple[str, ...]
    imported_functions: tuple[str, ...]


def _read_cstr(data: bytes, offset: int, max_len: int = 512) -> str:
    end = data.find(b"\x00", offset, offset + max_len)
    if end == -1:
        end = min(offset + max_len, len(data))
    return data[offset:end].decode("ascii", errors="replace")


def parse_pe_imports(data: bytes) -> PeImports:
    headers = parse_pe_headers(data)
    if headers is None or len(headers.data_directories) <= _IMPORT_DIRECTORY_INDEX:
        return PeImports((), ())

    import_rva, import_size = headers.data_directories[_IMPORT_DIRECTORY_INDEX]
    if import_rva == 0 or import_size == 0:
        return PeImports((), ())

    is64 = headers.magic == 0x20B
    thunk_size = 8 if is64 else 4
    ordinal_flag = _ORDINAL_FLAG_64 if is64 else _ORDINAL_FLAG_32
    thunk_fmt = "<Q" if is64 else "<I"

    dlls: list[str] = []
    functions: list[str] = []

    descriptor_offset = rva_to_offset(import_rva, headers.sections)
    if descriptor_offset is None:
        return PeImports((), ())

    # IMAGE_IMPORT_DESCRIPTOR: OriginalFirstThunk(4) TimeDateStamp(4)
    # ForwarderChain(4) Name(4, RVA) FirstThunk(4) = 20 bytes; array
    # terminated by an all-zero entry.
    offset = descriptor_offset
    while offset + 20 <= len(data):
        original_first_thunk, _timestamp, _fwd_chain, name_rva, first_thunk = struct.unpack_from(
            "<IIIII", data, offset
        )
        if original_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
            break
        offset += 20

        name_offset = rva_to_offset(name_rva, headers.sections)
        if name_offset is not None:
            dlls.append(_read_cstr(data, name_offset))

        thunk_rva = original_first_thunk or first_thunk
        thunk_file_offset = rva_to_offset(thunk_rva, headers.sections) if thunk_rva else None
        if thunk_file_offset is None:
            continue

        t_off = thunk_file_offset
        while t_off + thunk_size <= len(data):
            (thunk,) = struct.unpack_from(thunk_fmt, data, t_off)
            if thunk == 0:
                break
            t_off += thunk_size
            if thunk & ordinal_flag:
                continue  # ordinal-only import, no name available
            hint_name_offset = rva_to_offset(thunk & 0x7FFFFFFF, headers.sections)
            if hint_name_offset is None or hint_name_offset + 2 > len(data):
                continue
            # IMAGE_IMPORT_BY_NAME: Hint(2) Name(variable, NUL-terminated)
            functions.append(_read_cstr(data, hint_name_offset + 2))

    return PeImports(tuple(dlls), tuple(functions))
