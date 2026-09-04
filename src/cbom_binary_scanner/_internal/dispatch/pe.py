"""Answers "is this PE managed, native, or mixed" — the one routing-exception
check that needs real structural parsing rather than a magic-byte lookup
(architecture doc §5: ".NET mixed-mode (C++/CLI), ReadyToRun — single file
containing *both* managed and native code. Split it and send both ways.").

Locates the COM_DESCRIPTOR (CLR) data directory, translates its RVA to a
file offset via the section table (``pe_structure.py``, shared with
``native/pe_imports.py``), and reads the COR20 header's Flags field to
check COMIMAGE_FLAGS_ILONLY.
"""

from __future__ import annotations

import struct
from enum import Enum

from cbom_binary_scanner._internal.dispatch.pe_structure import (
    has_valid_pe_signature,
    parse_pe_headers,
    rva_to_offset,
)

_COM_DESCRIPTOR_DIRECTORY_INDEX = 14
_COMIMAGE_FLAGS_ILONLY = 0x00000001


class PeManagedStatus(Enum):
    NOT_A_PE = "not_a_pe"
    NATIVE_ONLY = "native_only"  # no CLR header at all
    MANAGED_ONLY = "managed_only"  # CLR header present, COMIMAGE_FLAGS_ILONLY set
    MIXED = "mixed"  # CLR header present, ILONLY not set (C++/CLI, ReadyToRun-style)
    UNPARSEABLE = "unparseable"  # looked like a PE but structure didn't check out


def classify_pe(data: bytes) -> PeManagedStatus:
    """Reads only as much of ``data`` as needed to answer the managed/native/
    mixed question. Every offset read is bounds-checked — a truncated or
    hostile file yields UNPARSEABLE, never an exception."""
    if not has_valid_pe_signature(data):
        return PeManagedStatus.NOT_A_PE

    headers = parse_pe_headers(data)
    if headers is None:
        return PeManagedStatus.UNPARSEABLE

    if len(headers.data_directories) <= _COM_DESCRIPTOR_DIRECTORY_INDEX:
        return PeManagedStatus.NATIVE_ONLY
    clr_rva, clr_size = headers.data_directories[_COM_DESCRIPTOR_DIRECTORY_INDEX]
    if clr_rva == 0 or clr_size == 0:
        return PeManagedStatus.NATIVE_ONLY

    cor20_offset = rva_to_offset(clr_rva, headers.sections)
    if cor20_offset is None or cor20_offset + 16 > len(data):
        return PeManagedStatus.UNPARSEABLE
    # COR20 header: cb(4) MajorRuntimeVersion(2) MinorRuntimeVersion(2)
    # MetaData(RVA+Size, 8) Flags(4) — Flags is therefore at offset +16.
    (flags,) = struct.unpack_from("<I", data, cor20_offset + 16)
    if flags & _COMIMAGE_FLAGS_ILONLY:
        return PeManagedStatus.MANAGED_ONLY
    return PeManagedStatus.MIXED
