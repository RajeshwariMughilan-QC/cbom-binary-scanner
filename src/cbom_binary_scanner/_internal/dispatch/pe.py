"""Classify a PE as managed, native or mixed (architecture doc §5).

Reads the COR20 header via the CLR data directory (RVA translated by
`native/binary_image.py`) and checks `COMIMAGE_FLAGS_ILONLY`.
"""

from __future__ import annotations

import struct
from enum import Enum

from cbom_binary_scanner._internal.native.binary_image import (
    ImageFormat,
    has_pe_signature,
    read_image,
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
    """Managed, native or mixed. Bounds-checked: bad input gives UNPARSEABLE, never raises."""
    if not has_pe_signature(data):
        return PeManagedStatus.NOT_A_PE

    image = read_image(data)
    if image is None or image.format is not ImageFormat.PE:
        return PeManagedStatus.UNPARSEABLE

    if len(image.data_directories) <= _COM_DESCRIPTOR_DIRECTORY_INDEX:
        return PeManagedStatus.NATIVE_ONLY
    clr_rva, clr_size = image.data_directories[_COM_DESCRIPTOR_DIRECTORY_INDEX]
    if clr_rva == 0 or clr_size == 0:
        return PeManagedStatus.NATIVE_ONLY

    cor20_offset = image.rva_to_offset(clr_rva)
    if cor20_offset is None or cor20_offset + 16 > len(data):
        return PeManagedStatus.UNPARSEABLE
    # COR20 header: cb(4) MajorRuntimeVersion(2) MinorRuntimeVersion(2)
    # MetaData(RVA+Size, 8) Flags(4) — Flags is therefore at offset +16.
    (flags,) = struct.unpack_from("<I", data, cor20_offset + 16)
    if flags & _COMIMAGE_FLAGS_ILONLY:
        return PeManagedStatus.MANAGED_ONLY
    return PeManagedStatus.MIXED
