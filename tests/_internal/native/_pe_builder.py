"""Build a minimal PE32/PE32+ DLL with export and delay-load import tables.

Offsets follow the PE/COFF spec (".edata", "Delay-Load Import Tables");
everything is in one `.rdata` section.
"""

from __future__ import annotations

import struct

IMAGE_BASE_32 = 0x10000000
IMAGE_BASE_64 = 0x180000000
_SECTION_RVA = 0x1000
_RAW_POINTER = 0x200
_SECTION_SIZE = 0x500

# RVAs inside `.rdata`.
_EXPORT_DIRECTORY = 0x1000
_EXPORT_DIRECTORY_SIZE = 0xB0
_ADDRESS_TABLE = 0x1040
_NAME_POINTERS = 0x1050
_NAME_ORDINALS = 0x1060
_DLL_NAME = 0x1070
_FORWARDER = 0x1080
_EXPORT_NAMES = (0x10B0, 0x10C0)
_DELAY_DIRECTORY = 0x1100
_DELAY_NAMES = (0x1200, 0x1210)
_DELAY_NAME_TABLES = (0x1320, 0x1340)
_HINT_NAMES = (0x1400, 0x1440)

FORWARDER = "NTDLL.RtlAcquireSRWLockExclusive"
DELAY_ORDINAL = 5


def delay_and_forwarder_dll(*, pe32_plus: bool = True) -> bytes:
    """DLL exporting `AcquireLock` (forwarded to NTDLL) and `Encrypt`, delay-loading
    `bcrypt.dll` (by name and by ordinal) and `crypt32.dll`.

    In PE32, crypt32's descriptor lacks `dlattrRva` (VC6-style virtual
    addresses); PE32+ uses RVAs for both."""
    image_base = IMAGE_BASE_64 if pe32_plus else IMAGE_BASE_32
    va_bias = 0 if pe32_plus else image_base
    thunk = "<Q" if pe32_plus else "<I"
    ordinal_flag = 0x8000000000000000 if pe32_plus else 0x80000000
    out = bytearray(_RAW_POINTER + _SECTION_SIZE)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, 0x80)
    out[0x80:0x84] = b"PE\x00\x00"
    coff = 0x84
    header_fields = 112 if pe32_plus else 96
    optional_size = header_fields + 16 * 8
    struct.pack_into("<HH", out, coff, 0x8664, 1)  # machine, NumberOfSections
    struct.pack_into("<HH", out, coff + 16, optional_size, 0x2022)  # EXECUTABLE|LARGE_ADDRESS|DLL

    optional = coff + 20
    struct.pack_into("<H", out, optional, 0x20B if pe32_plus else 0x10B)
    if pe32_plus:
        struct.pack_into("<Q", out, optional + 24, image_base)
    else:
        struct.pack_into("<I", out, optional + 28, image_base)
    struct.pack_into("<II", out, optional + 32, 0x1000, 0x200)  # Section/FileAlignment
    struct.pack_into("<H", out, optional + 40, 6)  # MajorOperatingSystemVersion
    struct.pack_into("<H", out, optional + 48, 6)  # MajorSubsystemVersion
    struct.pack_into("<II", out, optional + 56, 0x2000, 0x200)  # SizeOfImage, SizeOfHeaders
    struct.pack_into("<H", out, optional + 68, 2)  # Subsystem: Windows GUI
    struct.pack_into("<I", out, optional + header_fields - 4, 16)  # NumberOfRvaAndSizes
    directories = optional + header_fields
    struct.pack_into("<II", out, directories, _EXPORT_DIRECTORY, _EXPORT_DIRECTORY_SIZE)
    struct.pack_into("<II", out, directories + 13 * 8, _DELAY_DIRECTORY, 3 * 32)

    section = optional + optional_size
    out[section : section + 6] = b".rdata"
    struct.pack_into(
        "<4I", out, section + 8, _SECTION_SIZE, _SECTION_RVA, _SECTION_SIZE, _RAW_POINTER
    )
    struct.pack_into("<I", out, section + 36, 0x40000040)  # INITIALIZED_DATA | MEM_READ

    def at(rva: int) -> int:
        return _RAW_POINTER + rva - _SECTION_RVA

    def put(rva: int, text: str) -> None:
        raw = text.encode("ascii") + b"\x00"
        out[at(rva) : at(rva) + len(raw)] = raw

    # IMAGE_EXPORT_DIRECTORY: Name @12, Base @16, then the five counts/tables.
    struct.pack_into("<I", out, at(_EXPORT_DIRECTORY) + 12, _DLL_NAME)
    struct.pack_into(
        "<6I",
        out,
        at(_EXPORT_DIRECTORY) + 16,
        1,
        2,
        2,
        _ADDRESS_TABLE,
        _NAME_POINTERS,
        _NAME_ORDINALS,
    )
    # Function 0's RVA is inside the export directory: a forwarder string.
    struct.pack_into("<2I", out, at(_ADDRESS_TABLE), _FORWARDER, 0x1800)
    struct.pack_into("<2I", out, at(_NAME_POINTERS), *_EXPORT_NAMES)
    struct.pack_into("<2H", out, at(_NAME_ORDINALS), 0, 1)
    put(_DLL_NAME, "toy.dll")
    put(_FORWARDER, FORWARDER)
    put(_EXPORT_NAMES[0], "AcquireLock")
    put(_EXPORT_NAMES[1], "Encrypt")

    # Delay-load descriptors: Attributes, Name, ModuleHandle, IAT, INT, ...
    bcrypt, crypt32 = _DELAY_DIRECTORY, _DELAY_DIRECTORY + 32
    struct.pack_into(
        "<5I", out, at(bcrypt), 1, _DELAY_NAMES[0], 0x1300, 0x1310, _DELAY_NAME_TABLES[0]
    )
    struct.pack_into(
        "<5I",
        out,
        at(crypt32),
        1 if pe32_plus else 0,
        va_bias + _DELAY_NAMES[1],
        va_bias + 0x1308,
        va_bias + 0x1330,
        va_bias + _DELAY_NAME_TABLES[1],
    )
    put(_DELAY_NAMES[0], "bcrypt.dll")
    put(_DELAY_NAMES[1], "crypt32.dll")
    width = struct.calcsize(thunk)
    struct.pack_into(thunk, out, at(_DELAY_NAME_TABLES[0]), _HINT_NAMES[0])
    struct.pack_into(thunk, out, at(_DELAY_NAME_TABLES[0]) + width, ordinal_flag | DELAY_ORDINAL)
    struct.pack_into(thunk, out, at(_DELAY_NAME_TABLES[1]), va_bias + _HINT_NAMES[1])
    put(_HINT_NAMES[0] + 2, "BCryptOpenAlgorithmProvider")
    put(_HINT_NAMES[1] + 2, "CertOpenStore")
    return bytes(out)
