"""`.pyc` files: header per version, then one marshalled code object (dossier 0024, 3.1).

Header layouts (CPython `Lib/importlib/_bootstrap_external.py`, PEP 552):
- 3.0-3.2, 8 bytes: magic, source mtime;
- 3.3-3.6, 12 bytes: magic, mtime, source size;
- 3.7+, 16 bytes: magic, flags (bit 0 hash-based, bit 1 check_source), then either mtime +
  source size or, for hash-based pycs, an 8-byte SipHash of the source.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from cbom_binary_scanner._internal.python.errors import (
    PythonFormatError,
    UnsupportedPythonVersion,
)
from cbom_binary_scanner._internal.python.magic import (
    MagicStatus,
    classify,
    final_magic,
    magic_bytes,
    magic_number,
)
from cbom_binary_scanner._internal.python.marshal_reader import (
    DEFAULT_LIMITS,
    CodeObject,
    Limits,
    load_code,
)

Version = tuple[int, int]

FLAG_HASH_BASED = 0x1
FLAG_CHECK_SOURCE = 0x2


@dataclass(frozen=True)
class PycHeader:
    magic: int
    version: Version
    size: int  # header length in bytes
    flags: int
    mtime: int | None
    source_size: int | None
    source_hash: bytes | None

    @property
    def hash_based(self) -> bool:
        return bool(self.flags & FLAG_HASH_BASED)

    @property
    def check_source(self) -> bool:
        return bool(self.flags & FLAG_CHECK_SOURCE)


@dataclass(frozen=True)
class Pyc:
    header: PycHeader
    code: CodeObject


def header_size(version: Version) -> int:
    if version >= (3, 7):
        return 16
    return 12 if version >= (3, 3) else 8


def is_pyc(head: bytes) -> bool:
    """A known CPython magic number (any version) at the start."""
    return classify(head) is not None


def parse_header(data: bytes) -> PycHeader:
    info = classify(data[:4])
    if info is None:
        magic = magic_number(data[:4])
        raise PythonFormatError(
            "not a pyc (no magic)" if magic is None else f"unknown pyc magic {magic}"
        )
    if info.status is not MagicStatus.DECODED:
        raise UnsupportedPythonVersion(
            f"pyc magic {info.magic} is Python {info.version[0]}.{info.version[1]}: "
            + (
                "Python 2 is not supported" if info.status is MagicStatus.PYTHON2 else "not decoded"
            ),
            info.version,
        )
    size = header_size(info.version)
    if len(data) < size:
        raise PythonFormatError(f"pyc header truncated ({len(data)} of {size} bytes)")
    flags, mtime, source_size, source_hash = 0, None, None, None
    if info.version >= (3, 7):
        flags = struct.unpack_from("<I", data, 4)[0]
        if flags & ~(FLAG_HASH_BASED | FLAG_CHECK_SOURCE):
            raise PythonFormatError(f"invalid pyc flags {flags:#x}")
        if flags & FLAG_HASH_BASED:
            source_hash = bytes(data[8:16])
        else:
            mtime, source_size = struct.unpack_from("<II", data, 8)
    else:
        mtime = struct.unpack_from("<I", data, 4)[0]
        if size == 12:
            source_size = struct.unpack_from("<I", data, 8)[0]
    return PycHeader(info.magic, info.version, size, flags, mtime, source_size, source_hash)


def read_pyc(data: bytes, limits: Limits = DEFAULT_LIMITS) -> Pyc:
    """Header and code object of one pyc. Raises `PythonFormatError` (or its subclass
    `UnsupportedPythonVersion`) on anything this reader does not accept."""
    header = parse_header(data)
    code = load_code(data, header.version, header.size, limits)
    return Pyc(header, code)


def make_header(version: Version, magic: int | None = None) -> bytes:
    """A header for a bare marshalled code object (a PYZ or CArchive entry): the build's magic
    (or the line's final one), flags 0, zero timestamp and size."""
    number = final_magic(version) if magic is None else magic
    return magic_bytes(number) + bytes(header_size(version) - 4)
