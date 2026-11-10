"""Test helpers: a tiny marshal writer and an assembler, so code objects of any decoded version
can be built by hand from the format facts (the host can only compile its own version)."""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field

from cbom_binary_scanner._internal.python.opcodes import opcode_table

Version = tuple[int, int]


def w_int(n: int) -> bytes:
    return b"i" + struct.pack("<i", n)


def w_bytes(b: bytes) -> bytes:
    return b"s" + struct.pack("<i", len(b)) + b


def w_str(s: str) -> bytes:
    raw = s.encode("utf-8")
    return b"u" + struct.pack("<i", len(raw)) + raw


def w_tuple(items: list[bytes]) -> bytes:
    return b"(" + struct.pack("<i", len(items)) + b"".join(items)


def w_obj(value: object) -> bytes:
    """None, bool, int (32-bit), str, bytes, and tuples of those."""
    if value is None:
        return b"N"
    if value is True:
        return b"T"
    if value is False:
        return b"F"
    if isinstance(value, int):
        return w_int(value)
    if isinstance(value, str):
        return w_str(value)
    if isinstance(value, bytes):
        return w_bytes(value)
    if isinstance(value, tuple):
        return w_tuple([w_obj(v) for v in value])
    raise TypeError(value)


@dataclass
class Code:
    """Fields of a code object; `consts` items are raw marshal bytes or plain values."""

    version: Version
    code: bytes
    consts: list[object] = field(default_factory=list)
    names: tuple[str, ...] = ()
    varnames: tuple[str, ...] = ()
    name: str = "<module>"
    qualname: str = ""
    flags: int = 0
    firstlineno: int = 1
    linetable: bytes = b""
    filename: str = "t.py"

    def dump(self) -> bytes:
        v = self.version
        consts = w_tuple([_const(c) for c in self.consts])
        names = w_obj(self.names)
        out = b"c" + struct.pack("<i", len(self.varnames))  # argcount (unused here)
        if v >= (3, 8):
            out += struct.pack("<i", 0)
        out += struct.pack("<i", 0)  # kwonly
        if v < (3, 11):
            out += struct.pack("<i", len(self.varnames))
        out += struct.pack("<ii", 10, self.flags)
        out += w_bytes(self.code) + consts + names
        if v >= (3, 11):
            out += w_obj(self.varnames) + w_bytes(b"\x20" * len(self.varnames))
        else:
            out += w_obj(self.varnames) + w_obj(()) + w_obj(())
        out += w_str(self.filename) + w_str(self.name)
        if v >= (3, 11):
            out += w_str(self.qualname or self.name)
        out += struct.pack("<i", self.firstlineno) + w_bytes(self.linetable)
        if v >= (3, 11):
            out += w_bytes(b"")
        return out


def _const(value: object) -> bytes:
    if isinstance(value, Code):
        return value.dump()
    if isinstance(value, Raw):
        return value.data
    return w_obj(value)


@dataclass(frozen=True)
class Raw:
    data: bytes


def assemble(version: Version, ops: list[tuple[str, int | None]]) -> bytes:
    """Bytecode for `ops` (name, argument) with EXTENDED_ARG prefixes and zeroed inline caches."""
    table = opcode_table(version)
    out = bytearray()
    for name, arg in ops:
        op = table.numbers[name]
        value = arg or 0
        if not table.wordcode:
            if value > 0xFFFF:
                ext = value >> 16
                out += bytes([table.extended_arg, ext & 0xFF, ext >> 8])
            out.append(op)
            if op >= table.have_argument:
                out += bytes([value & 0xFF, (value >> 8) & 0xFF])
            continue
        chunks = []
        while True:
            chunks.append(value & 0xFF)
            value >>= 8
            if not value:
                break
        for chunk in reversed(chunks[1:]):
            out += bytes([table.extended_arg, chunk])
        out += bytes([op, chunks[0]])
        out += bytes(2 * table.caches.get(op, 0))
    return bytes(out)


def pyz(magic: bytes, modules: dict[str, tuple[int, bytes]], as_dict: bool = False) -> bytes:
    """A PYZ archive: `modules[name] = (typecode, marshalled code)`."""
    body = bytearray(PYZ_HEAD := b"PYZ\0" + magic + b"\0\0\0\0")
    toc: list[bytes] = []
    for name, (typecode, data) in modules.items():
        packed = zlib.compress(data)
        offset = len(body)
        body += packed
        record = w_tuple([w_int(typecode), w_int(offset), w_int(len(packed))])
        toc.append(w_tuple([w_str(name), record]))
    toc_offset = len(body)
    if as_dict:
        body += b"{" + b"".join(t[5:] for t in toc) + b"0"
    else:
        body += b"[" + struct.pack("<i", len(toc)) + b"".join(toc)
    struct.pack_into("!i", body, len(PYZ_HEAD) - 4, toc_offset)
    return bytes(body)


COOKIE = b"MEI\014\013\012\013\016"


def carchive(
    entries: list[tuple[str, str, bytes, bool]],
    pyver: int = 312,
    library: bytes = b"libpython3.12.so.1.0",
    old_cookie: bool = False,
    prefix: bytes = b"\x7fELF bootloader " + COOKIE + b" constant\0",
) -> bytes:
    """A bootloader stub + package: `entries` = (name, typecode, data, compress)."""
    package = bytearray()
    toc = bytearray()
    for name, typecode, data, compress in entries:
        stored = zlib.compress(data) if compress else data
        offset = len(package)
        package += stored
        raw_name = name.encode("utf-8") + b"\0"
        raw_name += b"\0" * (-(18 + len(raw_name)) % 16)
        toc += struct.pack(
            "!IIIIBc",
            18 + len(raw_name),
            offset,
            len(stored),
            len(data),
            1 if compress else 0,
            typecode.encode(),
        )
        toc += raw_name
    toc_offset = len(package)
    package += toc
    if old_cookie:
        size = len(package) + 24
        cookie = struct.pack("!8sIIII", COOKIE, size, toc_offset, len(toc), pyver)
    else:
        size = len(package) + 88
        cookie = struct.pack("!8sIIII64s", COOKIE, size, toc_offset, len(toc), pyver, library)
    return prefix + bytes(package) + cookie
