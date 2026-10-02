"""Reading defined symbols out of a `ar(1)` static archive.

Phase C of `docs/plans/x1-knowledge-base-expansion.md`. The corpus is built
as static archives (`libcrypto.a`, `libmbedcrypto.a`) and `native/elf.py`
reads `.dynsym` — the *dynamic* symbol table, which a `.o` inside a static
archive does not have. So the symbol harvest had no way to see the ground
truth this project already builds.

**The cheap route, and why it is also the right one.** A System V archive's
first member is named `/` and is the archive's own global symbol index: a
big-endian count, that many big-endian member offsets, then the same number
of NUL-terminated names. It is what the linker consults to decide which
members to pull in, and what `nm -s` prints. Reading it means no ELF parsing
at all, and it is authoritative for the one question the harvest asks —
which symbols does this archive *define*.

The fallback matters as much as the index. An archive built without an index
(`ar q` rather than `ar s`, or one `ranlib` never touched) is not an error
and not empty: its members are still ELF objects with `.symtab` sections.
Treating a missing index as "no symbols" would silently report such a
library as having no crypto at all, which reads exactly like a clean scan.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

_MAGIC = b"!<arch>\n"
_HEADER_SIZE = 60
_NAME_FIELD = slice(0, 16)
_SIZE_FIELD = slice(48, 58)

# `.symtab` entry layouts. st_name is the first field in both, which is all
# this module needs — the string table offset of the symbol's name.
_SHT_SYMTAB = 2
_SYM64_SIZE = 24
_SYM32_SIZE = 16


@dataclass(frozen=True)
class ArchiveSymbols:
    """Symbols an archive defines, and how they were recovered.

    `source` is carried because the two routes are not equally complete: the
    archive index lists only *exported* definitions, while a `.symtab` sweep
    also sees local ones. A harvest that mixed them without recording which
    was used would produce symbol counts that move for reasons nobody could
    reconstruct.
    """

    names: tuple[str, ...]
    source: str  # "archive-index" | "symtab" | "none"


def _members(data: bytes) -> list[tuple[str, bytes]]:
    members: list[tuple[str, bytes]] = []
    offset = len(_MAGIC)
    while offset + _HEADER_SIZE <= len(data):
        header = data[offset : offset + _HEADER_SIZE]
        raw_size = header[_SIZE_FIELD].decode("ascii", "replace").strip()
        if not raw_size.isdigit():
            break
        size = int(raw_size)
        body_start = offset + _HEADER_SIZE
        body = data[body_start : body_start + size]
        if len(body) != size:
            break  # truncated archive: stop at the last complete member
        name = header[_NAME_FIELD].decode("ascii", "replace").strip()
        members.append((name, body))
        # Members are padded to an even offset.
        offset = body_start + size + (size % 2)
    return members


def members(data: bytes) -> list[tuple[str, bytes]]:
    """Every complete member of an `ar` archive, as `(raw header name, bytes)`.
    The symbol table (`/`) and long-name table (`//`) are included — they are
    members too; a caller wanting object files filters on the bytes, not the
    name."""
    return _members(data)


def _parse_index(body: bytes) -> tuple[str, ...]:
    """The `/` member: count, offsets, then that many NUL-terminated names."""
    if len(body) < 4:
        return ()
    (count,) = struct.unpack(">I", body[:4])
    names_start = 4 + 4 * count
    if count == 0 or names_start > len(body):
        return ()
    raw = body[names_start:].split(b"\x00")
    names = tuple(part.decode("ascii", "replace") for part in raw if part)
    # The index declares how many names it holds; fewer means a malformed or
    # truncated member, and guessing past it would invent symbols.
    return names[:count]


def _parse_symtab(obj: bytes) -> tuple[str, ...]:
    """Defined symbol names from an ELF object's `.symtab`.

    Deliberately minimal: this walks section headers to find a `SHT_SYMTAB`
    and reads names out of the string table it links to. It does not filter
    by binding or type, because the caller's question is "what names does
    this object contain", and narrowing here would hide the difference
    between the two recovery routes that `ArchiveSymbols.source` exists to
    record.
    """
    if len(obj) < 64 or not obj.startswith(b"\x7fELF"):
        return ()
    is64 = obj[4] == 2
    endian = "<" if obj[5] == 1 else ">"
    try:
        if is64:
            e_shoff = struct.unpack_from(endian + "Q", obj, 40)[0]
            e_shentsize, e_shnum = struct.unpack_from(endian + "HH", obj, 58)
        else:
            e_shoff = struct.unpack_from(endian + "I", obj, 32)[0]
            e_shentsize, e_shnum = struct.unpack_from(endian + "HH", obj, 46)
    except struct.error:
        return ()

    names: list[str] = []
    for index in range(e_shnum):
        start = e_shoff + index * e_shentsize
        if start + e_shentsize > len(obj):
            break
        try:
            if is64:
                sh_type = struct.unpack_from(endian + "I", obj, start + 4)[0]
                sh_offset, sh_size = struct.unpack_from(endian + "QQ", obj, start + 24)
                sh_link = struct.unpack_from(endian + "I", obj, start + 40)[0]
            else:
                sh_type = struct.unpack_from(endian + "I", obj, start + 4)[0]
                sh_offset, sh_size = struct.unpack_from(endian + "II", obj, start + 16)
                sh_link = struct.unpack_from(endian + "I", obj, start + 24)[0]
        except struct.error:
            continue
        if sh_type != _SHT_SYMTAB:
            continue
        strings = _section_bytes(obj, e_shoff, e_shentsize, e_shnum, sh_link, endian, is64=is64)
        entry_size = _SYM64_SIZE if is64 else _SYM32_SIZE
        for offset in range(sh_offset, min(sh_offset + sh_size, len(obj)), entry_size):
            try:
                (st_name,) = struct.unpack_from(endian + "I", obj, offset)
            except struct.error:
                break
            name = _cstring(strings, st_name)
            if name:
                names.append(name)
    return tuple(names)


def _section_bytes(
    obj: bytes,
    e_shoff: int,
    e_shentsize: int,
    e_shnum: int,
    index: int,
    endian: str,
    *,
    is64: bool,
) -> bytes:
    if index >= e_shnum:
        return b""
    start = e_shoff + index * e_shentsize
    try:
        if is64:
            sh_offset, sh_size = struct.unpack_from(endian + "QQ", obj, start + 24)
        else:
            sh_offset, sh_size = struct.unpack_from(endian + "II", obj, start + 16)
    except struct.error:
        return b""
    return obj[sh_offset : sh_offset + sh_size]


def _cstring(blob: bytes, offset: int) -> str:
    if offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    raw = blob[offset:] if end == -1 else blob[offset:end]
    return raw.decode("ascii", "replace")


def is_archive(data: bytes) -> bool:
    return data.startswith(_MAGIC)


def read_symbols(data: bytes) -> ArchiveSymbols:
    """Every symbol name a static archive defines.

    Prefers the archive's own index and falls back to sweeping members'
    `.symtab` sections. Never raises on malformed input: a truncated or
    hand-edited archive yields whatever was readable, with `source` saying
    which route produced it.
    """
    if not is_archive(data):
        return ArchiveSymbols((), "none")

    members = _members(data)
    for name, body in members:
        if name in ("/", "/SYM64/"):
            indexed = _parse_index(body)
            if indexed:
                return ArchiveSymbols(indexed, "archive-index")
            break

    swept: list[str] = []
    seen: set[str] = set()
    for name, body in members:
        if name.startswith("/"):
            continue  # index and long-name-table members carry no code
        for symbol in _parse_symtab(body):
            if symbol not in seen:
                seen.add(symbol)
                swept.append(symbol)
    return ArchiveSymbols(tuple(swept), "symtab" if swept else "none")
