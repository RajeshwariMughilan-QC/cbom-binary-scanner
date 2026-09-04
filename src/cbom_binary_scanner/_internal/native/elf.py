"""Minimal ELF parsing — just enough for N2: linked-library names (DT_NEEDED)
and imported (undefined) dynamic symbol names. Not a general ELF parser —
no relocation processing, no note sections, no debug info.

Supports both ELF32/ELF64 and both endiannesses, since the corpus (Phase 0)
targets multiple architectures over time even though today's fixtures are
all little-endian x86_64. Every offset read is bounds-checked; a truncated
or hostile file yields an empty result, never an exception.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

_ELF_MAGIC = b"\x7fELF"
_ELFCLASS32, _ELFCLASS64 = 1, 2
_ELFDATA2LSB, _ELFDATA2MSB = 1, 2
_SHT_DYNAMIC = 6
_SHT_DYNSYM = 11
_DT_NULL = 0
_DT_NEEDED = 1
_SHN_UNDEF = 0


@dataclass(frozen=True)
class ElfInfo:
    needed_libraries: tuple[str, ...]
    imported_symbols: tuple[str, ...]


def _read_cstr(data: bytes, offset: int) -> str:
    end = data.find(b"\x00", offset)
    if end == -1:
        end = len(data)
    return data[offset:end].decode("utf-8", errors="replace")


def parse_elf(data: bytes) -> ElfInfo:
    if len(data) < 20 or not data.startswith(_ELF_MAGIC):
        return ElfInfo((), ())

    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (_ELFCLASS32, _ELFCLASS64) or ei_data not in (
        _ELFDATA2LSB,
        _ELFDATA2MSB,
    ):
        return ElfInfo((), ())

    endian = "<" if ei_data == _ELFDATA2LSB else ">"
    is64 = ei_class == _ELFCLASS64

    try:
        if is64:
            # e_shoff(Q)@40 e_shentsize(H)@58 e_shnum(H)@60 e_shstrndx(H)@62
            e_shoff, e_shentsize, e_shnum, e_shstrndx = _unpack_header64(data, endian)
        else:
            e_shoff, e_shentsize, e_shnum, e_shstrndx = _unpack_header32(data, endian)
    except struct.error:
        return ElfInfo((), ())

    sections = _read_section_headers(data, e_shoff, e_shentsize, e_shnum, is64, endian)
    if not sections or e_shstrndx >= len(sections):
        return ElfInfo((), ())

    shstrtab_offset, shstrtab_size = sections[e_shstrndx][2], sections[e_shstrndx][3]
    if shstrtab_offset + shstrtab_size > len(data):
        return ElfInfo((), ())
    shstrtab = data[shstrtab_offset : shstrtab_offset + shstrtab_size]

    by_name: dict[str, tuple[int, int, int, int, int]] = {}
    for name_off, sh_type, sh_offset, sh_size, sh_link in sections:
        name = _read_cstr(shstrtab, name_off) if name_off < len(shstrtab) else ""
        by_name[name] = (name_off, sh_type, sh_offset, sh_size, sh_link)

    needed = _read_needed_libraries(data, by_name, is64, endian)
    imported = _read_imported_symbols(data, by_name, is64, endian)
    return ElfInfo(tuple(needed), tuple(imported))


def _unpack_header64(data: bytes, endian: str) -> tuple[int, int, int, int]:
    (e_shoff,) = struct.unpack_from(f"{endian}Q", data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", data, 58)
    return e_shoff, e_shentsize, e_shnum, e_shstrndx


def _unpack_header32(data: bytes, endian: str) -> tuple[int, int, int, int]:
    (e_shoff,) = struct.unpack_from(f"{endian}I", data, 32)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", data, 42)
    return e_shoff, e_shentsize, e_shnum, e_shstrndx


def _read_section_headers(
    data: bytes, shoff: int, shentsize: int, shnum: int, is64: bool, endian: str
) -> list[tuple[int, int, int, int, int]]:
    """Returns (name_offset, sh_type, sh_offset, sh_size, sh_link) per section."""
    results = []
    for i in range(shnum):
        entry_off = shoff + i * shentsize
        if entry_off + (64 if is64 else 40) > len(data):
            break
        if is64:
            name_off, sh_type = struct.unpack_from(f"{endian}II", data, entry_off)
            sh_link = struct.unpack_from(f"{endian}I", data, entry_off + 40)[0]
            sh_offset, sh_size = struct.unpack_from(f"{endian}QQ", data, entry_off + 24)
        else:
            name_off, sh_type = struct.unpack_from(f"{endian}II", data, entry_off)
            sh_offset, sh_size = struct.unpack_from(f"{endian}II", data, entry_off + 16)
            sh_link = struct.unpack_from(f"{endian}I", data, entry_off + 24)[0]
        results.append((name_off, sh_type, sh_offset, sh_size, sh_link))
    return results


def _read_needed_libraries(
    data: bytes,
    sections_by_name: dict[str, tuple[int, int, int, int, int]],
    is64: bool,
    endian: str,
) -> list[str]:
    dynamic = sections_by_name.get(".dynamic")
    dynstr = sections_by_name.get(".dynstr")
    if dynamic is None or dynstr is None:
        return []
    _, sh_type, dyn_offset, dyn_size, _ = dynamic
    if sh_type != _SHT_DYNAMIC:
        return []
    _, _, str_offset, str_size, _ = dynstr
    if str_offset + str_size > len(data) or dyn_offset + dyn_size > len(data):
        return []
    strtab = data[str_offset : str_offset + str_size]

    entry_size = 16 if is64 else 8
    tag_fmt = f"{endian}qq" if is64 else f"{endian}ii"
    names = []
    for off in range(dyn_offset, dyn_offset + dyn_size, entry_size):
        if off + entry_size > len(data):
            break
        tag, val = struct.unpack_from(tag_fmt, data, off)
        if tag == _DT_NULL:
            break
        if tag == _DT_NEEDED and 0 <= val < len(strtab):
            names.append(_read_cstr(strtab, val))
    return names


def _read_imported_symbols(
    data: bytes,
    sections_by_name: dict[str, tuple[int, int, int, int, int]],
    is64: bool,
    endian: str,
) -> list[str]:
    dynsym = sections_by_name.get(".dynsym")
    if dynsym is None:
        return []
    _, sh_type, sym_offset, sym_size, _sh_link = dynsym
    if sh_type != _SHT_DYNSYM:
        return []
    # sh_link on .dynsym points to its string table's section *index*, but
    # sections here are indexed by name (from the earlier pass), not index —
    # ".dynsym" conventionally links to ".dynstr", which is already at hand.
    dynstr = sections_by_name.get(".dynstr")
    if dynstr is None:
        return []
    _, _, str_offset, str_size, _ = dynstr
    if str_offset + str_size > len(data) or sym_offset + sym_size > len(data):
        return []
    strtab = data[str_offset : str_offset + str_size]

    entry_size = 24 if is64 else 16
    names = []
    for off in range(sym_offset, sym_offset + sym_size, entry_size):
        if off + entry_size > len(data):
            break
        if is64:
            (name_off,) = struct.unpack_from(f"{endian}I", data, off)
            (shndx,) = struct.unpack_from(f"{endian}H", data, off + 6)
        else:
            (name_off,) = struct.unpack_from(f"{endian}I", data, off)
            (shndx,) = struct.unpack_from(f"{endian}H", data, off + 14)
        if shndx == _SHN_UNDEF and 0 < name_off < len(strtab):
            names.append(_read_cstr(strtab, name_off))
    return names
