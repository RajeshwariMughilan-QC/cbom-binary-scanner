"""The scanner's own ELF and PE reader, into `binary_image.BinaryImage`.

Field positions follow the specifications, cited where read:
- ELF (gABI): ELF header, sections, symbol table, relocations, dynamic
  section. ELF32 and ELF64 field orders differ, so each has its own layout.
- PE (PE/COFF spec): `e_lfanew` at 0x3C, COFF and optional headers, data
  directories, section table, `.idata` imports, `.edata` exports.

Every read is bounds-checked; overruns end that structure, never the process.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, replace

from cbom_binary_scanner._internal.native.binary_image import (
    SHN_UNDEF,
    SHN_XINDEX,
    BinaryImage,
    Export,
    ImageFormat,
    ImageKind,
    ImageSymbol,
    Import,
    Relocation,
    Section,
    Segment,
    SymbolKind,
)

_ELF_MAGIC = b"\x7fELF"
_ELFCLASS32, _ELFCLASS64 = 1, 2
_ELFDATA2LSB, _ELFDATA2MSB = 1, 2
_ET_REL, _ET_EXEC, _ET_DYN = 1, 2, 3

_ELF_KINDS = {
    _ET_REL: ImageKind.RELOCATABLE,
    _ET_EXEC: ImageKind.EXECUTABLE,
    _ET_DYN: ImageKind.SHARED,
}

_SHT_SYMTAB = 2
_SHT_RELA = 4
_SHT_DYNAMIC = 6
_SHT_NOBITS = 8
_SHT_REL = 9
_SHT_DYNSYM = 11
_SHT_SYMTAB_SHNDX = 18
_SHF_WRITE = 0x1
_SHF_ALLOC = 0x2
_SHF_EXECINSTR = 0x4
_SHF_COMPRESSED = 0x800
_ELFCOMPRESS_ZLIB, _ELFCOMPRESS_ZSTD = 1, 2
_PN_XNUM = 0xFFFF
_PT_LOAD, _PT_DYNAMIC = 1, 2

_DT_NULL = 0
_DT_NEEDED = 1
_DT_HASH = 4
_DT_STRTAB = 5
_DT_SYMTAB = 6
_DT_STRSZ = 10
_DT_GNU_HASH = 0x6FFFFEF5

# Bounds a hostile header cannot push past: far above any real file.
_MAX_SECTIONS = 1_000_000
_MAX_SEGMENTS = 65_536
_MAX_DYNAMIC_SYMBOLS = 10_000_000
_MAX_DECOMPRESSED = 1 << 30

# (64-bit, RELA) -> entry size: Elf64_Rela 24, Elf64_Rel 16, Elf32_Rela 12, Elf32_Rel 8.
_RELOCATION_ENTRY_SIZE = {(True, True): 24, (True, False): 16, (False, True): 12, (False, False): 8}

_MZ_MAGIC = b"MZ"
_PE_SIGNATURE = b"PE\x00\x00"
_PE32_MAGIC = 0x10B
_PE32_PLUS_MAGIC = 0x20B
_IMAGE_FILE_DLL = 0x2000
_IMAGE_SCN_MEM_EXECUTE = 0x20000000
_IMAGE_SCN_MEM_WRITE = 0x80000000
_DIRECTORY_EXPORT = 0
_DIRECTORY_IMPORT = 1
_DIRECTORY_DELAY_IMPORT = 13
_DELAY_ATTRIBUTE_RVA = 0x1  # delayimp.h dlattrRva: the descriptor holds RVAs, not VAs
_MAX_DIRECTORIES = 16  # the standard optional header's count
_ORDINAL_FLAG_32 = 0x80000000
_ORDINAL_FLAG_64 = 0x8000000000000000
_MAX_NAME = 512
_MAX_EXPORT_NAMES = 1_000_000  # far above any real DLL (OpenSSL's libcrypto: ~5,000)


def read_native(data: bytes, base: int = 0, size: int | None = None) -> BinaryImage | None:
    """The ELF or PE image at `base` of `data`, or `None` if unreadable."""
    end = len(data) if size is None else min(len(data), base + size)
    head = data[base : base + 4]
    if head == _ELF_MAGIC:
        return _read_elf(data, base, end)
    if head[:2] == _MZ_MAGIC:
        return _read_pe(data, base, end)
    return None


# --------------------------------------------------------------------- ELF


class _Elf:
    """Header facts every ELF structure read needs."""

    __slots__ = ("base", "data", "end", "endian", "is64", "notes")

    def __init__(self, data: bytes, base: int, end: int, is64: bool, endian: str) -> None:
        self.data, self.base, self.end, self.is64, self.endian = data, base, end, is64, endian
        self.notes: list[str] = []

    def unpack(self, fmt: str, offset: int) -> tuple[int, ...]:
        """``fmt`` at ``offset`` from the image start, or ``struct.error`` past its end."""
        position = self.base + offset
        if position < self.base or position + struct.calcsize(self.endian + fmt) > self.end:
            raise struct.error("past the end of the image")
        return struct.unpack_from(self.endian + fmt, self.data, position)

    def bytes_at(self, offset: int, size: int) -> bytes:
        start = self.base + offset
        return (
            self.data[start : min(start + size, self.end)]
            if offset >= 0 and start < self.end
            else b""
        )


# (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_entsize)
_RawSection = tuple[int, int, int, int, int, int, int, int, int]


@dataclass(frozen=True)
class _Header:
    e_type: int
    e_machine: int
    phoff: int
    phentsize: int
    phnum: int
    shoff: int
    shentsize: int
    shnum: int
    shstrndx: int


def _read_elf(data: bytes, base: int, end: int) -> BinaryImage | None:
    if end - base < 52:
        return None
    ei_class, ei_data = data[base + 4], data[base + 5]
    if ei_class not in (_ELFCLASS32, _ELFCLASS64) or ei_data not in (_ELFDATA2LSB, _ELFDATA2MSB):
        return None
    is64 = ei_class == _ELFCLASS64
    elf = _Elf(data, base, end, is64, "<" if ei_data == _ELFDATA2LSB else ">")
    header = _header(elf)
    if header is None:
        return None

    raw = _section_headers(elf, header)
    relocatable = header.e_type == _ET_REL
    sections = _sections(elf, raw, header.shstrndx, relocatable=relocatable)
    segments = _segments(elf, header)

    symtab = _symbol_table(elf, raw, _SHT_SYMTAB)
    dynsym = _symbol_table(elf, raw, _SHT_DYNSYM)
    dynamic = _dynamic_section(elf, raw)
    if dynamic is None or not dynsym:
        # No section says where the dynamic linking data is — stripped by a
        # packer or `sstrip`, or lost to damage. The loader never needed the
        # section table: PT_DYNAMIC locates the same data (gABI "Dynamic Section").
        from_segments = _from_program_headers(elf, segments)
        if from_segments is not None:
            dynamic = dynamic or from_segments[0]
            dynsym = dynsym or from_segments[1]
    needed = () if dynamic is None else dynamic.needed
    return BinaryImage(
        format=ImageFormat.ELF,
        base=base,
        is64=is64,
        little_endian=elf.endian == "<",
        machine=header.e_machine,
        kind=_ELF_KINDS.get(header.e_type, ImageKind.OTHER),
        sections=sections,
        segments=segments,
        symtab=symtab,
        dynsym=dynsym,
        relocations=_relocations(elf, raw) if relocatable else (),
        needed_libraries=needed,
        imports=tuple(
            Import(name=s.name) for s in dynsym if s.name and s.section_index == SHN_UNDEF
        ),
        notes=tuple(dict.fromkeys(elf.notes)),
    )


def _header(elf: _Elf) -> _Header | None:
    """ELF header fields used here, with extended numbering applied.

    If a count does not fit, the header holds 0 (`e_shnum`) or a reserved value
    (`SHN_XINDEX`, `PN_XNUM`), and the real value is in section header 0
    (`sh_size`, `sh_link`, `sh_info`)."""
    try:
        e_type, e_machine = elf.unpack("HH", 16)
        if elf.is64:
            # e_phoff@32 e_shoff@40 e_flags@48 e_ehsize@52 e_phentsize@54
            # e_phnum@56 e_shentsize@58 e_shnum@60 e_shstrndx@62
            phoff, shoff = elf.unpack("QQ", 32)
            phentsize, phnum, shentsize, shnum, shstrndx = elf.unpack("HHHHH", 54)
        else:
            # e_phoff@28 e_shoff@32 e_flags@36 e_ehsize@40 e_phentsize@42
            # e_phnum@44 e_shentsize@46 e_shnum@48 e_shstrndx@50
            phoff, shoff = elf.unpack("II", 28)
            phentsize, phnum, shentsize, shnum, shstrndx = elf.unpack("HHHHH", 42)
    except struct.error:
        return None
    if shoff and (shnum == 0 or shstrndx == SHN_XINDEX or phnum == _PN_XNUM):
        zero = _section_header(elf, shoff, shentsize, 0)
        if zero is not None:
            if shnum == 0:
                shnum = zero[5]  # sh_size
            if shstrndx == SHN_XINDEX:
                shstrndx = zero[6]  # sh_link
            if phnum == _PN_XNUM:
                phnum = zero[7]  # sh_info
    return _Header(e_type, e_machine, phoff, phentsize, phnum, shoff, shentsize, shnum, shstrndx)


def _section_header(elf: _Elf, shoff: int, shentsize: int, index: int) -> _RawSection | None:
    try:
        if elf.is64:
            # name type flags(Q) addr(Q) offset(Q) size(Q) link info align(Q) entsize(Q)
            fields = elf.unpack("IIQQQQIIQQ", shoff + index * shentsize)
        else:
            # name type flags addr offset size link info align entsize, all 4 bytes
            fields = elf.unpack("IIIIIIIIII", shoff + index * shentsize)
    except struct.error:
        return None
    name, kind, flags, addr, offset, size, link, info, _align, entsize = fields
    return (name, kind, flags, addr, offset, size, link, info, entsize)


def _section_headers(elf: _Elf, header: _Header) -> list[_RawSection]:
    """Every section header, or none if the table runs past the image."""
    if not header.shoff or not header.shnum or header.shnum > _MAX_SECTIONS:
        return []
    raw = []
    for index in range(header.shnum):
        entry = _section_header(elf, header.shoff, header.shentsize, index)
        if entry is None:
            return []
        raw.append(entry)
    return raw


def _sections(
    elf: _Elf, raw: list[_RawSection], shstrndx: int, *, relocatable: bool
) -> tuple[Section, ...]:
    names = _content(elf, raw[shstrndx]) if shstrndx < len(raw) else b""
    # A symbol table's sh_link is the index of the string table its names are in.
    symbol_name_tables = {r[6] for r in raw if r[1] in (_SHT_SYMTAB, _SHT_DYNSYM)}
    out = []
    for index, (name_off, kind, flags, addr, offset, size, *_rest) in enumerate(raw):
        out.append(
            Section(
                name=_cstring(names, name_off),
                file_offset=elf.base + offset,
                size=size,
                # A relocatable object's sections are unplaced: sh_addr is 0
                # there, and 0 is a real address elsewhere.
                virtual_address=None if relocatable or not flags & _SHF_ALLOC else addr,
                executable=bool(flags & _SHF_EXECINSTR),
                writable=bool(flags & _SHF_WRITE),
                occupies_file=kind != _SHT_NOBITS,
                loaded=bool(flags & _SHF_ALLOC),
                holds_symbol_names=index in symbol_name_tables,
                compressed=bool(flags & _SHF_COMPRESSED),
            )
        )
    return tuple(out)


def _content(elf: _Elf, section: _RawSection) -> bytes:
    """A section's bytes, decompressed if `SHF_COMPRESSED` (zlib = 1, zstd = 2, per `Elf*_Chdr`)."""
    _name, kind, flags, _addr, offset, size, *_rest = section
    if kind == _SHT_NOBITS:
        return b""
    stored = elf.bytes_at(offset, size)
    if not flags & _SHF_COMPRESSED:
        return stored
    try:
        if elf.is64:
            ch_type, _reserved, ch_size, _align = struct.unpack_from(elf.endian + "IIQQ", stored)
            body = stored[24:]
        else:
            ch_type, ch_size, _align = struct.unpack_from(elf.endian + "III", stored)
            body = stored[12:]
    except struct.error:
        elf.notes.append("a compressed section's header is truncated")
        return b""
    if ch_size > _MAX_DECOMPRESSED:
        elf.notes.append(f"a compressed section declares {ch_size} bytes; not expanded")
        return b""
    try:
        if ch_type == _ELFCOMPRESS_ZLIB:
            return zlib.decompressobj().decompress(body, ch_size)
        if ch_type == _ELFCOMPRESS_ZSTD:
            try:
                import zstandard
            except ImportError:
                elf.notes.append(
                    "a zstd-compressed section was not read: zstandard is not installed"
                )
                return b""
            return zstandard.ZstdDecompressor().decompress(body, max_output_size=ch_size)
    except Exception as exc:  # a damaged stream yields no content, not a crash
        elf.notes.append(f"a compressed section did not decompress: {type(exc).__name__}")
        return b""
    elf.notes.append(f"a section uses compression type {ch_type}, which the gABI does not define")
    return b""


def _segments(elf: _Elf, header: _Header) -> tuple[Segment, ...]:
    """Every program header. Elf64: type, flags, offset, vaddr, paddr, filesz, memsz, align.

    Elf32 puts flags after memsz."""
    if not header.phoff or not header.phnum or header.phnum > _MAX_SEGMENTS:
        return ()
    out = []
    for index in range(header.phnum):
        entry = header.phoff + index * header.phentsize
        try:
            if elf.is64:
                p_type, _flags, offset, vaddr, _paddr, filesz, memsz, _align = elf.unpack(
                    "IIQQQQQQ", entry
                )
            else:
                p_type, offset, vaddr, _paddr, filesz, memsz, _flags, _align = elf.unpack(
                    "IIIIIIII", entry
                )
        except struct.error:
            break
        out.append(
            Segment(
                type=p_type,
                file_offset=elf.base + offset,
                file_size=filesz,
                virtual_address=vaddr,
                memory_size=memsz,
            )
        )
    return tuple(out)


def _symbol_table(elf: _Elf, raw: list[_RawSection], table_type: int) -> tuple[ImageSymbol, ...]:
    """Entries of the first `table_type` section, with `SHN_XINDEX` indexes resolved."""
    for index, section in enumerate(raw):
        if section[1] != table_type:
            continue
        link = section[6]
        strings = _content(elf, raw[link]) if link < len(raw) else b""
        extended = next(
            (_content(elf, r) for r in raw if r[1] == _SHT_SYMTAB_SHNDX and r[6] == index), b""
        )
        return _symbols(elf, _content(elf, section), strings, extended)
    return ()


def _symbols(
    elf: _Elf, table: bytes, strings: bytes, extended: bytes = b""
) -> tuple[ImageSymbol, ...]:
    entry_size = 24 if elf.is64 else 16
    out = []
    for number, position in enumerate(range(0, len(table) - entry_size + 1, entry_size)):
        if elf.is64:
            # Elf64_Sym: st_name st_info st_other st_shndx st_value st_size
            st_name, st_info, _other, st_shndx, st_value, st_size = struct.unpack_from(
                elf.endian + "IBBHQQ", table, position
            )
        else:
            # Elf32_Sym: st_name st_value st_size st_info st_other st_shndx
            st_name, st_value, st_size, st_info, _other, st_shndx = struct.unpack_from(
                elf.endian + "IIIBBH", table, position
            )
        if st_shndx == SHN_XINDEX and len(extended) >= 4 * number + 4:
            (st_shndx,) = struct.unpack_from(elf.endian + "I", extended, 4 * number)
        out.append(
            ImageSymbol(
                name=_cstring(strings, st_name),
                value=st_value,
                size=st_size,
                kind=SymbolKind.of(st_info & 0xF),
                section_index=st_shndx,
            )
        )
    return tuple(out)


def _relocations(elf: _Elf, raw: list[_RawSection]) -> tuple[Relocation, ...]:
    """Every `SHT_REL`/`SHT_RELA` entry.

    REL addends are left `None`; `binary_image` reads them for either reader."""
    out: list[Relocation] = []
    for section in raw:
        kind, info = section[1], section[7]
        if kind not in (_SHT_RELA, _SHT_REL):
            continue
        rela = kind == _SHT_RELA
        entry_size = _RELOCATION_ENTRY_SIZE[(elf.is64, rela)]
        table = _content(elf, section)
        for position in range(0, len(table) - entry_size + 1, entry_size):
            # ELF64_R_SYM/TYPE split r_info 32/32; ELF32_R_SYM/TYPE 24/8.
            if elf.is64:
                r_offset, r_info = struct.unpack_from(elf.endian + "QQ", table, position)
                symbol, r_type = r_info >> 32, r_info & 0xFFFFFFFF
                addend = (
                    struct.unpack_from(elf.endian + "q", table, position + 16)[0] if rela else None
                )
            else:
                r_offset, r_info = struct.unpack_from(elf.endian + "II", table, position)
                symbol, r_type = r_info >> 8, r_info & 0xFF
                addend = (
                    struct.unpack_from(elf.endian + "i", table, position + 8)[0] if rela else None
                )
            out.append(
                Relocation(
                    section_index=info,
                    offset=r_offset,
                    symbol_index=symbol,
                    type=r_type,
                    addend=addend,
                )
            )
    return tuple(out)


@dataclass(frozen=True)
class _Dynamic:
    needed: tuple[str, ...]
    tags: dict[int, int]


def _dynamic_section(elf: _Elf, raw: list[_RawSection]) -> _Dynamic | None:
    for section in raw:
        if section[1] != _SHT_DYNAMIC:
            continue
        link = section[6]
        strings = _content(elf, raw[link]) if link < len(raw) else b""
        return _dynamic(elf, _content(elf, section), strings)
    return None


def _dynamic(elf: _Elf, array: bytes, strings: bytes) -> _Dynamic:
    """An `Elf*_Dyn` array (signed tag, unsigned value) up to `DT_NULL`."""
    entry_size = 16 if elf.is64 else 8
    needed: list[int] = []
    tags: dict[int, int] = {}
    for position in range(0, len(array) - entry_size + 1, entry_size):
        tag, value = struct.unpack_from(elf.endian + ("qQ" if elf.is64 else "iI"), array, position)
        if tag == _DT_NULL:
            break
        if tag == _DT_NEEDED:
            needed.append(value)
        else:
            tags.setdefault(tag, value)
    return _Dynamic(
        needed=tuple(_cstring(strings, n) for n in needed if n < len(strings)), tags=tags
    )


def _from_program_headers(
    elf: _Elf, segments: tuple[Segment, ...]
) -> tuple[_Dynamic, tuple[ImageSymbol, ...]] | None:
    """Dynamic array and dynamic symbols, found as the loader finds them.

    `PT_DYNAMIC` holds the dynamic array; `DT_STRTAB`/`DT_STRSZ`/`DT_SYMTAB` are
    mapped through `PT_LOAD`. The symbol count is `DT_HASH`'s nchain, or for
    `DT_GNU_HASH` one past the last chain end (as glibc and readelf compute it)."""
    dyn = next((s for s in segments if s.type == _PT_DYNAMIC), None)
    if dyn is None:
        return None
    loads = [s for s in segments if s.type == _PT_LOAD]
    array = elf.bytes_at(dyn.file_offset - elf.base, dyn.file_size)
    first = _dynamic(elf, array, b"")
    strtab = _mapped(elf, loads, first.tags.get(_DT_STRTAB), first.tags.get(_DT_STRSZ, 0))
    dynamic = _dynamic(elf, array, strtab)
    entry_size = 24 if elf.is64 else 16
    count = _dynamic_symbol_count(elf, loads, dynamic.tags)
    symbols: tuple[ImageSymbol, ...] = ()
    if count:
        table = _mapped(elf, loads, dynamic.tags.get(_DT_SYMTAB), count * entry_size)
        symbols = _symbols(elf, table, strtab)
    return dynamic, symbols


def _mapped(elf: _Elf, loads: list[Segment], address: int | None, size: int) -> bytes:
    """``size`` bytes at virtual ``address``, through the PT_LOAD that maps it."""
    if address is None or size <= 0:
        return b""
    for load in loads:
        if load.virtual_address <= address < load.virtual_address + load.file_size:
            offset = load.file_offset - elf.base + (address - load.virtual_address)
            available = load.virtual_address + load.file_size - address
            return elf.bytes_at(offset, min(size, available))
    return b""


def _dynamic_symbol_count(elf: _Elf, loads: list[Segment], tags: dict[int, int]) -> int:
    word = elf.endian + "I"
    if _DT_HASH in tags:
        header = _mapped(elf, loads, tags[_DT_HASH], 8)
        if len(header) == 8:
            nchain = int(struct.unpack_from(word, header, 4)[0])
            return min(nchain, _MAX_DYNAMIC_SYMBOLS)
    if _DT_GNU_HASH not in tags:
        return 0
    address = tags[_DT_GNU_HASH]
    header = _mapped(elf, loads, address, 16)
    if len(header) != 16:
        return 0
    nbuckets, symoffset, bloom_size, _shift = struct.unpack_from(elf.endian + "IIII", header)
    buckets_at = address + 16 + bloom_size * (8 if elf.is64 else 4)
    buckets = _mapped(elf, loads, buckets_at, 4 * nbuckets)
    if len(buckets) != 4 * nbuckets:
        return 0
    last = max(struct.unpack_from(f"{elf.endian}{nbuckets}I", buckets), default=0)
    if last < symoffset:
        return int(symoffset)
    chain_at = buckets_at + 4 * nbuckets
    while last < _MAX_DYNAMIC_SYMBOLS:
        entry = _mapped(elf, loads, chain_at + 4 * (last - symoffset), 4)
        if len(entry) != 4:
            return 0
        if struct.unpack_from(word, entry)[0] & 1:  # the low bit ends a chain
            return last + 1
        last += 1
    return 0


# ---------------------------------------------------------------------- PE


def _read_pe(data: bytes, base: int, end: int) -> BinaryImage | None:
    image = data[base:end] if base or end != len(data) else data
    try:
        (e_lfanew,) = struct.unpack_from("<I", image, 0x3C)
        if image[e_lfanew : e_lfanew + 4] != _PE_SIGNATURE:
            return None
        coff = e_lfanew + 4
        machine, number_of_sections = struct.unpack_from("<HH", image, coff)
        size_of_optional_header, characteristics = struct.unpack_from("<HH", image, coff + 16)
        optional = coff + 20
        (magic,) = struct.unpack_from("<H", image, optional)
    except struct.error:
        return None
    # The COFF header (machine, section count, characteristics) stands on its
    # own; an optional header the spec does not define leaves the image base
    # and data directories unknown, not the whole file unreadable.
    image_base: int | None = None
    directories_at = None
    if magic == _PE32_MAGIC and optional + 32 <= len(image):
        (image_base,) = struct.unpack_from("<I", image, optional + 28)
        directories_at = optional + 96
    elif magic == _PE32_PLUS_MAGIC and optional + 32 <= len(image):
        (image_base,) = struct.unpack_from("<Q", image, optional + 24)
        directories_at = optional + 112

    directories: list[tuple[int, int]] = []
    if directories_at is not None and directories_at <= len(image):
        (count,) = struct.unpack_from("<I", image, directories_at - 4)
        for index in range(min(count, _MAX_DIRECTORIES)):
            entry = directories_at + index * 8
            if entry + 8 > len(image):
                break
            directories.append(struct.unpack_from("<II", image, entry))

    sections = []
    table = optional + size_of_optional_header
    for index in range(number_of_sections):
        entry = table + index * 40
        if entry + 40 > len(image):
            break
        raw_name = image[entry : entry + 8].rstrip(b"\x00")
        virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
            "<4I", image, entry + 8
        )
        (flags,) = struct.unpack_from("<I", image, entry + 36)
        sections.append(
            Section(
                name=raw_name.decode("utf-8", "replace"),
                file_offset=base + raw_pointer,
                size=raw_size or virtual_size,
                virtual_address=None if image_base is None else image_base + virtual_address,
                executable=bool(flags & _IMAGE_SCN_MEM_EXECUTE),
                writable=bool(flags & _IMAGE_SCN_MEM_WRITE),
                occupies_file=raw_pointer != 0 and raw_size != 0,
                virtual_size=virtual_size,
            )
        )

    pe = BinaryImage(
        format=ImageFormat.PE,
        base=base,
        is64=magic == _PE32_PLUS_MAGIC,
        little_endian=True,
        machine=machine,
        kind=ImageKind.SHARED if characteristics & _IMAGE_FILE_DLL else ImageKind.EXECUTABLE,
        sections=tuple(sections),
        image_base=image_base,
        pe_magic=magic if image_base is not None else None,
        data_directories=tuple(directories),
    )
    libraries, imports = _pe_imports(image, pe)
    delay_libraries, delay_imports = _pe_delay_imports(image, pe)
    return replace(
        pe,
        imports=imports + delay_imports,
        needed_libraries=tuple(dict.fromkeys(libraries + delay_libraries)),
        exports=_pe_exports(image, pe),
    )


def _pe_offset(pe: BinaryImage, rva: int) -> int | None:
    """``rva`` as an offset into the image bytes (``rva_to_offset`` is absolute in the buffer)."""
    offset = pe.rva_to_offset(rva)
    return None if offset is None else offset - pe.base


def _ascii_name(image: bytes, offset: int) -> str | None:
    """The NUL-terminated printable ASCII name at `offset`, or `None`.

    PE/COFF defines DLL and import names this way. Anything else means a damaged
    or crafted table (a 16-byte corruption once produced 365 junk imports where
    pefile and LIEF found none)."""
    if offset < 0:
        return None
    end = image.find(b"\x00", offset, offset + _MAX_NAME)
    if end <= offset:
        return None
    raw = image[offset:end]
    if any(byte < 0x21 or byte > 0x7E for byte in raw):
        return None
    return raw.decode("ascii")


def _pe_imports(image: bytes, pe: BinaryImage) -> tuple[tuple[str, ...], tuple[Import, ...]]:
    """`(DLLs, imports)` from the import directory.

    20-byte `IMAGE_IMPORT_DESCRIPTOR`s up to an all-zero entry, each pointing to
    a thunk array of names (2-byte hint + name) or ordinals."""
    if len(pe.data_directories) <= _DIRECTORY_IMPORT:
        return (), ()
    rva, size = pe.data_directories[_DIRECTORY_IMPORT]
    descriptor = _pe_offset(pe, rva) if rva and size else None
    if descriptor is None:
        return (), ()
    thunk_size = 8 if pe.is64 else 4
    ordinal_flag = _ORDINAL_FLAG_64 if pe.is64 else _ORDINAL_FLAG_32
    dlls: list[str] = []
    imports: list[Import] = []
    while descriptor + 20 <= len(image):
        lookup, _stamp, _chain, name_rva, first_thunk = struct.unpack_from(
            "<IIIII", image, descriptor
        )
        if lookup == 0 and name_rva == 0 and first_thunk == 0:
            break
        descriptor += 20
        name_at = _pe_offset(pe, name_rva)
        dll = None if name_at is None else _ascii_name(image, name_at)
        if dll is None:
            continue  # no valid DLL name: this descriptor's thunks are not trusted either
        dlls.append(dll)
        imports.extend(_thunks(image, pe, dll, lookup or first_thunk, thunk_size, ordinal_flag))
    return tuple(dlls), tuple(imports)


def _pe_delay_imports(image: bytes, pe: BinaryImage) -> tuple[tuple[str, ...], tuple[Import, ...]]:
    """`(DLLs, imports)` from the delay-load directory (PE/COFF "Delay-Load Import Tables").

    32-byte descriptors up to an all-zero entry; name tables use the import
    lookup layout. If `Attributes` bit 0 (`dlattrRva`) is clear (pre-VC7
    toolchains), fields are virtual addresses, not RVAs."""
    if len(pe.data_directories) <= _DIRECTORY_DELAY_IMPORT:
        return (), ()
    rva, size = pe.data_directories[_DIRECTORY_DELAY_IMPORT]
    descriptor = _pe_offset(pe, rva) if rva and size else None
    if descriptor is None:
        return (), ()
    thunk_size = 8 if pe.is64 else 4
    ordinal_flag = _ORDINAL_FLAG_64 if pe.is64 else _ORDINAL_FLAG_32
    dlls: list[str] = []
    imports: list[Import] = []
    while descriptor + 32 <= len(image):
        attributes, name_ref, _handle, address_ref, names_ref = struct.unpack_from(
            "<IIIII", image, descriptor
        )
        if not any(image[descriptor : descriptor + 32]):
            break
        descriptor += 32
        bias = 0 if attributes & _DELAY_ATTRIBUTE_RVA else (pe.image_base or 0)
        name_at = _pe_offset(pe, name_ref - bias) if name_ref > bias else None
        dll = None if name_at is None else _ascii_name(image, name_at)
        if dll is None:
            continue
        dlls.append(dll)
        table = names_ref or address_ref
        if table > bias:
            imports.extend(
                replace(entry, delayed=True)
                for entry in _thunks(
                    image, pe, dll, table - bias, thunk_size, ordinal_flag, bias=bias
                )
            )
    return tuple(dlls), tuple(imports)


def _thunks(
    image: bytes,
    pe: BinaryImage,
    dll: str,
    rva: int,
    thunk_size: int,
    ordinal_flag: int,
    *,
    bias: int = 0,
) -> list[Import]:
    """Imports named by a thunk array. `bias` is 0 for RVAs, or the image base for VAs."""
    at = _pe_offset(pe, rva) if rva else None
    if at is None:
        return []
    fmt = "<Q" if thunk_size == 8 else "<I"
    out = []
    while at + thunk_size <= len(image):
        (thunk,) = struct.unpack_from(fmt, image, at)
        if thunk == 0:
            break
        at += thunk_size
        if thunk & ordinal_flag:
            out.append(Import(name=None, library=dll, ordinal=thunk & 0xFFFF))
            continue
        reference = (thunk - bias) if bias else thunk & 0x7FFFFFFF
        hint_name = _pe_offset(pe, reference) if reference > 0 else None
        name = None if hint_name is None else _ascii_name(image, hint_name + 2)
        if name is None:
            break  # the thunk array has run into something that is not one
        out.append(Import(name=name, library=dll))
    return out


def _pe_exports(image: bytes, pe: BinaryImage) -> tuple[Export, ...]:
    """Named exports from `IMAGE_EXPORT_DIRECTORY`.

    Name i exports `AddressOfFunctions[AddressOfNameOrdinals[i]]`. A function RVA
    inside the export directory is a forwarder string ("DLL.function" or "DLL.#ordinal")."""
    if len(pe.data_directories) <= _DIRECTORY_EXPORT:
        return ()
    rva, size = pe.data_directories[_DIRECTORY_EXPORT]
    directory = _pe_offset(pe, rva) if rva and size else None
    if directory is None or directory + 40 > len(image):
        return ()
    functions, count, functions_rva, names_rva, ordinals_rva = struct.unpack_from(
        "<IIIII", image, directory + 20
    )
    table = _pe_offset(pe, names_rva)
    if table is None or count > _MAX_EXPORT_NAMES:
        return ()
    address_table = _pe_offset(pe, functions_rva) if functions_rva else None
    ordinal_table = _pe_offset(pe, ordinals_rva) if ordinals_rva else None
    out = []
    for index in range(count):
        if table + 4 * index + 4 > len(image):
            break
        (name_rva,) = struct.unpack_from("<I", image, table + 4 * index)
        at = _pe_offset(pe, name_rva)
        if at is None:
            continue
        name = _cstring(image[at : at + 4096], 0)
        if name:
            out.append(
                Export(
                    name=name,
                    forwarder=_forwarder(
                        image, pe, index, (rva, size), functions, address_table, ordinal_table
                    ),
                )
            )
    return tuple(out)


def _forwarder(
    image: bytes,
    pe: BinaryImage,
    index: int,
    directory: tuple[int, int],
    functions: int,
    address_table: int | None,
    ordinal_table: int | None,
) -> str | None:
    """Forwarder string of export `index`, or `None` if it is code or data in this image."""
    if address_table is None or ordinal_table is None:
        return None
    slot = ordinal_table + 2 * index
    if slot + 2 > len(image):
        return None
    (ordinal,) = struct.unpack_from("<H", image, slot)
    entry = address_table + 4 * ordinal
    if ordinal >= functions or entry + 4 > len(image):
        return None
    (function_rva,) = struct.unpack_from("<I", image, entry)
    start, size = directory
    if not start <= function_rva < start + size:
        return None
    at = _pe_offset(pe, function_rva)
    return None if at is None else _ascii_name(image, at)


def _cstring(blob: bytes, offset: int) -> str:
    if offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    return blob[offset : end if end >= 0 else len(blob)].decode("utf-8", "replace")
