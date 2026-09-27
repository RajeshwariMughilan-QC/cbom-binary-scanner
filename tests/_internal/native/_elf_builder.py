"""A minimal, real ELF64 relocatable object, built in memory.

**Why this exists, and why it is not a contradiction of dossier 0002.** That
dossier argued a self-built fixture only tests what you already believe, and
the `textStart` bug proved it. That is right about *correctness*, and it is
why `placement`, `symbols` and `xrefs` are all verified against real corpus
archives.

It is not a complete testing strategy, and the coverage gate said so: CI has
no corpus, so corpus-only tests contribute nothing there. Measured on a
corpus-free run, `xrefs.py` sat at 22%, `placement.py` at 50% and `symbols.py`
at 56% — the relocation walk, the archive-member chain and the containment
rules were exercised by nothing that a fresh clone can run.

So both kinds are needed, and they answer different questions. The corpus says
*we agree with what real compilers emit*. This says *every branch still does
what it claims*, on any machine, in seconds.

Deliberately hand-written rather than produced by a toolchain: a builder that
shells out to `gcc` would make the tests need a compiler, which is the same
availability problem as needing a corpus.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

_ELF_HEADER_SIZE = 64
_SECTION_HEADER_SIZE = 64
_SYM_SIZE = 24
_RELA_SIZE = 24

# Section header types.
_SHT_NULL = 0
_SHT_PROGBITS = 1
_SHT_SYMTAB = 2
_SHT_STRTAB = 3
_SHT_RELA = 4
_SHT_NOBITS = 8

# Section header flags.
_SHF_WRITE = 0x1
_SHF_ALLOC = 0x2
_SHF_EXECINSTR = 0x4

# Symbol types (the low nibble of st_info).
STT_OBJECT = 1
STT_FUNC = 2
STT_SECTION = 3

_ET_REL = 1
_ET_EXEC = 2
_EM_X86_64 = 62


@dataclass
class Sym:
    """One symbol-table entry. ``section`` is an index into the section list
    the builder assembles, so a test names sections rather than numbers."""

    name: str
    section: str
    value: int
    size: int
    kind: int = STT_FUNC


@dataclass
class Rela:
    """One relocation. Exactly one of ``symbol`` or ``section`` is set —
    the two shapes a compiler actually emits, and the pair `xrefs.py` has to
    handle: a global datum is named directly, a file-local one is reached as
    its containing section plus an offset."""

    offset: int
    symbol: str | None = None
    section: str | None = None
    addend: int = 0


@dataclass
class Section:
    name: str
    kind: int
    flags: int = 0
    data: bytes = b""
    addr: int = 0


@dataclass
class ElfObject:
    """An ELF64 object assembled from sections, symbols and relocations."""

    sections: list[Section] = field(default_factory=list)
    symbols: list[Sym] = field(default_factory=list)
    relocations: dict[str, list[Rela]] = field(default_factory=dict)
    """Target section name -> the relocations applying to it."""

    elf_type: int = _ET_REL
    little_endian: bool = True

    def add(
        self, name: str, kind: int, *, flags: int = 0, data: bytes = b"", addr: int = 0
    ) -> None:
        self.sections.append(Section(name, kind, flags, data, addr))

    def text(self, data: bytes, *, addr: int = 0) -> None:
        self.add(".text", _SHT_PROGBITS, flags=_SHF_ALLOC | _SHF_EXECINSTR, data=data, addr=addr)

    def rodata(self, data: bytes, *, addr: int = 0) -> None:
        self.add(".rodata", _SHT_PROGBITS, flags=_SHF_ALLOC, data=data, addr=addr)

    def bss(self, size: int, *, addr: int = 0) -> None:
        """A section with a size and an address but no bytes in the file —
        `placement` must never resolve an offset into one."""
        self.sections.append(
            Section(".bss", _SHT_NOBITS, _SHF_ALLOC | _SHF_WRITE, b"\x00" * size, addr)
        )

    def build(self) -> bytes:
        endian = "<" if self.little_endian else ">"
        # Relocation sections are real sections; add them before laying out.
        laid_out: list[Section] = list(self.sections)
        rela_for: dict[str, str] = {}
        for target in self.relocations:
            rela_name = f".rela{target}"
            rela_for[target] = rela_name
            laid_out.append(Section(rela_name, _SHT_RELA))

        has_symbols = bool(self.symbols) or bool(self.relocations)
        if has_symbols:
            laid_out.append(Section(".symtab", _SHT_SYMTAB))
            laid_out.append(Section(".strtab", _SHT_STRTAB))
        laid_out.append(Section(".shstrtab", _SHT_STRTAB))

        index_of = {s.name: i + 1 for i, s in enumerate(laid_out)}  # +1 for the NULL header

        # --- symbol table -------------------------------------------------
        sym_names = b"\x00"
        sym_index: dict[str, int] = {}
        sym_blob = b"\x00" * _SYM_SIZE  # index 0 is always the null symbol

        def add_symbol(name: str, section: str, value: int, size: int, kind: int) -> int:
            nonlocal sym_names, sym_blob
            if name:
                name_off = len(sym_names)
                sym_names += name.encode("ascii") + b"\x00"
            else:
                name_off = 0
            entry = struct.pack(
                f"{endian}IBBH", name_off, kind, 0, index_of.get(section, 0)
            ) + struct.pack(f"{endian}QQ", value, size)
            position = len(sym_blob) // _SYM_SIZE
            sym_blob += entry
            return position

        # Section symbols first, as a real assembler emits them, so that
        # section+addend relocations have something to point at.
        for section in self.sections:
            sym_index[f"§{section.name}"] = add_symbol("", section.name, 0, 0, STT_SECTION)
        for symbol in self.symbols:
            sym_index[symbol.name] = add_symbol(
                symbol.name, symbol.section, symbol.value, symbol.size, symbol.kind
            )

        # --- relocation payloads -------------------------------------------
        rela_blobs: dict[str, bytes] = {}
        for target, entries in self.relocations.items():
            blob = b""
            for entry in entries:
                if entry.symbol is not None:
                    which = sym_index[entry.symbol]
                elif entry.section is not None:
                    which = sym_index[f"§{entry.section}"]
                else:  # pragma: no cover - a test bug, not a code path
                    raise ValueError("a relocation needs a symbol or a section")
                blob += struct.pack(f"{endian}QQq", entry.offset, (which << 32) | 1, entry.addend)
            rela_blobs[rela_for[target]] = blob

        payloads: dict[str, bytes] = {}
        for section in laid_out:
            if section.kind == _SHT_RELA:
                payloads[section.name] = rela_blobs[section.name]
            elif section.name == ".symtab":
                payloads[section.name] = sym_blob
            elif section.name == ".strtab":
                payloads[section.name] = sym_names
            elif section.name == ".shstrtab":
                payloads[section.name] = b""  # filled below, once names are known
            else:
                payloads[section.name] = section.data

        shstr = b"\x00"
        name_offsets: dict[str, int] = {}
        for section in laid_out:
            name_offsets[section.name] = len(shstr)
            shstr += section.name.encode("ascii") + b"\x00"
        payloads[".shstrtab"] = shstr

        # --- lay the file out ----------------------------------------------
        body = b""
        offsets: dict[str, int] = {}
        cursor = _ELF_HEADER_SIZE
        for section in laid_out:
            pad = (-cursor) % 8
            body += b"\x00" * pad
            cursor += pad
            offsets[section.name] = cursor
            data = payloads[section.name]
            # A NOBITS section occupies no file space, which is exactly the
            # property `placement` has to respect.
            if section.kind != _SHT_NOBITS:
                body += data
                cursor += len(data)

        pad = (-cursor) % 8
        body += b"\x00" * pad
        cursor += pad
        shoff = cursor

        headers = b"\x00" * _SECTION_HEADER_SIZE  # the NULL section header
        for section in laid_out:
            data = payloads[section.name]
            link = 0
            info = 0
            entsize = 0
            if section.kind == _SHT_SYMTAB:
                link = index_of[".strtab"]
                info = 1
                entsize = _SYM_SIZE
            elif section.kind == _SHT_RELA:
                link = index_of[".symtab"]
                info = index_of[section.name[len(".rela") :]]
                entsize = _RELA_SIZE
            headers += struct.pack(
                f"{endian}IIQQQQIIQQ",
                name_offsets[section.name],
                section.kind,
                section.flags,
                section.addr,
                offsets[section.name],
                len(data),
                link,
                info,
                8,
                entsize,
            )

        header = b"\x7fELF" + bytes([2, 1 if self.little_endian else 2, 1, 0]) + b"\x00" * 8
        header += struct.pack(
            f"{endian}HHIQQQIHHHHHH",
            self.elf_type,
            _EM_X86_64,
            1,
            0,
            0,
            shoff,
            0,
            _ELF_HEADER_SIZE,
            0,
            0,
            _SECTION_HEADER_SIZE,
            len(laid_out) + 1,
            index_of[".shstrtab"],
        )
        return header + body + headers


def ar_archive(members: list[tuple[str, bytes]]) -> bytes:
    """Wrap objects in a `ar` archive, the shape a static library really has.

    Members are 2-byte aligned and the header's size field is fixed-width
    ASCII — both of which the member-chain walk in `placement` depends on, and
    neither of which is exercised by a bare ELF.
    """
    out = b"!<arch>\n"
    for name, data in members:
        header = (
            f"{name + '/':<16}".encode("ascii")
            + f"{0:<12}".encode("ascii")
            + f"{0:<6}".encode("ascii")
            + f"{0:<6}".encode("ascii")
            + f"{100644:<8}".encode("ascii")
            + f"{len(data):<10}".encode("ascii")
            + b"`\n"
        )
        out += header + data
        if len(data) % 2:
            out += b"\n"
    return out


def simple_object(*, addr: int = 0, elf_type: int = _ET_REL) -> ElfObject:
    """The fixture most tests want: two functions, two data tables, and one
    relocation of each shape.

    `SBOX` is global and referenced by name; `local_table` stands in for a
    file-local `static`, reached as `.rodata` plus an addend — the case that
    was worth 24x the coverage of the other when `xrefs` learned to resolve it.
    """
    obj = ElfObject(elf_type=elf_type)
    obj.text(b"\x90" * 0x40, addr=addr)
    obj.rodata(bytes(range(256)) + b"\xaa" * 0x40, addr=addr + 0x1000 if addr else 0)
    obj.symbols = [
        Sym("do_encrypt", ".text", 0x00, 0x20, STT_FUNC),
        Sym("do_decrypt", ".text", 0x20, 0x20, STT_FUNC),
        Sym("SBOX", ".rodata", 0x000, 0x100, STT_OBJECT),
        Sym("local_table", ".rodata", 0x100, 0x40, STT_OBJECT),
    ]
    obj.relocations[".text"] = [
        Rela(offset=0x08, symbol="SBOX"),
        Rela(offset=0x28, section=".rodata", addend=0x100),
    ]
    return obj


def pe_image(
    *,
    image_base: int = 0x400000,
    sections: tuple[tuple[str, int, int, int], ...] = (
        (".text", 0x1000, 0x400, 0x200),
        (".rdata", 0x2000, 0x600, 0x200),
    ),
    pe32_plus: bool = True,
) -> bytes:
    """A minimal PE image, enough for section-table parsing.

    `placement.py` reads PE section headers to map a file offset to a virtual
    address, and that path had no test at all: the corpus is ELF archives, and
    the only PE artifacts on hand were 40 MB Go binaries that cannot be
    checked in. Each tuple is (name, virtual address RVA, raw pointer, raw
    size).

    `pe32_plus` selects PE32+ (ImageBase as u64) versus PE32 (u32) — a real
    branch in the reader, and one a single fixture cannot cover.
    """
    optional_size = 0xF0 if pe32_plus else 0xE0
    table_offset = 0x80 + 24 + optional_size
    end = max(p + s for _, _, p, s in sections)
    out = bytearray(b"\x00" * max(0x400, end))

    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, 0x80)

    struct.pack_into("<4s", out, 0x80, b"PE\x00\x00")
    struct.pack_into("<H", out, 0x80 + 4, 0x8664)  # machine
    struct.pack_into("<H", out, 0x80 + 6, len(sections))
    struct.pack_into("<H", out, 0x80 + 20, optional_size)

    optional = 0x80 + 24
    struct.pack_into("<H", out, optional, 0x20B if pe32_plus else 0x10B)
    if pe32_plus:
        struct.pack_into("<Q", out, optional + 24, image_base)
    else:
        struct.pack_into("<I", out, optional + 28, image_base)

    for index, (name, rva, pointer, size) in enumerate(sections):
        entry = table_offset + index * 40
        out[entry : entry + len(name)] = name.encode("ascii")
        struct.pack_into("<4I", out, entry + 8, size, rva, size, pointer)
        # IMAGE_SCN_MEM_EXECUTE for .text, so the flag round-trips.
        struct.pack_into("<I", out, entry + 36, 0x20000000 if name == ".text" else 0x40000000)
    return bytes(out)
