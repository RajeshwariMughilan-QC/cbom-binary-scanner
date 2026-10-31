"""One shared model of an executable image's structure (dossier 0016).

Sections, symbol tables, linked libraries and imports are read once by
`read_image` and used by every native lens. Previously six modules parsed
ELF headers separately, and one had wrong ELF32 offsets.

The model keeps the file's own indexes, so relocations and symbols can be
followed, and offsets are absolute within the buffer read (an archive
member's offsets are positions in the archive).

`read_image` is the only entry point and is cached per buffer.
"""

from __future__ import annotations

from collections.abc import Callable, Hashable
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Literal, TypeVar

T = TypeVar("T")

# ELF special section indexes (gABI "Sections", Figure "Special Section Indexes").
SHN_UNDEF = 0
SHN_LORESERVE = 0xFF00
SHN_ABS = 0xFFF1
SHN_COMMON = 0xFFF2
SHN_XINDEX = 0xFFFF
_PT_LOAD = 1


class ImageFormat(Enum):
    ELF = "elf"
    PE = "pe"


class ImageKind(Enum):
    """ELF `e_type` (gABI "ELF Header"); a PE image is EXECUTABLE or SHARED by its DLL flag."""

    RELOCATABLE = "relocatable"
    EXECUTABLE = "executable"
    SHARED = "shared"
    OTHER = "other"


class SymbolKind(Enum):
    """ELF `STT_*` symbol type; anything else (`STT_COMMON`, OS/processor range) is OTHER."""

    NOTYPE = 0
    OBJECT = 1
    FUNC = 2
    SECTION = 3
    FILE = 4
    TLS = 6
    OTHER = -1

    @classmethod
    def of(cls, st_type: int) -> SymbolKind:
        try:
            return cls(st_type)
        except ValueError:
            return cls.OTHER


@dataclass(frozen=True)
class Section:
    """One section, and where it lives in both the file and the address space."""

    name: str
    file_offset: int
    size: int
    virtual_address: int | None
    """``None`` for a relocatable object, whose sections are not yet assigned
    addresses — not ``0``, which would be a real address in some formats."""

    executable: bool
    writable: bool
    occupies_file: bool
    """``False`` for `.bss`-style sections, which have a size and an address
    but no bytes. An offset can never resolve into one, and treating their
    nominal file offset as real would misattribute whatever follows them."""

    loaded: bool = True
    """Part of the program image at run time: ELF ``SHF_ALLOC``. Every PE
    section is mapped, so a PE section always is."""

    holds_symbol_names: bool = False
    """An ELF string table a symbol table names as its ``sh_link`` —
    `.strtab`/`.dynstr`. Not loaded (`.strtab`), yet exactly where a binary's
    function names are."""

    compressed: bool = False
    """ELF ``SHF_COMPRESSED``: the bytes start with an ``Elf*_Chdr`` and are
    not the section's content as stored."""

    virtual_size: int | None = None
    """PE ``VirtualSize``, which bounds RVA translation; ``None`` for ELF."""


@dataclass(frozen=True)
class Segment:
    """An ELF program header (gABI "Program Header")."""

    type: int
    file_offset: int
    file_size: int
    virtual_address: int
    memory_size: int


@dataclass(frozen=True)
class ImageSymbol:
    """One symbol-table entry, kept at its table position."""

    name: str
    value: int
    """Section-relative in a relocatable object; a virtual address otherwise."""

    size: int
    kind: SymbolKind
    section_index: int
    """As stored, after ``SHN_XINDEX`` is followed into ``SHT_SYMTAB_SHNDX``."""

    @property
    def is_defined_here(self) -> bool:
        """True if the symbol is in one of this file's sections (not a reserved index)."""
        return SHN_UNDEF < self.section_index < SHN_LORESERVE


@dataclass(frozen=True)
class Relocation:
    """One relocation of a relocatable object."""

    section_index: int
    """The section the relocation applies to (the relocation section's ``sh_info``)."""

    offset: int
    symbol_index: int
    type: int
    """The processor-specific relocation type: ``ELF32_R_TYPE`` (low byte of
    ``r_info``) or ``ELF64_R_TYPE`` (low 32 bits)."""

    addend: int | None
    """Explicit for ``SHT_RELA``; for ``SHT_REL`` the implicit addend read from
    the relocated field, where the psABI says that field is a plain word.
    ``None`` when the type's field is not one the model can read."""


@dataclass(frozen=True)
class Import:
    """One imported function.

    ELF imports have `library=None`; PE imports name their DLL and are by name or ordinal."""

    name: str | None
    library: str | None = None
    ordinal: int | None = None
    delayed: bool = False
    """From the PE delay-load import table rather than the import table."""


@dataclass(frozen=True)
class Export:
    name: str
    forwarder: str | None = None
    """PE: `DLL.Function` when the export is forwarded to another DLL."""


@dataclass(frozen=True)
class BinaryImage:
    """The structure of one ELF or PE image."""

    format: ImageFormat
    base: int
    """Where the image starts in the buffer it was read from (an archive member's offset)."""

    is64: bool
    little_endian: bool
    machine: int
    """ELF ``e_machine`` or PE ``Machine``."""

    kind: ImageKind
    sections: tuple[Section, ...]
    """In table order. For ELF the null section is index 0, so a symbol's or a
    relocation's section index is a position here."""

    segments: tuple[Segment, ...] = ()
    symtab: tuple[ImageSymbol, ...] = ()
    """``SHT_SYMTAB``, every entry in file order (index 0 is the null symbol)."""

    dynsym: tuple[ImageSymbol, ...] = ()
    """``SHT_DYNSYM``, or the dynamic symbols ``PT_DYNAMIC`` names when no
    section table survives."""

    relocations: tuple[Relocation, ...] = ()
    """A relocatable object's relocations. A linked image's have been consumed
    by the linker, so none are carried for it."""

    needed_libraries: tuple[str, ...] = ()
    """ELF ``DT_NEEDED``; PE every DLL its import, delay-load and bound import tables name."""

    imports: tuple[Import, ...] = ()
    exports: tuple[Export, ...] = ()
    image_base: int | None = None
    pe_magic: int | None = None
    """PE optional-header magic: 0x10B PE32, 0x20B PE32+."""

    data_directories: tuple[tuple[int, int], ...] = ()
    """PE ``(rva, size)`` per data directory, in index order."""

    reader: str = "native"
    """Which reader produced this: ``lief`` or ``native``."""

    fallback_reason: str | None = None
    """Set when the primary reader failed and ``native`` read the file instead."""

    notes: tuple[str, ...] = field(default=())
    """What the reader could not read, stated rather than silently dropped."""

    @property
    def imported_names(self) -> tuple[str, ...]:
        return tuple(i.name for i in self.imports if i.name)

    def address_to_offset(self, address: int, size: int) -> int | None:
        """File offset of `size` bytes at virtual `address`, if the file holds all of them.

        Uses one ELF `PT_LOAD` segment or one PE section, as Go's `debug/buildinfo` does."""
        if self.format is ImageFormat.ELF:
            regions = [
                (s.virtual_address, s.file_offset, s.file_size)
                for s in self.segments
                if s.type == _PT_LOAD
            ]
        else:
            regions = [
                (s.virtual_address, s.file_offset, s.size)
                for s in self.sections
                if s.virtual_address is not None and s.occupies_file
            ]
        for start, file_offset, length in regions:
            if start <= address and address + size <= start + length:
                return file_offset + (address - start)
        return None

    def rva_to_offset(self, rva: int) -> int | None:
        """File offset of a PE RVA, or `None` if no section contains it."""
        if self.image_base is None:
            return None
        for section in self.sections:
            if section.virtual_address is None or section.virtual_size is None:
                continue
            start = section.virtual_address - self.image_base
            extent = section.virtual_size or section.size
            if start <= rva < start + extent:
                return section.file_offset + (rva - start)
        return None


class _BufferMemo:
    """Cache of values computed from the buffers currently being analysed.

    Keyed on buffer identity (hashing large files is too slow), and holds a
    reference to each buffer so an id cannot be reused. Keeps only the last few.
    """

    _BUFFERS = 4

    def __init__(self) -> None:
        self._entries: dict[int, tuple[bytes, dict[Hashable, object]]] = {}

    def get(self, data: bytes, key: Hashable, compute: Callable[[], T]) -> T:
        entry = self._entries.pop(id(data), None)
        if entry is None or entry[0] is not data:
            entry = (data, {})
        self._entries[id(data)] = entry  # most recent last
        while len(self._entries) > self._BUFFERS:
            del self._entries[next(iter(self._entries))]
        values = entry[1]
        if key not in values:
            values[key] = compute()
        return values[key]  # type: ignore[return-value]  # stored by this key's compute


_MEMO = _BufferMemo()


def memoised(data: bytes, key: Hashable, compute: Callable[[], T]) -> T:
    """Run `compute()` once per buffer and `key` (e.g. an archive's member list)."""
    return _MEMO.get(data, key, compute)


def read_image(data: bytes, base: int = 0, size: int | None = None) -> BinaryImage | None:
    """The ELF or PE image at `base` (`size` bytes, or to the end), or `None`. Cached."""
    return memoised(data, ("image", base, size), lambda: _read_uncached(data, base, size))


def has_pe_signature(data: bytes) -> bool:
    """True if there is an MZ header and a `PE\\0\\0` signature at `e_lfanew`.

    Distinguishes "not a PE" from "a PE with bad headers", which `read_image` cannot."""
    if len(data) < 0x40 or not data.startswith(b"MZ"):
        return False
    e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
    return data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"


_ByteOrder = Literal["little", "big"]

# REL relocation types whose relocated field is a plain 32-bit word holding the
# implicit addend, per machine (`e_machine`), from each processor supplement:
# the Intel386 psABI's word32 types; "ELF for the Arm Architecture" static data
# relocations; the MIPS psABI's 32-bit data relocations. Any other REL type
# encodes its addend inside an instruction, and is left unread.
_WORD32_IMPLICIT_ADDENDS: dict[int, frozenset[int]] = {
    3: frozenset({1, 2, 3, 4, 9, 10}),  # EM_386: R_386_32 PC32 GOT32 PLT32 GOTOFF GOTPC
    40: frozenset({2, 3}),  # EM_ARM: R_ARM_ABS32, R_ARM_REL32
    8: frozenset({2, 3}),  # EM_MIPS: R_MIPS_32, R_MIPS_REL32
}


def _with_implicit_addends(image: BinaryImage, data: bytes) -> BinaryImage:
    """Fill each REL relocation's addend from the location it modifies (gABI)."""
    if not any(r.addend is None for r in image.relocations):
        return image
    types = _WORD32_IMPLICIT_ADDENDS.get(image.machine, frozenset())
    order: _ByteOrder = "little" if image.little_endian else "big"
    resolved = []
    for relocation in image.relocations:
        if relocation.addend is None and relocation.type in types:
            section = (
                image.sections[relocation.section_index]
                if relocation.section_index < len(image.sections)
                else None
            )
            if (
                section is not None
                and section.occupies_file
                and not section.compressed
                and relocation.offset + 4 <= section.size
            ):
                at = section.file_offset + relocation.offset
                field_bytes = data[at : at + 4]
                if len(field_bytes) == 4:
                    addend = int.from_bytes(field_bytes, order, signed=True)
                    relocation = replace(relocation, addend=addend)
        resolved.append(relocation)
    return replace(image, relocations=tuple(resolved))


@dataclass(frozen=True)
class _ElfIdentity:
    is64: bool
    little_endian: bool
    machine: int
    has_section_table: bool


def _elf_identity(data: bytes, base: int, end: int) -> _ElfIdentity | None:
    """ELF identity from the header, or `None` if not ELF or too short.

    `EI_CLASS` (byte 4) and `EI_DATA` (byte 5) set word size and byte order;
    `e_machine` is at 18; non-zero `e_shoff` (40 in ELF64, 32 in ELF32) means a
    section table exists."""
    if end - base < 20 or data[base + 4] not in (1, 2) or data[base + 5] not in (1, 2):
        return None
    is64 = data[base + 4] == 2
    if end - base < (64 if is64 else 52):
        return None
    little = data[base + 5] == 1
    order: _ByteOrder = "little" if little else "big"
    machine = int.from_bytes(data[base + 18 : base + 20], order)
    shoff = data[base + 40 : base + 48] if is64 else data[base + 32 : base + 36]
    return _ElfIdentity(
        is64=is64,
        little_endian=little,
        machine=machine,
        has_section_table=int.from_bytes(shoff, order) != 0,
    )


def _contradiction(identity: _ElfIdentity | None, image: BinaryImage) -> str | None:
    """Why LIEF's reading of an ELF cannot be used, or `None` if it can.

    LIEF takes byte order from the architecture, not `EI_DATA`, and does not
    support extended section numbering (`e_shnum == 0`). The header wins."""
    if identity is None:
        return None
    declared = (identity.is64, identity.little_endian, identity.machine)
    read = (image.is64, image.little_endian, image.machine)
    if read != declared:
        return f"lief read class/byte order/machine {read}, the ELF header declares {declared}"
    if identity.has_section_table and not image.sections:
        return "lief read no sections; the ELF header declares a section table"
    return None


def _read_uncached(data: bytes, base: int, size: int | None) -> BinaryImage | None:
    """Read with LIEF, falling back to our own reader if LIEF fails or contradicts the header.

    The reason is recorded on the image. On 23 damaged ELFs LIEF rejected, our
    reader recovered 99.7% of names (dossier 0016)."""
    end = len(data) if size is None else min(len(data), base + size)
    head = data[base : base + 4]
    identity = None
    if head == b"\x7fELF":
        identity = _elf_identity(data, base, end)
        if identity is None:
            return None
    elif head[:2] != b"MZ":
        return None
    from cbom_binary_scanner._internal.native.image_native import read_native

    reason: str | None
    try:
        from cbom_binary_scanner._internal.native.image_lief import LiefUnreadable, read_lief
    except ImportError:
        reason = "lief is not installed"
    else:
        try:
            image = read_lief(data, base, end)
        except LiefUnreadable as exc:
            reason = f"lief: {exc}"
        else:
            reason = _contradiction(identity, image)
            if reason is None:
                return _with_implicit_addends(image, data)
    native = read_native(data, base, size)
    if native is None:
        return None
    return _with_implicit_addends(replace(native, fallback_reason=reason), data)
