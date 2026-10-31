"""Read ELF/PE with LIEF into `binary_image.BinaryImage` (dossier 0016).

LIEF (Apache-2.0, `vendor/lief-licence`) is the primary reader. Only this file
sees LIEF types. The model's conventions win: file section indexes and symbol
order, absolute buffer offsets, no virtual address for non-loaded sections.

LIEF errors or empty results raise `LiefUnreadable` with LIEF's reason, so
the caller can fall back and record why.
"""

from __future__ import annotations

import warnings
from collections.abc import Iterable

import lief

from cbom_binary_scanner._internal.native.binary_image import (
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

_SHT_SYMTAB, _SHT_NOBITS, _SHT_DYNSYM = 2, 8, 11
_SHF_WRITE, _SHF_ALLOC, _SHF_EXECINSTR, _SHF_COMPRESSED = 0x1, 0x2, 0x4, 0x800
_IMAGE_FILE_DLL = 0x2000
_IMAGE_SCN_MEM_EXECUTE = 0x20000000
_IMAGE_SCN_MEM_WRITE = 0x80000000
_PE32_PLUS_MAGIC = 0x20B
_DELAY_ATTRIBUTE_RVA = 0x1  # delayimp.h dlattrRva

_ELF_KINDS = {
    lief.ELF.Header.FILE_TYPE.REL: ImageKind.RELOCATABLE,
    lief.ELF.Header.FILE_TYPE.EXEC: ImageKind.EXECUTABLE,
    lief.ELF.Header.FILE_TYPE.DYN: ImageKind.SHARED,
}

lief.logging.disable()  # LIEF logs per failed parse attempt by default


class LiefUnreadable(Exception):
    """LIEF could not read the image; the message says why."""


def _text(name: str | bytes) -> str:
    """A name as `str`; non-UTF-8 `bytes` from LIEF are decoded with replacement."""
    return name if isinstance(name, str) else name.decode("utf-8", "replace")


def read_lief(data: bytes, base: int, end: int) -> BinaryImage:
    """The ELF or PE image at ``data[base:end]``, read by LIEF."""
    blob = data[base:end] if base or end != len(data) else data
    # LIEF warns when a header field holds a value its enums do not name
    # ("512 is not a valid FILE_TYPE"). The model keeps the raw value, and
    # `binary_image` checks the header itself, so the warning is noise.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        try:
            if blob[:4] == b"\x7fELF":
                elf = lief.ELF.parse(blob)
                if elf is None:
                    raise LiefUnreadable("lief.ELF.parse returned nothing")
                return _elf(elf, base)
            pe = lief.PE.parse(blob)
            if pe is None:
                raise LiefUnreadable("lief.PE.parse returned nothing")
            return _pe(pe, base)
        except LiefUnreadable:
            raise
        except Exception as exc:  # LIEF signals malformed input in many ways
            raise LiefUnreadable(f"{type(exc).__name__}: {exc}") from exc


# --------------------------------------------------------------------- ELF


def _elf(elf: lief.ELF.Binary, base: int) -> BinaryImage:
    header = elf.header
    is64 = header.identity_class == lief.ELF.Header.CLASS.ELF64
    kind = _ELF_KINDS.get(header.file_type, ImageKind.OTHER)
    relocatable = kind is ImageKind.RELOCATABLE

    raw_sections = list(elf.sections)
    names_of = {s.link for s in raw_sections if int(s.type) in (_SHT_SYMTAB, _SHT_DYNSYM)}
    sections = tuple(
        Section(
            name=_text(s.name),
            file_offset=base + s.offset,
            size=s.size,
            virtual_address=None if relocatable or not s.flags & _SHF_ALLOC else s.virtual_address,
            executable=bool(s.flags & _SHF_EXECINSTR),
            writable=bool(s.flags & _SHF_WRITE),
            occupies_file=int(s.type) != _SHT_NOBITS,
            loaded=bool(s.flags & _SHF_ALLOC),
            holds_symbol_names=index in names_of,
            compressed=bool(s.flags & _SHF_COMPRESSED),
        )
        for index, s in enumerate(raw_sections)
    )

    relocations: tuple[Relocation, ...] = ()
    if relocatable:
        # A relocation names its target section as an object; the model wants
        # the section-table index the file's `sh_info` holds.
        index_of = {(_text(s.name), s.offset, s.size): i for i, s in enumerate(raw_sections)}
        type_mask = 0xFFFFFFFF if is64 else 0xFF  # ELF64_R_TYPE / ELF32_R_TYPE
        relocations = tuple(
            Relocation(
                section_index=(
                    0
                    if (target := r.section) is None
                    else index_of.get((_text(target.name), target.offset, target.size), 0)
                ),
                offset=r.address,
                symbol_index=r.info,
                type=r.r_info(header.identity_class) & type_mask,
                # REL: implicit, read from the relocated field by binary_image.
                addend=None if r.is_rel else r.addend,
            )
            for r in elf.object_relocations
        )

    dynsym = _elf_symbols(elf.dynamic_symbols)
    return BinaryImage(
        format=ImageFormat.ELF,
        base=base,
        is64=is64,
        little_endian=header.identity_data == lief.ELF.Header.ELF_DATA.LSB,
        machine=int(header.machine_type),
        kind=kind,
        sections=sections,
        segments=tuple(
            Segment(
                type=int(g.type) & 0xFFFFFFFF,
                file_offset=base + g.file_offset,
                file_size=g.physical_size,
                virtual_address=g.virtual_address,
                memory_size=g.virtual_size,
            )
            for g in elf.segments
        ),
        symtab=_elf_symbols(elf.symtab_symbols),
        dynsym=dynsym,
        relocations=relocations,
        needed_libraries=tuple(_text(lib) for lib in elf.libraries),
        imports=tuple(Import(name=s.name) for s in dynsym if s.name and s.section_index == 0),
        reader="lief",
    )


def _elf_symbols(symbols: Iterable[lief.ELF.Symbol]) -> tuple[ImageSymbol, ...]:
    return tuple(
        ImageSymbol(
            name=_text(s.name),
            value=s.value,
            size=s.size,
            kind=SymbolKind.of(int(s.type)),
            section_index=s.shndx,
        )
        for s in symbols
    )


# ---------------------------------------------------------------------- PE


def _pe(pe: lief.PE.Binary, base: int) -> BinaryImage:
    optional = pe.optional_header
    image_base = optional.imagebase
    magic = int(optional.magic)
    sections = tuple(
        Section(
            name=_text(s.name),
            file_offset=base + s.pointerto_raw_data,
            size=s.sizeof_raw_data or s.virtual_size,
            virtual_address=image_base + s.virtual_address,
            executable=bool(s.characteristics & _IMAGE_SCN_MEM_EXECUTE),
            writable=bool(s.characteristics & _IMAGE_SCN_MEM_WRITE),
            occupies_file=s.pointerto_raw_data != 0 and s.sizeof_raw_data != 0,
            virtual_size=s.virtual_size,
        )
        for s in pe.sections
    )

    libraries: list[str] = []
    imports: list[Import] = []
    for library in pe.imports:
        libraries.append(_text(library.name))
        imports.extend(_imported(_text(library.name), library.entries, delayed=False))
    for delayed in pe.delay_imports:
        if not delayed.attribute & _DELAY_ATTRIBUTE_RVA:
            # A descriptor without delayimp.h's dlattrRva bit holds virtual
            # addresses (Visual C++ 6). LIEF reads them as RVAs and returns an
            # unnamed DLL with no imports (measured on a PE32 built to that
            # layout), so the own reader, which handles both forms, reads it.
            raise LiefUnreadable("a delay-load descriptor holds virtual addresses, not RVAs")
        libraries.append(_text(delayed.name))
        imports.extend(_imported(_text(delayed.name), delayed.entries, delayed=True))

    exports: tuple[Export, ...] = ()
    table = pe.get_export() if pe.has_exports else None
    if table is not None:
        # The model holds the Name Pointer Table's exports. For a forwarded
        # export with no name there, LIEF puts the forwarder string in `name`
        # and leaves `is_forwarded` unset (measured: msIso.dll, NumberOfNames 0,
        # two exports "named" msiso.#215), so those entries are not names.
        exports = tuple(
            Export(
                name=_text(e.name), forwarder=str(e.forward_information) if e.is_forwarded else None
            )
            for e in table.entries
            if e.name and not (e.is_extern and not e.is_forwarded)
        )
    return BinaryImage(
        format=ImageFormat.PE,
        base=base,
        is64=magic == _PE32_PLUS_MAGIC,
        little_endian=True,
        machine=int(pe.header.machine),
        kind=(
            ImageKind.SHARED
            if int(pe.header.characteristics) & _IMAGE_FILE_DLL
            else ImageKind.EXECUTABLE
        ),
        sections=sections,
        imports=tuple(imports),
        needed_libraries=tuple(dict.fromkeys(libraries)),
        exports=exports,
        image_base=image_base,
        pe_magic=magic,
        data_directories=tuple((d.rva, d.size) for d in pe.data_directories),
        reader="lief",
    )


def _imported(
    library: str,
    entries: Iterable[lief.PE.ImportEntry | lief.PE.DelayImportEntry],
    *,
    delayed: bool,
) -> list[Import]:
    out = []
    for entry in entries:
        if entry.is_ordinal:
            out.append(Import(name=None, library=library, ordinal=entry.ordinal, delayed=delayed))
        elif entry.name:
            out.append(Import(name=_text(entry.name), library=library, delayed=delayed))
    return out
