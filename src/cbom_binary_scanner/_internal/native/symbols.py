"""Phase L2: byte offset -> function name, from the symbol table.

Fills `Location.function` and CycloneDX `occurrences[].symbol`.
On `openssl/gcc-O2/libcrypto.a`, sized symbols cover 97.2% of `.text` but
only 41.9% of `.rodata` (anonymous pools). Constants are handled by L3 (`xrefs.py`).

- In `ET_REL` objects `st_value` is a section offset; in linked files it is
  a virtual address. `e_type` decides which.
- Only containment counts. "Nearest preceding symbol" is not used: it
  would assign anonymous pools to unrelated functions.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass

from cbom_binary_scanner._internal.native.ar_archive import archive_members, is_archive, member_at
from cbom_binary_scanner._internal.native.binary_image import (
    BinaryImage,
    ImageFormat,
    ImageKind,
    SymbolKind,
    read_image,
)


@dataclass(frozen=True)
class Symbol:
    name: str
    section_index: int
    value: int
    """Section-relative in a relocatable object; a virtual address otherwise."""

    size: int
    is_function: bool


def symbols_of(data: bytes, base: int = 0, size: int | None = None) -> tuple[Symbol, ...]:
    """Every defined `OBJECT`/`FUNC` symbol of the ELF at `base`."""
    image = read_image(data, base, size)
    return () if image is None else _located_symbols(image)


def _located_symbols(image: BinaryImage) -> tuple[Symbol, ...]:
    if image.format is not ImageFormat.ELF:
        return ()
    return tuple(
        Symbol(
            name=s.name,
            section_index=s.section_index,
            value=s.value,
            size=s.size,
            is_function=s.kind is SymbolKind.FUNC,
        )
        for s in image.symtab
        if s.name and s.is_defined_here and s.kind in (SymbolKind.OBJECT, SymbolKind.FUNC)
    )


def _containing(candidates: list[Symbol], position: int) -> Symbol | None:
    """The symbol whose extent contains `position`.

    A zero-sized symbol matches only its own start.
    """
    starts = [symbol.value for symbol in candidates]
    index = bisect.bisect_right(starts, position) - 1
    if index < 0:
        return None
    # Several symbols can share a start address (aliases, weak definitions).
    # Rewind to the first of them so the answer is stable rather than
    # dependent on symbol-table order.
    start = starts[index]
    while index > 0 and starts[index - 1] == start:
        index -= 1
    symbol = candidates[index]
    if symbol.size and symbol.value <= position < symbol.value + symbol.size:
        return symbol
    if symbol.size == 0 and symbol.value == position:
        return symbol
    return None


def resolve_symbol(data: bytes, offset: int) -> Symbol | None:
    """The symbol containing `offset`, or `None`. Works for ELF and `ar` archives (per member)."""
    if offset < 0 or offset >= len(data):
        return None

    if is_archive(data):
        member = member_at(data, offset)
        image = None if member is None else read_image(data, member.start, member.size)
    else:
        image = read_image(data)
    if image is None or image.format is not ImageFormat.ELF or not image.sections:
        return None

    section_index = None
    section_relative = 0
    for index, section in enumerate(image.sections):
        if not section.occupies_file or not section.size:
            continue
        if section.file_offset <= offset < section.file_offset + section.size:
            section_index = index
            section_relative = offset - section.file_offset
            break
    if section_index is None:
        return None

    candidates = [s for s in _located_symbols(image) if s.section_index == section_index]
    if not candidates:
        return None
    candidates.sort(key=lambda s: s.value)

    if image.kind is ImageKind.RELOCATABLE:
        # Relocatable: st_value is already section-relative.
        return _containing(candidates, section_relative)

    section = image.sections[section_index]
    if section.virtual_address is None:
        return None
    return _containing(candidates, section.virtual_address + section_relative)


@dataclass(frozen=True)
class _Member:
    start: int
    name: str | None
    relocatable: bool
    sections: tuple[tuple[int, int, int | None], ...]
    """(file_offset, size, virtual_address) per section, indexed by shndx."""

    by_section: dict[int, list[Symbol]]


class SymbolIndex:
    """Every symbol in an artifact, indexed once.

    `resolve_symbol` re-walks the table per call; `libcrypto.a` has 2,187
    findings over 1,400 members, so an index keeps the pass linear.
    """

    __slots__ = ("_members", "_starts")

    def __init__(self, members: list[_Member]) -> None:
        self._members = members
        self._starts = [m.start for m in members]

    def at(self, offset: int) -> Symbol | None:
        """The symbol containing `offset`, or `None` (containment only)."""
        if not self._members:
            return None
        index = bisect.bisect_right(self._starts, offset) - 1
        if index < 0:
            return None
        member = self._members[index]
        for shndx, (file_offset, size, virtual_address) in enumerate(member.sections):
            if not size or not (file_offset <= offset < file_offset + size):
                continue
            candidates = member.by_section.get(shndx)
            if not candidates:
                return None
            relative = offset - file_offset
            if member.relocatable:
                return _containing(candidates, relative)
            if virtual_address is None:
                return None
            return _containing(candidates, virtual_address + relative)
        return None


def _index_member(image: BinaryImage | None, name: str | None) -> _Member | None:
    if image is None or image.format is not ImageFormat.ELF or not image.sections:
        return None
    by_section: dict[int, list[Symbol]] = {}
    for symbol in _located_symbols(image):
        by_section.setdefault(symbol.section_index, []).append(symbol)
    for group in by_section.values():
        group.sort(key=lambda s: s.value)
    return _Member(
        start=image.base,
        name=name,
        relocatable=image.kind is ImageKind.RELOCATABLE,
        sections=tuple(
            (s.file_offset, s.size if s.occupies_file else 0, s.virtual_address)
            for s in image.sections
        ),
        by_section=by_section,
    )


# --- Mach-O ---------------------------------------------------------------
#
# A different format problem, and the difference matters. An ELF symbol
# carries `st_size`, so containment is exact. Mach-O's `nlist` has **no size
# field at all**, so the ELF approach cannot be ported: bounding a symbol by
# the next one is nearest-preceding under another name, and this module
# refuses that everywhere else.
#
# `LC_FUNCTION_STARTS` resolves it for code. The linker emits the exact start
# address of every function precisely so a debugger can recover boundaries
# without guessing, so a function's extent really is [start, next_start) --
# derived from the file, not inferred from layout.
#
# Data symbols have no equivalent. There is no `LC_DATA_STARTS`, so a Mach-O
# data symbol matches its own address and nothing more. That is a narrower
# claim than the ELF path makes, and it is the honest one.


def _macho_member(data: bytes) -> _Member | None:
    """Index the Mach-O at `data`, or `None` if LIEF is unavailable (imported lazily)."""
    try:
        import lief
    except ImportError:  # pragma: no cover - exercised by the minimal-deps job
        return None

    lief.logging.disable()  # LIEF logs per failed parse attempt by default
    try:
        fat = lief.MachO.parse(data)
    except Exception:
        return None
    if fat is None:
        return None
    binary = fat.at(0) if fat.size else None
    if binary is None:
        return None

    sections: list[tuple[int, int, int | None]] = []
    section_of_address: list[tuple[int, int, int]] = []  # (start, end, index)
    for index, section in enumerate(binary.sections):
        start = int(section.virtual_address)
        size = int(section.size)
        sections.append((int(section.offset), size, start))
        section_of_address.append((start, start + size, index))

    starts = sorted(int(x) for x in getattr(binary.function_starts, "functions", ()) or ())

    by_section: dict[int, list[Symbol]] = {}
    for symbol in binary.symbols:
        if str(getattr(symbol, "type", "")).rsplit(".", 1)[-1] != "SECTION":
            continue  # undefined/imported: names a dependency, not a location here
        address = int(symbol.value)
        holder = next((i for start, end, i in section_of_address if start <= address < end), None)
        if holder is None:
            continue
        # A symbol sitting on a function start gets that function's extent.
        # Everything else gets zero, which `_containing` reads as "this exact
        # address only".
        size = 0
        if address in starts:
            position = starts.index(address)
            following = starts[position + 1] if position + 1 < len(starts) else None
            section_end = section_of_address[holder][1]
            size = (min(following, section_end) if following else section_end) - address
        by_section.setdefault(holder, []).append(
            Symbol(
                name=str(symbol.name),
                section_index=holder,
                value=address,
                size=max(size, 0),
                is_function=address in starts,
            )
        )
    for group in by_section.values():
        group.sort(key=lambda item: item.value)
    if not by_section:
        return None

    return _Member(
        start=0,
        name=None,
        relocatable=False,  # a dylib is linked; values are addresses
        sections=tuple(sections),
        by_section=by_section,
    )


def is_macho(data: bytes) -> bool:
    """Thin or fat Mach-O, either endianness."""
    return len(data) >= 4 and data[:4] in (
        b"\xcf\xfa\xed\xfe",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xfe\xed\xfa\xce",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
    )


def build_symbol_index(data: bytes) -> SymbolIndex:
    """Index an artifact once for repeated lookups.

    ELF (bare or in `ar`) is read natively; Mach-O via LIEF (no names if missing).
    PE is not supported yet.
    """
    members: list[_Member] = []
    if is_archive(data):
        for archived in archive_members(data):
            if archived.is_special:
                continue
            member = _index_member(read_image(data, archived.start, archived.size), archived.name)
            if member is not None:
                members.append(member)
    elif (bare := _index_member(read_image(data), None)) is not None:
        members.append(bare)
    elif is_macho(data):
        macho = _macho_member(data)
        if macho is not None:
            members.append(macho)
    return SymbolIndex(members)
