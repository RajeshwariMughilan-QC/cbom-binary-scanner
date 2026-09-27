"""Phase L2 — offset to function name, from the symbol table.

Phase L1 (`placement.py`) answers *which section, which archive member*. This
answers *which function*, which is what `Location.function` wants and what
CycloneDX's `evidence.occurrences[].symbol` is for.

**No disassembler needed, and it covers most of what matters.** Measured on
`corpus/build/openssl/gcc-O2/libcrypto.a`:

| Section | Bytes | Covered by a sized symbol |
|---|--:|--:|
| `.text` | 3,549,899 | **97.2%** |
| `.rodata*` | 475,136 | **41.9%** |

So code is essentially solved here, and constants are not — under half of
`.rodata` sits inside a symbol at all, because the compiler emits anonymous
pools (`.rodata.cst16`, string literals, jump tables) with no symbol of their
own. That gap is Phase L3's job: a relocation says which *code* references a
datum, which is the question a reader actually has about a constant.

**Two address frames, and conflating them silently misattributes.** In a
relocatable object (`ET_REL` — every member of a `.a`) a defined symbol's
`st_value` is an offset from the start of its own section. In a linked
executable or shared object it is a virtual address. The same integer means
different things, so the frame is decided by the object's `e_type` rather than
guessed from the magnitude.

**Nearest-preceding-symbol is deliberately not implemented.** It is the usual
shortcut and it manufactures confident wrong answers: an anonymous constant
pool following `AES_encrypt` would be attributed to `AES_encrypt` whether or
not that function has anything to do with it. Only genuine containment counts;
everything else returns `None` and waits for L3.
"""

from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass

from cbom_binary_scanner._internal.native.ar_archive import is_archive
from cbom_binary_scanner._internal.native.placement import (
    _archive_member_at,
    _sections_elf,
)

_ELF_MAGIC = b"\x7fELF"
_SHT_SYMTAB = 2
_ET_REL = 1

_STT_OBJECT = 1
_STT_FUNC = 2

_SYM64_SIZE = 24
_SYM32_SIZE = 16
_SHN_UNDEF = 0
_SHN_ABS = 0xFFF1
_SHN_COMMON = 0xFFF2


@dataclass(frozen=True)
class Symbol:
    name: str
    section_index: int
    value: int
    """Section-relative in a relocatable object; a virtual address otherwise."""

    size: int
    is_function: bool


def _elf_header(data: bytes, base: int) -> tuple[bool, str, int, int, int, int] | None:
    """(is64, endian, e_type, shoff, shentsize, shnum), or None."""
    if len(data) < base + 64 or data[base : base + 4] != _ELF_MAGIC:
        return None
    if data[base + 4] not in (1, 2) or data[base + 5] not in (1, 2):
        return None
    is64 = data[base + 4] == 2
    endian = "<" if data[base + 5] == 1 else ">"
    try:
        e_type = struct.unpack_from(f"{endian}H", data, base + 16)[0]
        if is64:
            shoff = struct.unpack_from(f"{endian}Q", data, base + 40)[0]
            shentsize, shnum = struct.unpack_from(f"{endian}HH", data, base + 58)
        else:
            shoff = struct.unpack_from(f"{endian}I", data, base + 32)[0]
            shentsize, shnum = struct.unpack_from(f"{endian}HH", data, base + 46)
    except struct.error:
        return None
    if not shoff or not shnum:
        return None
    return is64, endian, e_type, shoff, shentsize, shnum


def symbols_of(data: bytes, base: int = 0) -> tuple[Symbol, ...]:
    """Every defined `OBJECT`/`FUNC` symbol of the ELF at ``base``.

    Undefined, absolute and common symbols are skipped: none of them names a
    location *in this object*, which is the only question here.
    """
    header = _elf_header(data, base)
    if header is None:
        return ()
    is64, endian, _e_type, shoff, shentsize, shnum = header

    out: list[Symbol] = []
    for index in range(shnum):
        entry = base + shoff + index * shentsize
        if entry + shentsize > len(data):
            break
        try:
            sh_type = struct.unpack_from(f"{endian}I", data, entry + 4)[0]
            if sh_type != _SHT_SYMTAB:
                continue
            if is64:
                sh_offset, sh_size = struct.unpack_from(f"{endian}QQ", data, entry + 24)
                sh_link = struct.unpack_from(f"{endian}I", data, entry + 40)[0]
            else:
                sh_offset, sh_size = struct.unpack_from(f"{endian}II", data, entry + 16)
                sh_link = struct.unpack_from(f"{endian}I", data, entry + 24)[0]
            link_entry = base + shoff + sh_link * shentsize
            if is64:
                str_off, str_size = struct.unpack_from(f"{endian}QQ", data, link_entry + 24)
            else:
                str_off, str_size = struct.unpack_from(f"{endian}II", data, link_entry + 16)
        except struct.error:
            continue
        strings = data[base + str_off : base + str_off + str_size]
        size = _SYM64_SIZE if is64 else _SYM32_SIZE
        for position in range(base + sh_offset, min(base + sh_offset + sh_size, len(data)), size):
            symbol = _read_symbol(data, position, strings, is64=is64, endian=endian)
            if symbol is not None:
                out.append(symbol)
    return tuple(out)


def _read_symbol(
    data: bytes, position: int, strings: bytes, *, is64: bool, endian: str
) -> Symbol | None:
    # ELF32 and ELF64 order these fields differently; reading one layout for
    # both silently yields plausible nonsense.
    try:
        if is64:
            st_name, st_info, _other, st_shndx = struct.unpack_from(f"{endian}IBBH", data, position)
            st_value, st_size = struct.unpack_from(f"{endian}QQ", data, position + 8)
        else:
            st_name, st_value, st_size = struct.unpack_from(f"{endian}III", data, position)
            st_info, _other, st_shndx = struct.unpack_from(f"{endian}BBH", data, position + 12)
    except struct.error:
        return None
    if st_shndx in (_SHN_UNDEF, _SHN_ABS, _SHN_COMMON) or st_shndx >= _SHN_ABS:
        return None
    kind = st_info & 0xF
    if kind not in (_STT_OBJECT, _STT_FUNC):
        return None
    end = strings.find(b"\x00", st_name)
    name = strings[st_name : end if end >= 0 else len(strings)].decode("utf-8", "replace")
    if not name:
        return None
    return Symbol(
        name=name,
        section_index=st_shndx,
        value=st_value,
        size=st_size,
        is_function=kind == _STT_FUNC,
    )


def _containing(candidates: list[Symbol], position: int) -> Symbol | None:
    """The symbol whose extent contains ``position``.

    Containment only. A zero-sized symbol matches its own start and nothing
    else — the compiler emits those for aliases and assembly labels, and
    stretching one to the next symbol would invent an extent it never declared.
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
    """The symbol containing byte ``offset``, or ``None``.

    Handles a bare ELF and an `ar` archive alike; for an archive the lookup
    happens inside the member the offset falls in, which is the frame that
    member's own `st_value`s are expressed in.
    """
    if offset < 0 or offset >= len(data):
        return None

    base = 0
    if is_archive(data):
        found = _archive_member_at(data, offset)
        if found is None:
            return None
        base = found[1]
    elif not data.startswith(_ELF_MAGIC):
        return None

    header = _elf_header(data, base)
    if header is None:
        return None
    _is64, _endian, e_type, _shoff, _shentsize, _shnum = header
    sections, _relocatable = _sections_elf(data, base)
    if not sections:
        return None

    section_index = None
    section_relative = 0
    for index, section in enumerate(sections):
        if not section.occupies_file or not section.size:
            continue
        if section.file_offset <= offset < section.file_offset + section.size:
            section_index = index
            section_relative = offset - section.file_offset
            break
    if section_index is None:
        return None

    candidates = [s for s in symbols_of(data, base) if s.section_index == section_index]
    if not candidates:
        return None
    candidates.sort(key=lambda s: s.value)

    if e_type == _ET_REL:
        # Relocatable: st_value is already section-relative.
        return _containing(candidates, section_relative)

    section = sections[section_index]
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
    """Every symbol in an artifact, resolved once.

    `resolve_symbol` re-walks the symbol table on each call, which is fine for
    one lookup and quadratic for twenty thousand — `libcrypto.a` alone yields
    2,187 findings across 1,400 archive members. Building the index once per
    artifact turns the whole pass linear.
    """

    __slots__ = ("_members", "_starts")

    def __init__(self, members: list[_Member]) -> None:
        self._members = members
        self._starts = [m.start for m in members]

    def at(self, offset: int) -> Symbol | None:
        """The symbol containing ``offset``, or ``None`` — same containment-only
        rule as :func:`resolve_symbol`, no nearest-preceding guessing."""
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


def _index_member(data: bytes, base: int, name: str | None) -> _Member | None:
    header = _elf_header(data, base)
    if header is None:
        return None
    sections, _ = _sections_elf(data, base)
    if not sections:
        return None
    by_section: dict[int, list[Symbol]] = {}
    for symbol in symbols_of(data, base):
        by_section.setdefault(symbol.section_index, []).append(symbol)
    for group in by_section.values():
        group.sort(key=lambda s: s.value)
    return _Member(
        start=base,
        name=name,
        relocatable=header[2] == _ET_REL,
        sections=tuple(
            (s.file_offset, s.size if s.occupies_file else 0, s.virtual_address) for s in sections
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
    """Index the Mach-O at ``data``, or ``None`` if LIEF is unavailable.

    LIEF is the `macho` extra and may not be installed; this never imports it
    at module scope, matching `macho.py`, so importing this module never fails
    on a minimal install.
    """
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
    """Index an artifact once, for repeated lookups.

    ELF (bare or inside an `ar` archive) is read natively; Mach-O goes through
    LIEF, which is the optional `macho` extra and simply yields no names when
    absent. PE is not read here yet, so a PE artifact gets no names from L2 and
    waits for another route.
    """
    members: list[_Member] = []
    if is_archive(data):
        cursor = len(b"!<arch>\n")
        while cursor + 60 <= len(data):
            header = data[cursor : cursor + 60]
            try:
                size = int(header[48:58].decode("ascii", "replace").strip() or "0")
            except ValueError:
                break
            body = cursor + 60
            name = header[:16].decode("ascii", "replace").strip().rstrip("/")
            member = _index_member(data, body, name)
            if member is not None:
                members.append(member)
            cursor = body + size + (size % 2)
    elif data.startswith(_ELF_MAGIC):
        member = _index_member(data, 0, None)
        if member is not None:
            members.append(member)
    elif is_macho(data):
        macho = _macho_member(data)
        if macho is not None:
            members.append(macho)
    return SymbolIndex(members)
