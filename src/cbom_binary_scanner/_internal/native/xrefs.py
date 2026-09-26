"""Phase L3 — which function *uses* a constant, from relocations.

Phase L2 names the symbol a byte offset sits in. For code that is the whole
answer; for a constant it is not. `DES_SPtrans` is a table, not a caller, and
"this DES S-box is in `.rodata`" still does not say which routine consumes it.
A relocation does, exactly and without disassembly: in a relocatable object
every reference from code to a datum is recorded, with the referencing address
and the referenced symbol.

So this inverts them — symbol → the functions that reference it:

    DES_SPtrans  <-  DES_encrypt1, DES_encrypt2, DES_ede3_cbc_encrypt

**Two relocation shapes, and missing the second one loses almost everything.**
A reference to a *global* datum names the symbol directly. A reference to a
file-local `static` one — which is most constant tables — names the containing
**section plus an addend**, because the local symbol is an implementation
detail the linker need not preserve. Handling only the first shape found
9 named users across `libcrypto.a`; resolving the second lifted that by two
orders of magnitude.

Resolving section+addend is still exact, not a guess: the addend is a precise
offset, and the reference belongs to whichever sized symbol *contains* it. The
containment rule from `symbols.py` applies unchanged, and where no symbol
contains the addend — a genuinely anonymous pool such as `.rodata.cst16` — the
reference is recorded against no symbol rather than against the nearest one.

**A constant nothing references is worth reporting as such.** Static archives
carry a lot of code that never links in, and a table with no relocation
pointing at it is a candidate for dead data — which should not generate a
migration ticket. `referenced_symbols` exposes that distinction.

Relocation *types* are architecture-specific and deliberately not interpreted:
the symbol index and addend live in the same fields for every ELF ABI, and
this only needs to know *that* a reference exists, not how the linker will
encode it. That keeps it architecture-neutral instead of x86-64-only.
"""

from __future__ import annotations

import bisect
import struct
from collections import defaultdict
from dataclasses import dataclass, field

from cbom_binary_scanner._internal.native.ar_archive import is_archive
from cbom_binary_scanner._internal.native.placement import _archive_member_at, _sections_elf
from cbom_binary_scanner._internal.native.symbols import (
    Symbol,
    _elf_header,
    symbols_of,
)

_ELF_MAGIC = b"\x7fELF"
_STT_SECTION = 3
_SHT_RELA = 4
_SHT_REL = 9
_ET_REL = 1

_RELA64_SIZE, _RELA32_SIZE = 24, 12
_REL64_SIZE, _REL32_SIZE = 16, 8


@dataclass
class _MemberXrefs:
    start: int
    name: str | None
    # referenced symbol name -> names of the functions that reference it
    users: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    referenced: set[str] = field(default_factory=set)


class XrefIndex:
    """Symbol cross-references for a whole artifact, built once."""

    __slots__ = ("_by_start", "_pending", "_starts")

    def __init__(
        self, members: list[_MemberXrefs] | None = None, *, pending: bytes | None = None
    ) -> None:
        self._by_start = members
        self._starts: list[int] | None = None if members is None else [m.start for m in members]
        # Deferred construction. Parsing every member's relocations costs about
        # as much as the whole bignum scan (1.0s vs 1.2s on a 10 MiB archive),
        # and it is pure waste when nothing asks: a stripped archive has no
        # symbol table, so no hit ever resolves to a data symbol, so no
        # cross-reference is ever requested. Half the corpus is stripped.
        self._pending = pending

    def _ensure(self) -> None:
        if self._by_start is None:
            data = self._pending
            self._by_start = _index_all(data) if data is not None else []
            self._starts = [m.start for m in self._by_start]
            self._pending = None

    def _member_for(self, offset: int) -> _MemberXrefs | None:
        self._ensure()
        if not self._by_start or self._starts is None:
            return None
        index = bisect.bisect_right(self._starts, offset) - 1
        return self._by_start[index] if index >= 0 else None

    def users_of(self, offset: int, symbol_name: str) -> tuple[str, ...]:
        """Functions in the same object that reference ``symbol_name``.

        Scoped to the member containing ``offset``: the same symbol name can
        be defined in several objects of one archive, and merging their
        reference sets would claim a caller from a different translation unit.
        """
        member = self._member_for(offset)
        if member is None:
            return ()
        return tuple(sorted(member.users.get(symbol_name, ())))

    def is_referenced(self, offset: int, symbol_name: str) -> bool | None:
        """Whether anything in the object references ``symbol_name``.

        ``None`` when the object carries no relocations at all — absence of
        evidence, which must not read as evidence of absence. A linked
        executable has had its relocations consumed, so "unreferenced" there
        would be meaningless.
        """
        member = self._member_for(offset)
        if member is None or not member.referenced:
            return None
        return symbol_name in member.referenced


def _relocations(data: bytes, base: int) -> list[tuple[int, int, int, int]]:
    """(target_section_index, r_offset, symbol_index, addend) per relocation."""
    header = _elf_header(data, base)
    if header is None:
        return []
    is64, endian, e_type, shoff, shentsize, shnum = header
    if e_type != _ET_REL:
        # A linked image has already consumed its relocations; what remains
        # describes load-time fixups, not source-level references.
        return []

    out: list[tuple[int, int, int, int]] = []
    for index in range(shnum):
        entry = base + shoff + index * shentsize
        if entry + shentsize > len(data):
            break
        try:
            sh_type = struct.unpack_from(f"{endian}I", data, entry + 4)[0]
            if sh_type not in (_SHT_RELA, _SHT_REL):
                continue
            if is64:
                sh_offset, sh_size = struct.unpack_from(f"{endian}QQ", data, entry + 24)
                sh_info = struct.unpack_from(f"{endian}I", data, entry + 44)[0]
            else:
                sh_offset, sh_size = struct.unpack_from(f"{endian}II", data, entry + 16)
                sh_info = struct.unpack_from(f"{endian}I", data, entry + 28)[0]
        except struct.error:
            continue

        rela = sh_type == _SHT_RELA
        if is64:
            size = _RELA64_SIZE if rela else _REL64_SIZE
        else:
            size = _RELA32_SIZE if rela else _REL32_SIZE

        for position in range(base + sh_offset, min(base + sh_offset + sh_size, len(data)), size):
            try:
                if is64:
                    r_offset, r_info = struct.unpack_from(f"{endian}QQ", data, position)
                    symbol_index = r_info >> 32
                    addend = struct.unpack_from(f"{endian}q", data, position + 16)[0] if rela else 0
                else:
                    r_offset, r_info = struct.unpack_from(f"{endian}II", data, position)
                    symbol_index = r_info >> 8
                    addend = struct.unpack_from(f"{endian}i", data, position + 8)[0] if rela else 0
            except struct.error:
                break
            out.append((sh_info, r_offset, symbol_index, addend))
    return out


@dataclass(frozen=True)
class _RawSymbol:
    """A symbol-table entry kept at its table position, section symbols and
    all. `symbols_of` filters to defined OBJECT/FUNC, which is right for
    naming a location and wrong here: a relocation's symbol index has to be
    resolvable even when it points at a section symbol, because that is how
    references to file-local data are encoded."""

    name: str
    section_index: int
    value: int
    kind: int


def _raw_symbols(data: bytes, base: int) -> list[_RawSymbol | None]:
    header = _elf_header(data, base)
    if header is None:
        return []
    is64, endian, _e_type, shoff, shentsize, shnum = header
    from cbom_binary_scanner._internal.native.symbols import (
        _SHT_SYMTAB,
        _SYM32_SIZE,
        _SYM64_SIZE,
    )

    for index in range(shnum):
        entry = base + shoff + index * shentsize
        try:
            if struct.unpack_from(f"{endian}I", data, entry + 4)[0] != _SHT_SYMTAB:
                continue
            if is64:
                sh_offset, sh_size = struct.unpack_from(f"{endian}QQ", data, entry + 24)
                sh_link = struct.unpack_from(f"{endian}I", data, entry + 40)[0]
            else:
                sh_offset, sh_size = struct.unpack_from(f"{endian}II", data, entry + 16)
                sh_link = struct.unpack_from(f"{endian}I", data, entry + 24)[0]
            link = base + shoff + sh_link * shentsize
            if is64:
                str_off, str_size = struct.unpack_from(f"{endian}QQ", data, link + 24)
            else:
                str_off, str_size = struct.unpack_from(f"{endian}II", data, link + 16)
        except struct.error:
            continue
        strings = data[base + str_off : base + str_off + str_size]
        size = _SYM64_SIZE if is64 else _SYM32_SIZE
        out: list[_RawSymbol | None] = []
        for position in range(base + sh_offset, min(base + sh_offset + sh_size, len(data)), size):
            try:
                if is64:
                    st_name, st_info, _o, st_shndx = struct.unpack_from(
                        f"{endian}IBBH", data, position
                    )
                    st_value = struct.unpack_from(f"{endian}Q", data, position + 8)[0]
                else:
                    st_name, st_value = struct.unpack_from(f"{endian}II", data, position)
                    st_info, _o, st_shndx = struct.unpack_from(f"{endian}BBH", data, position + 12)
            except struct.error:
                break
            end = strings.find(b"\x00", st_name)
            name = strings[st_name : end if end >= 0 else len(strings)].decode("utf-8", "replace")
            out.append(
                _RawSymbol(name=name, section_index=st_shndx, value=st_value, kind=st_info & 0xF)
            )
        return out
    return []


def _symbol_table(data: bytes, base: int) -> list[Symbol | None]:
    """Symbols indexed by symbol-table position, so a relocation's index can be
    resolved. `symbols_of` filters to defined OBJECT/FUNC, which loses the
    positional correspondence relocations depend on — hence the separate walk
    that keeps holes as ``None``."""
    header = _elf_header(data, base)
    if header is None:
        return []
    is64, endian, _e_type, shoff, shentsize, shnum = header
    from cbom_binary_scanner._internal.native.symbols import (
        _SHT_SYMTAB,
        _SYM32_SIZE,
        _SYM64_SIZE,
        _read_symbol,
    )

    for index in range(shnum):
        entry = base + shoff + index * shentsize
        try:
            if struct.unpack_from(f"{endian}I", data, entry + 4)[0] != _SHT_SYMTAB:
                continue
            if is64:
                sh_offset, sh_size = struct.unpack_from(f"{endian}QQ", data, entry + 24)
                sh_link = struct.unpack_from(f"{endian}I", data, entry + 40)[0]
            else:
                sh_offset, sh_size = struct.unpack_from(f"{endian}II", data, entry + 16)
                sh_link = struct.unpack_from(f"{endian}I", data, entry + 24)[0]
            link = base + shoff + sh_link * shentsize
            if is64:
                str_off, str_size = struct.unpack_from(f"{endian}QQ", data, link + 24)
            else:
                str_off, str_size = struct.unpack_from(f"{endian}II", data, link + 16)
        except struct.error:
            continue
        strings = data[base + str_off : base + str_off + str_size]
        size = _SYM64_SIZE if is64 else _SYM32_SIZE
        return [
            _read_symbol(data, position, strings, is64=is64, endian=endian)
            for position in range(
                base + sh_offset, min(base + sh_offset + sh_size, len(data)), size
            )
        ]
    return []


def _index_member(data: bytes, base: int, name: str | None) -> _MemberXrefs | None:
    relocations = _relocations(data, base)
    if not relocations:
        return None
    sections, _ = _sections_elf(data, base)
    table = _raw_symbols(data, base)
    if not sections or not table:
        return None

    # Functions of this object, per section, for resolving the *referencing*
    # address back to a name.
    by_section: dict[int, list[Symbol]] = defaultdict(list)
    for symbol in symbols_of(data, base):
        by_section[symbol.section_index].append(symbol)
    for group in by_section.values():
        group.sort(key=lambda s: s.value)

    from cbom_binary_scanner._internal.native.symbols import _containing

    member = _MemberXrefs(start=base, name=name)
    for target_section, r_offset, symbol_index, addend in relocations:
        if symbol_index >= len(table):
            continue
        entry = table[symbol_index]
        if entry is None:
            continue

        if entry.kind == _STT_SECTION:
            # A file-local datum: the relocation names the section and an
            # exact offset into it. Whichever sized symbol contains that
            # offset is the referent — containment, never nearest-preceding.
            target = _containing(by_section.get(entry.section_index, []), addend)
            if target is None:
                continue
            referenced_name = target.name
        elif entry.name:
            referenced_name = entry.name
        else:
            continue

        member.referenced.add(referenced_name)
        caller = _containing(by_section.get(target_section, []), r_offset)
        if caller is not None and caller.is_function:
            member.users[referenced_name].add(caller.name)
    return member


def deferred_xref_index(data: bytes) -> XrefIndex:
    """An index that parses relocations on first use, or never."""
    return XrefIndex(pending=data)


def _index_all(data: bytes) -> list[_MemberXrefs]:
    members: list[_MemberXrefs] = []
    if is_archive(data):
        cursor = len(b"!<arch>\n")
        while cursor + 60 <= len(data):
            header = data[cursor : cursor + 60]
            try:
                size = int(header[48:58].decode("ascii", "replace").strip() or "0")
            except ValueError:
                break
            body = cursor + 60
            member_name = header[:16].decode("ascii", "replace").strip().rstrip("/")
            member = _index_member(data, body, member_name)
            if member is not None:
                members.append(member)
            cursor = body + size + (size % 2)
    elif data.startswith(_ELF_MAGIC):
        member = _index_member(data, 0, None)
        if member is not None:
            members.append(member)
    return members


def build_xref_index(data: bytes) -> XrefIndex:
    """Cross-reference an artifact eagerly. Empty for anything without ELF
    relocations, which includes every linked executable."""
    return XrefIndex(_index_all(data))


def _member_base(data: bytes, offset: int) -> int | None:
    if is_archive(data):
        found = _archive_member_at(data, offset)
        return found[1] if found else None
    return 0 if data.startswith(_ELF_MAGIC) else None
