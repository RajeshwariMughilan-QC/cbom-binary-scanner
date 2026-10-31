"""Phase L3: which functions use a constant, from relocations.

L2 names the symbol at an offset; for a table like `DES_SPtrans` that is not
the user. Relocations record every reference from code to data, so this
inverts them:

    DES_SPtrans  <-  DES_encrypt1, DES_encrypt2, DES_ede3_cbc_encrypt

- Global data is referenced by symbol; file-local `static` data by section +
  addend. Handling the second lifts named users ~100x on `libcrypto.a`.
  The addend is resolved by containment (as in `symbols.py`); anonymous
  pools resolve to no symbol.
- Unreferenced constants may be dead data; `referenced_symbols` exposes this.
- x86 PC-relative references from code are relative to the next instruction,
  so the addend is offset minus the bytes to the end of the instruction.
  Taken raw, most landed on the wrong table (733 of 13,515 correct). The
  instruction is decoded with Capstone to find its end; without Capstone the
  reference stays unresolved. Data-section PC-relative fields and other
  ABIs' references use the addend directly.
"""

from __future__ import annotations

import bisect
from collections import defaultdict
from dataclasses import dataclass, field
from functools import cache
from typing import Any

from cbom_binary_scanner._internal.native.ar_archive import archive_members, is_archive
from cbom_binary_scanner._internal.native.binary_image import (
    BinaryImage,
    ImageFormat,
    ImageKind,
    SymbolKind,
    read_image,
)
from cbom_binary_scanner._internal.native.symbols import Symbol, _containing, _located_symbols

# e_machine -> PC-relative relocation types: R_X86_64_PC32 and R_X86_64_PLT32
# (x86-64 psABI), R_386_PC32 and R_386_PLT32 (Intel386 psABI).
_EM_386, _EM_X86_64 = 3, 62
_PC_RELATIVE = {_EM_X86_64: frozenset({2, 4}), _EM_386: frozenset({2, 4})}


@cache
def _decoder(machine: int) -> Any | None:
    """Capstone decoder for `machine`, or `None` if Capstone (`disasm` extra) is missing."""
    try:
        import capstone
    except ImportError:
        return None
    mode = capstone.CS_MODE_64 if machine == _EM_X86_64 else capstone.CS_MODE_32
    return capstone.Cs(capstone.CS_ARCH_X86, mode)


class _InstructionEnds:
    """End of the instruction holding a code offset.

    Each function is decoded once, linearly from its symbol (x86 compilers keep
    data out of `.text`)."""

    def __init__(self, data: bytes, image: BinaryImage) -> None:
        self._data = data
        self._image = image
        self._decoded: dict[tuple[int, int], tuple[list[int], list[int]]] = {}

    def end_of(self, section_index: int, function: Symbol, offset: int) -> int | None:
        decoder = _decoder(self._image.machine)
        if decoder is None:
            return None
        key = (section_index, function.value)
        decoded = self._decoded.get(key)
        if decoded is None:
            section = self._image.sections[section_index]
            size = min(function.size, section.size - function.value)
            start = section.file_offset + function.value
            starts, ends = [], []
            for address, length, _mnemonic, _operands in decoder.disasm_lite(
                self._data[start : start + max(size, 0)], function.value
            ):
                starts.append(address)
                ends.append(address + length)
            decoded = self._decoded[key] = (starts, ends)
        starts, ends = decoded
        index = bisect.bisect_right(starts, offset) - 1
        # The 4-byte field must lie wholly inside one decoded instruction.
        if index < 0 or offset + 4 > ends[index]:
            return None
        return ends[index]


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
        """Functions in the same object (the member holding `offset`) that reference `symbol_name`.

        Scoped per member, because the same name can be defined in several objects.
        """
        member = self._member_for(offset)
        if member is None:
            return ()
        return tuple(sorted(member.users.get(symbol_name, ())))

    def is_referenced(self, offset: int, symbol_name: str) -> bool | None:
        """True if anything in the object references `symbol_name`.

        `None` if the object has no relocations (e.g. a linked executable), which
        says nothing either way.
        """
        member = self._member_for(offset)
        if member is None or not member.referenced:
            return None
        return symbol_name in member.referenced


def _index_member(data: bytes, image: BinaryImage | None, name: str | None) -> _MemberXrefs | None:
    # A linked image has already consumed its relocations; what remains
    # describes load-time fixups, not source-level references.
    if (
        image is None
        or image.format is not ImageFormat.ELF
        or image.kind is not ImageKind.RELOCATABLE
    ):
        return None
    if not image.relocations or not image.sections or not image.symtab:
        return None

    # Functions of this object, per section, for resolving the *referencing*
    # address back to a name.
    by_section: dict[int, list[Symbol]] = defaultdict(list)
    for symbol in _located_symbols(image):
        by_section[symbol.section_index].append(symbol)
    for group in by_section.values():
        group.sort(key=lambda s: s.value)

    table = image.symtab
    pc_relative = _PC_RELATIVE.get(image.machine, frozenset())
    ends = _InstructionEnds(data, image)
    member = _MemberXrefs(start=image.base, name=name)
    for relocation in image.relocations:
        if relocation.symbol_index >= len(table):
            continue
        entry = table[relocation.symbol_index]
        caller = _containing(by_section.get(relocation.section_index, []), relocation.offset)

        if entry.kind is SymbolKind.SECTION:
            # A file-local datum: the relocation names the section and an
            # offset into it. Whichever sized symbol contains that offset is
            # the referent — containment, never nearest-preceding. An addend
            # the model could not read leaves it unresolved.
            if relocation.addend is None:
                continue
            offset = relocation.addend
            if relocation.type in pc_relative and _in_code(image, relocation.section_index):
                # Relative to the next instruction: add back the distance from
                # the field to it, or leave the reference unresolved.
                end = (
                    None
                    if caller is None
                    else ends.end_of(relocation.section_index, caller, relocation.offset)
                )
                if end is None:
                    continue
                offset += end - relocation.offset
            target = _containing(by_section.get(entry.section_index, []), offset)
            if target is None:
                continue
            referenced_name = target.name
        elif entry.name:
            referenced_name = entry.name
        else:
            continue

        member.referenced.add(referenced_name)
        if caller is not None and caller.is_function:
            member.users[referenced_name].add(caller.name)
    return member


def _in_code(image: BinaryImage, section_index: int) -> bool:
    return section_index < len(image.sections) and image.sections[section_index].executable


def deferred_xref_index(data: bytes) -> XrefIndex:
    """An index that parses relocations on first use, or never."""
    return XrefIndex(pending=data)


def _index_all(data: bytes) -> list[_MemberXrefs]:
    if is_archive(data):
        indexed = [
            _index_member(data, read_image(data, m.start, m.size), m.name)
            for m in archive_members(data)
            if not m.is_special
        ]
    else:
        indexed = [_index_member(data, read_image(data), None)]
    return [member for member in indexed if member is not None]


def build_xref_index(data: bytes) -> XrefIndex:
    """Build the cross-reference index. Empty without ELF relocations (e.g. linked executables)."""
    return XrefIndex(_index_all(data))
