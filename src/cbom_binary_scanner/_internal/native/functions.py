"""Function boundaries in a stripped native binary, as file-offset ranges.

**Why this exists.** The constant tiers match instruction immediates — an AES
round constant, a SHA-256 `K` word — anywhere in the code bytes. One immediate
on its own is weak evidence: `0x5A827999` turns up in unrelated arithmetic. The
way capa and IDA make such matches meaningful is to require several of them
*inside one function*. That needs function boundaries, and a stripped binary
has thrown away the symbol table that would normally supply them.

**Why not disassemble.** Recursive-descent function discovery is a large,
architecture-specific project and is still heuristic. Two metadata sources
survive stripping on every mainstream toolchain because the *runtime* needs
them to unwind the stack for exceptions and backtraces:

- ELF `.eh_frame`: one FDE per function, carrying `pc_begin` and `pc_range`.
  GCC and Clang emit it by default even for C (`-fasynchronous-unwind-tables`
  is on for x86-64 and AArch64), and `strip` never removes it.
- PE32+ `.pdata` (exception directory): one `RUNTIME_FUNCTION` per function
  (or function fragment) with begin/end RVAs. It is mandatory on x64 Windows.

Neither is complete — hand-written assembly may lack CFI, leaf functions on
x64 Windows may lack a `RUNTIME_FUNCTION` — so the result is "the functions
the unwinder knows about", which is the large majority in practice.

**The fallback.** Where neither source applies — a relocatable object inside
a static archive (its FDE `pc_begin` is a relocation target, and a stripped
archive has lost the symbols those relocations name), PE32, or a binary built
without unwind tables — each executable section becomes one scope. That is
coarser, but it is exactly what the matcher does today, so falling back never
makes anything worse. The contract is that code is never reported as having
*no* scopes.

Everything here is bounds-checked: malformed input yields fewer scopes, never
an exception, and both the number of scopes and the records walked are capped
so a hostile file cannot make the scan hang.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from cbom_binary_scanner._internal.dispatch.pe_structure import (
    PE32_PLUS_MAGIC,
    parse_pe_headers,
    rva_to_offset,
)
from cbom_binary_scanner._internal.native.ar_archive import is_archive
from cbom_binary_scanner._internal.native.placement import (
    Section,
    _sections_elf,
    sections_of,
)

# A real binary has at most a few hundred thousand functions (Chromium's
# largest DLL is under 500k). Anything past this is hostile or corrupt.
MAX_SCOPES = 1_000_000
# Records walked across one `.eh_frame` or `.pdata`, including CIEs and
# entries that turn out unusable. Every record consumes at least 4 bytes, so
# this bounds the work independently of the scope cap.
_MAX_RECORDS = 4_000_000

_ELF_MAGIC = b"\x7fELF"
_MZ_MAGIC = b"MZ"
_AR_MAGIC = b"!<arch>\n"
_AR_HEADER_SIZE = 60
_ET_EXEC, _ET_DYN = 2, 3
_IMAGE_FILE_MACHINE_AMD64 = 0x8664
_EXCEPTION_DIRECTORY = 3
_RUNTIME_FUNCTION_SIZE = 12

# DWARF exception-header pointer encodings (LSB 5.0, "DWARF Extensions").
_DW_EH_PE_OMIT = 0xFF
_DW_EH_PE_ABSPTR = 0x00
_DW_EH_PE_ULEB128 = 0x01
_DW_EH_PE_UDATA2 = 0x02
_DW_EH_PE_UDATA4 = 0x03
_DW_EH_PE_UDATA8 = 0x04
_DW_EH_PE_SLEB128 = 0x09
_DW_EH_PE_SDATA2 = 0x0A
_DW_EH_PE_SDATA4 = 0x0B
_DW_EH_PE_SDATA8 = 0x0C
_DW_EH_PE_PCREL = 0x10
_DW_EH_PE_DATAREL = 0x30
_DW_EH_PE_INDIRECT = 0x80


@dataclass(frozen=True)
class FunctionScope:
    """One function's code, as a half-open range of offsets into the input."""

    start: int
    """File offset into the buffer passed to `function_scopes`, inclusive."""

    end: int
    """Exclusive."""

    source: str  # "eh_frame" | "pdata" | "section"


@dataclass(frozen=True)
class _CodeRange:
    """An executable section's file bytes, and its address if it has one."""

    start: int
    end: int
    address: int | None


def function_scopes(data: bytes) -> tuple[FunctionScope, ...]:
    """The function scopes of an ELF, PE or `ar` archive, sorted by start.

    Never raises: anything unreadable produces fewer scopes, and an unknown
    format produces none.
    """
    try:
        if is_archive(data):
            scopes = _archive_scopes(data)
        elif data.startswith(_ELF_MAGIC):
            scopes = _elf_scopes(data)
        elif data.startswith(_MZ_MAGIC):
            scopes = _pe_scopes(data)
        else:
            scopes = []
    except (struct.error, ValueError, IndexError, OverflowError):  # pragma: no cover
        # Every read below is bounds-checked; this is the backstop that keeps
        # the "never raises" contract if one of those checks is ever wrong.
        return ()
    return _normalise(scopes)


# ------------------------------------------------------------------ helpers


def _code_ranges(sections: tuple[Section, ...], length: int) -> list[_CodeRange]:
    """Executable sections clipped to the bytes actually present."""
    ranges = []
    for section in sections:
        if not section.executable or not section.occupies_file:
            continue
        start = section.file_offset
        end = min(start + section.size, length)
        if 0 <= start < end:
            ranges.append(_CodeRange(start, end, section.virtual_address))
    return ranges


def _section_scopes(ranges: list[_CodeRange]) -> list[FunctionScope]:
    return [FunctionScope(r.start, r.end, "section") for r in ranges]


def _normalise(scopes: list[FunctionScope]) -> tuple[FunctionScope, ...]:
    unique = {(s.start, s.end): s for s in scopes if s.start < s.end}
    ordered = sorted(unique.values(), key=lambda s: (s.start, s.end))
    return tuple(ordered[:MAX_SCOPES])


def _address_to_scope(
    begin: int, length: int, ranges: list[_CodeRange], source: str
) -> FunctionScope | None:
    """Map a virtual-address range onto file offsets, clipped to the one
    executable section containing its start. A function never legitimately
    spans two sections, so clipping only trims corrupt lengths."""
    if length <= 0:
        return None
    for code in ranges:
        if code.address is None:
            continue
        size = code.end - code.start
        if code.address <= begin < code.address + size:
            start = code.start + (begin - code.address)
            end = min(start + length, code.end)
            return FunctionScope(start, end, source) if start < end else None
    return None


# ---------------------------------------------------------------------- ELF


def _elf_scopes(data: bytes) -> list[FunctionScope]:
    sections, relocatable = _sections_elf(data)
    ranges = _code_ranges(sections, len(data))
    if not ranges:
        return []
    scopes: list[FunctionScope] = []
    try:
        e_type = struct.unpack_from("<H" if data[5] == 1 else ">H", data, 16)[0]
    except struct.error:
        e_type = 0
    if not relocatable and e_type in (_ET_EXEC, _ET_DYN):
        scopes = _eh_frame_scopes(data, sections, ranges)
    # Unwind tables that yield nothing (built with -fno-asynchronous-unwind-
    # tables, or corrupt) must not make code disappear from the scan.
    return scopes or _section_scopes(ranges)


def _eh_frame_scopes(
    data: bytes, sections: tuple[Section, ...], ranges: list[_CodeRange]
) -> list[FunctionScope]:
    by_name = {s.name: s for s in sections}
    frame = by_name.get(".eh_frame")
    if frame is None or not frame.occupies_file or frame.virtual_address is None:
        return []
    start = frame.file_offset
    end = min(start + frame.size, len(data))
    if not 0 <= start < end:
        return []
    is64 = data[4] == 2
    endian = "<" if data[5] == 1 else ">"
    # DW_EH_PE_datarel in `.eh_frame` is relative to the GOT (libgcc's
    # `dbase`, which glibc fills from DT_PLTGOT). It is only used on a few
    # architectures (i386 PIC, some others); with no GOT it is unresolvable.
    got = by_name.get(".got.plt") or by_name.get(".got")
    reader = _EhFrameReader(
        data=data,
        end=end,
        frame_offset=start,
        frame_address=frame.virtual_address,
        data_base=got.virtual_address if got is not None else None,
        endian=endian,
        address_size=8 if is64 else 4,
    )
    return reader.scopes(ranges)


@dataclass(frozen=True)
class _EhFrameReader:
    data: bytes
    end: int
    frame_offset: int
    frame_address: int
    data_base: int | None
    endian: str
    address_size: int

    def _address_of(self, offset: int) -> int:
        """The virtual address of a byte in `.eh_frame`, for pcrel."""
        return self.frame_address + (offset - self.frame_offset)

    def _uint(self, offset: int, size: int, *, signed: bool = False) -> int | None:
        if offset < 0 or offset + size > self.end:
            return None
        return int.from_bytes(
            self.data[offset : offset + size],
            "little" if self.endian == "<" else "big",
            signed=signed,
        )

    def _leb(self, offset: int, *, signed: bool) -> tuple[int, int] | None:
        """(value, next offset). Capped at 10 bytes: no real field is wider
        than 64 bits, and an unterminated run must not walk the section."""
        value = shift = 0
        for index in range(10):
            position = offset + index
            if position >= self.end:
                return None
            byte = self.data[position]
            value |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                if signed and byte & 0x40:
                    value -= 1 << shift
                return value, position + 1
        return None

    def _encoded(self, offset: int, encoding: int, *, apply: bool) -> tuple[int, int] | None:
        """Read one DW_EH_PE-encoded value: (value, next offset).

        ``apply=False`` reads only the value format — `pc_range` uses the
        FDE encoding's format but is a length, never relocated.
        """
        if encoding == _DW_EH_PE_OMIT:
            return None
        fmt = encoding & 0x0F
        value: int | None
        if fmt in (_DW_EH_PE_ULEB128, _DW_EH_PE_SLEB128):
            leb = self._leb(offset, signed=fmt == _DW_EH_PE_SLEB128)
            if leb is None:
                return None
            value, after = leb
        else:
            width = {
                _DW_EH_PE_ABSPTR: (self.address_size, False),
                _DW_EH_PE_UDATA2: (2, False),
                _DW_EH_PE_UDATA4: (4, False),
                _DW_EH_PE_UDATA8: (8, False),
                _DW_EH_PE_SDATA2: (2, True),
                _DW_EH_PE_SDATA4: (4, True),
                _DW_EH_PE_SDATA8: (8, True),
            }.get(fmt)
            if width is None:
                return None
            value = self._uint(offset, width[0], signed=width[1])
            if value is None:
                return None
            after = offset + width[0]
        if not apply:
            return value, after
        application = encoding & 0x70
        if application == _DW_EH_PE_PCREL:
            value += self._address_of(offset)
        elif application == _DW_EH_PE_DATAREL:
            if self.data_base is None:
                return None
            value += self.data_base
        elif application != 0:
            # textrel/funcrel/aligned are not used for FDE addresses by any
            # mainstream toolchain; guessing a base would invent functions.
            return None
        if encoding & _DW_EH_PE_INDIRECT:
            return None  # an address of the address: never used for pc_begin
        return value & ((1 << (8 * self.address_size)) - 1), after

    def _cie_encoding(self, body: int, record_end: int) -> int | None:
        """The FDE pointer encoding a CIE declares ('R'), or absptr."""
        version = self._uint(body, 1)
        if version not in (1, 3, 4):
            return None
        cursor = body + 1
        # Real augmentation strings are a handful of letters; bounding the
        # search keeps many overlapping hostile CIEs from costing O(n^2).
        terminator = self.data.find(b"\x00", cursor, min(record_end, cursor + 16))
        if terminator < 0:
            return None
        augmentation = self.data[cursor:terminator]
        cursor = terminator + 1
        if version == 4:
            cursor += 2  # address_size, segment_selector_size
        for signed in (False, True):  # code_alignment, data_alignment
            leb = self._leb(cursor, signed=signed)
            if leb is None:
                return None
            cursor = leb[1]
        if version == 1:
            cursor += 1
        else:
            leb = self._leb(cursor, signed=False)
            if leb is None:
                return None
            cursor = leb[1]
        if not augmentation.startswith(b"z"):
            # No 'z' means no augmentation data, so no 'R': absptr. Anything
            # else (the ancient "eh" form) is not worth guessing at.
            return _DW_EH_PE_ABSPTR if augmentation == b"" else None
        leb = self._leb(cursor, signed=False)
        if leb is None:
            return None
        cursor = leb[1]
        encoding = _DW_EH_PE_ABSPTR
        for letter in augmentation[1:]:
            if letter == ord("R"):
                found = self._uint(cursor, 1)
                if found is None:
                    return None
                encoding = found
                cursor += 1
            elif letter == ord("L"):
                cursor += 1
            elif letter == ord("P"):
                personality = self._uint(cursor, 1)
                if personality is None:
                    return None
                skipped = self._encoded(cursor + 1, personality & 0x0F, apply=False)
                if skipped is None:
                    return None
                cursor = skipped[1]
            elif letter in (ord("S"), ord("B"), ord("G")):
                continue
            else:
                # An unknown letter's data size is unknown, so the 'R' byte
                # may lie beyond it. Trust what was read only if 'R' came
                # first; otherwise absptr would be a guess.
                return encoding if b"R" in augmentation[1 : augmentation.index(letter)] else None
        return encoding

    def scopes(self, ranges: list[_CodeRange]) -> list[FunctionScope]:
        out: list[FunctionScope] = []
        cie_encodings: dict[int, int | None] = {}
        cursor = self.frame_offset
        for _ in range(_MAX_RECORDS):
            length = self._uint(cursor, 4)
            if not length:  # zero terminator, or truncated
                break
            header = 4
            if length == 0xFFFFFFFF:
                length = self._uint(cursor + 4, 8)
                if length is None:
                    break
                header = 12
            body = cursor + header
            record_end = body + length
            if record_end > self.end or length < 4:
                break
            cie_pointer = self._uint(body, 4)
            if cie_pointer is None:
                break
            if cie_pointer != 0:
                # An FDE: the CIE pointer is relative to this very field.
                cie = body - cie_pointer
                if cie not in cie_encodings:
                    cie_encodings[cie] = self._cie_at(cie)
                encoding = cie_encodings[cie]
                scope = (
                    self._fde_scope(body + 4, record_end, encoding, ranges)
                    if encoding is not None
                    else None
                )
                if scope is not None:
                    out.append(scope)
                    if len(out) >= MAX_SCOPES:
                        break
            cursor = record_end
        return out

    def _cie_at(self, offset: int) -> int | None:
        if offset < self.frame_offset:
            return None
        length = self._uint(offset, 4)
        if not length:
            return None
        header = 4
        if length == 0xFFFFFFFF:
            length = self._uint(offset + 4, 8)
            if length is None:
                return None
            header = 12
        body = offset + header
        if body + length > self.end or self._uint(body, 4) != 0:
            return None  # not a CIE: the FDE's pointer was bogus
        return self._cie_encoding(body + 4, body + length)

    def _fde_scope(
        self, cursor: int, record_end: int, encoding: int, ranges: list[_CodeRange]
    ) -> FunctionScope | None:
        begin = self._encoded(cursor, encoding, apply=True)
        if begin is None or begin[1] > record_end:
            return None
        span = self._encoded(begin[1], encoding & 0x0F, apply=False)
        if span is None or span[1] > record_end:
            return None
        return _address_to_scope(begin[0], span[0], ranges, "eh_frame")


# ----------------------------------------------------------------------- PE


def _pe_scopes(data: bytes) -> list[FunctionScope]:
    ranges = _code_ranges(sections_of(data), len(data))
    if not ranges:
        return []
    return _pdata_scopes(data, ranges) or _section_scopes(ranges)


def _pdata_scopes(data: bytes, ranges: list[_CodeRange]) -> list[FunctionScope]:
    headers = parse_pe_headers(data)
    # PE32 has no `.pdata` (x86 uses frame-based SEH), and ARM64's entries
    # are a different, packed 8-byte format; both take the section fallback.
    if headers is None or headers.magic != PE32_PLUS_MAGIC:
        return []
    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    if struct.unpack_from("<H", data, e_lfanew + 4)[0] != _IMAGE_FILE_MACHINE_AMD64:
        return []
    if len(headers.data_directories) <= _EXCEPTION_DIRECTORY:
        return []
    rva, size = headers.data_directories[_EXCEPTION_DIRECTORY]
    table = rva_to_offset(rva, headers.sections) if rva and size else None
    if table is None:
        return []
    count = min(size // _RUNTIME_FUNCTION_SIZE, _MAX_RECORDS)
    count = min(count, max(0, (len(data) - table) // _RUNTIME_FUNCTION_SIZE))

    out: list[FunctionScope] = []
    for index in range(count):
        begin, end, _unwind = struct.unpack_from(
            "<III", data, table + index * _RUNTIME_FUNCTION_SIZE
        )
        if end <= begin:
            continue
        start = rva_to_offset(begin, headers.sections)
        if start is None:
            continue
        scope = _clip_offset_range(start, start + (end - begin), ranges, "pdata")
        if scope is not None:
            out.append(scope)
            if len(out) >= MAX_SCOPES:
                break
    return out


def _clip_offset_range(
    start: int, end: int, ranges: list[_CodeRange], source: str
) -> FunctionScope | None:
    for code in ranges:
        if code.start <= start < code.end:
            return FunctionScope(start, min(end, code.end), source)
    return None


# ------------------------------------------------------------------ archive


def _archive_scopes(data: bytes) -> list[FunctionScope]:
    """Section scopes for every ELF member, in whole-archive offsets.

    Members are relocatable objects, so `.eh_frame` is no use (see the module
    docstring). `_sections_elf` parses a member in place at its body offset,
    which already yields whole-archive file offsets — exactly what a caller
    indexing the archive buffer needs.
    """
    out: list[FunctionScope] = []
    cursor = len(_AR_MAGIC)
    while cursor + _AR_HEADER_SIZE <= len(data) and len(out) < MAX_SCOPES:
        raw_size = data[cursor + 48 : cursor + 58].decode("ascii", "replace").strip()
        if not raw_size.isdigit():
            break
        size = int(raw_size)
        body = cursor + _AR_HEADER_SIZE
        if body + size > len(data):
            break  # truncated: stop at the last complete member
        if data[body : body + 4] == _ELF_MAGIC:
            sections, _ = _sections_elf(data, body)
            for code in _code_ranges(sections, len(data)):
                # A member's section must not claim bytes past its member.
                end = min(code.end, body + size)
                if code.start < end:
                    out.append(FunctionScope(code.start, end, "section"))
        cursor = body + size + (size % 2)  # members are 2-byte aligned
    return out
