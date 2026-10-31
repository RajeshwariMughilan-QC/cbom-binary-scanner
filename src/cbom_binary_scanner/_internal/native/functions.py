"""Function boundaries in stripped native binaries, as file-offset ranges.

Constant matches mean more when several fall in one function (as capa and
IDA require), but stripped binaries have no symbol table.

Instead of disassembling, use unwind metadata that survives stripping:
- ELF `.eh_frame`: one FDE per function (`pc_begin`, `pc_range`); on by
  default in GCC/Clang for x86-64 and AArch64.
- PE32+ `.pdata`: one `RUNTIME_FUNCTION` per function; mandatory on x64.
Neither is complete (hand-written asm, x64 leaf functions), but they cover most functions.

Fallback: when neither applies (archive members, PE32, no unwind tables),
each executable section is one scope. Code is never left with no scopes.

All reads are bounds-checked and capped; bad input gives fewer scopes, never raises.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from cbom_binary_scanner._internal.native.ar_archive import archive_members, is_archive
from cbom_binary_scanner._internal.native.binary_image import (
    BinaryImage,
    ImageKind,
    Section,
    read_image,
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
_PE32_PLUS_MAGIC = 0x20B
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

    source: str  # "eh_frame" | "pdata" | "section" | "gap" (code no unwind entry covers)


@dataclass(frozen=True)
class _CodeRange:
    """An executable section's file bytes, and its address if it has one."""

    start: int
    end: int
    address: int | None


def function_scopes(data: bytes) -> tuple[FunctionScope, ...]:
    """Function scopes of an ELF, PE or `ar` archive, sorted by start.

    Never raises; unreadable data gives fewer scopes, unknown formats none.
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


def code_scopes(data: bytes) -> tuple[FunctionScope, ...]:
    """`function_scopes`, plus executable code no unwind entry covers (`gap` scopes).

    For scanners that must see every byte of code: unwind tables need not
    describe every function (x64 `.pdata` omits leaf functions; a garble-built Go
    binary's `.eh_frame` describes 44 stubs out of thousands of functions)."""
    scopes = function_scopes(data)
    if not scopes or all(s.source == "section" for s in scopes):
        return scopes
    try:
        image = None if is_archive(data) else read_image(data)
    except (struct.error, ValueError, IndexError, OverflowError):  # pragma: no cover
        return scopes
    if image is None:
        return scopes
    return _normalise(_with_gaps(list(scopes), _code_ranges(image.sections, len(data))))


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


# Uncovered code shorter than this is alignment padding between functions.
_MIN_GAP = 64


def _with_gaps(scopes: list[FunctionScope], ranges: list[_CodeRange]) -> list[FunctionScope]:
    """`scopes` plus the executable bytes none of them covers, one scope per gap.

    Unwind tables need not describe every function: x64 `.pdata` leaves out leaf
    functions, and a garble-built Go binary's `.eh_frame` describes 44 runtime
    stubs out of thousands of functions. Code they leave out must still be
    scanned, as the whole-section fallback would have."""
    if not scopes:
        return _section_scopes(ranges)
    ordered = sorted(scopes, key=lambda s: s.start)
    gaps: list[FunctionScope] = []
    for code in ranges:
        cursor = code.start
        for scope in ordered:
            if scope.end <= cursor or scope.start >= code.end:
                continue
            if scope.start - cursor >= _MIN_GAP:
                gaps.append(FunctionScope(cursor, scope.start, "gap"))
            cursor = max(cursor, scope.end)
        if code.end - cursor >= _MIN_GAP:
            gaps.append(FunctionScope(cursor, code.end, "gap"))
    return scopes + gaps


def _normalise(scopes: list[FunctionScope]) -> tuple[FunctionScope, ...]:
    unique = {(s.start, s.end): s for s in scopes if s.start < s.end}
    ordered = sorted(unique.values(), key=lambda s: (s.start, s.end))
    return tuple(ordered[:MAX_SCOPES])


def _address_to_scope(
    begin: int, length: int, ranges: list[_CodeRange], source: str
) -> FunctionScope | None:
    """Map a virtual-address range to file offsets, clipped to its executable section."""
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
    image = read_image(data)
    if image is None:
        return []
    ranges = _code_ranges(image.sections, len(data))
    if not ranges:
        return []
    scopes: list[FunctionScope] = []
    if image.kind in (ImageKind.EXECUTABLE, ImageKind.SHARED):
        scopes = _eh_frame_scopes(data, image.sections, ranges)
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
        """Read a LEB128: `(value, next offset)`. Capped at 10 bytes."""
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
        """Read one DW_EH_PE-encoded value: `(value, next offset)`.

        `apply=False` reads the format only (used for `pc_range`, a length).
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
    image = read_image(data)
    ranges = [] if image is None else _code_ranges(image.sections, len(data))
    if image is None or not ranges:
        return []
    return _pdata_scopes(data, image, ranges) or _section_scopes(ranges)


def _pdata_scopes(data: bytes, image: BinaryImage, ranges: list[_CodeRange]) -> list[FunctionScope]:
    # PE32 has no `.pdata` (x86 uses frame-based SEH), and ARM64's entries
    # are a different, packed 8-byte format; both take the section fallback.
    if image.pe_magic != _PE32_PLUS_MAGIC or image.machine != _IMAGE_FILE_MACHINE_AMD64:
        return []
    if len(image.data_directories) <= _EXCEPTION_DIRECTORY:
        return []
    rva, size = image.data_directories[_EXCEPTION_DIRECTORY]
    table = image.rva_to_offset(rva) if rva and size else None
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
        start = image.rva_to_offset(begin)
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
    """One scope per executable section of each ELF member, in archive offsets.

    Members are relocatable, so `.eh_frame` cannot be used.
    """
    out: list[FunctionScope] = []
    for member in archive_members(data):
        if len(out) >= MAX_SCOPES:
            break
        image = None if member.is_special else read_image(data, member.start, member.size)
        if image is None:
            continue
        for code in _code_ranges(image.sections, len(data)):
            # A member's section must not claim bytes past its member.
            end = min(code.end, member.start + member.size)
            if code.start < end:
                out.append(FunctionScope(code.start, end, "section"))
    return out
