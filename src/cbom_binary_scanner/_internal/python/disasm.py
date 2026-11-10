"""Instructions and line numbers of a `CodeObject`, per version (dossier 0024, section 3.1).

Encoding facts (CPython `Lib/dis.py`, PSF-2.0, used as format knowledge):
- 3.0-3.5: one opcode byte, plus a 2-byte little-endian argument when
  `opcode >= HAVE_ARGUMENT`; `EXTENDED_ARG` supplies the high 16 bits;
- 3.6+: 2-byte wordcode, `EXTENDED_ARG` supplies further 8-bit chunks;
- 3.11+: `n` inline `CACHE` code units follow some instructions (from the generated table).

`EXTENDED_ARG` instructions are listed, as `dis.get_instructions` lists them, so the two can be
compared one for one; the next instruction carries the folded argument.

Line numbers come from `co_lnotab` (to 3.9), the 3.10 line table, or the 3.11+ location table.
"""

from __future__ import annotations

from dataclasses import dataclass

from cbom_binary_scanner._internal.python.errors import PythonFormatError
from cbom_binary_scanner._internal.python.marshal_reader import CodeObject
from cbom_binary_scanner._internal.python.opcodes import OpcodeTable, opcode_table

_INT_OVERFLOW = 2**31


@dataclass(frozen=True)
class Instruction:
    index: int  # position in the instruction list
    offset: int  # byte offset of the opcode
    opcode: int
    name: str
    arg: int | None
    size: int  # bytes up to the next instruction, inline caches included


def _name(table: OpcodeTable, opcode: int) -> str:
    return table.names.get(opcode, f"<{opcode}>")


def instructions(code: CodeObject) -> list[Instruction]:
    table = opcode_table(code.version)
    raw = code.code
    out: list[Instruction] = []
    extended = 0
    if not table.wordcode:
        i = 0
        while i < len(raw):
            op = raw[i]
            arg: int | None = None
            size = 1
            if op >= table.have_argument:
                if i + 3 > len(raw):
                    raise PythonFormatError(f"bytecode truncated at offset {i}")
                arg = raw[i + 1] | raw[i + 2] << 8 | extended
                extended = arg << 16 if op == table.extended_arg else 0
                size = 3
            out.append(Instruction(len(out), i, op, _name(table, op), arg, size))
            i += size
        return out
    if len(raw) % 2:
        raise PythonFormatError("wordcode of odd length")
    i = 0
    while i < len(raw):
        op = raw[i]
        base = table.base(op)
        if table.has_arg(op):
            arg = raw[i + 1] | extended
            extended = arg << 8 if base == table.extended_arg else 0
            if extended >= _INT_OVERFLOW:
                extended -= 2 * _INT_OVERFLOW
        else:
            arg = None
            extended = 0
        size = 2 + 2 * table.caches.get(op, 0)
        out.append(Instruction(len(out), i, op, _name(table, op), arg, size))
        i += size
    return out


# --- operand resolution ------------------------------------------------------------------------


def name_index(code: CodeObject, insn: Instruction) -> int:
    """The `co_names` index an instruction's argument means (3.11+ `LOAD_GLOBAL` and 3.12+
    `LOAD_ATTR` keep a flag in bit 0, 3.12+ `LOAD_SUPER_ATTR` and 3.15+ `IMPORT_NAME` (lazy /
    eager) two flags)."""
    arg = insn.arg or 0
    table = opcode_table(code.version)
    base = _name(table, table.base(insn.opcode))
    if base == "LOAD_GLOBAL" and code.version >= (3, 11):
        return arg >> 1
    if base == "LOAD_ATTR" and code.version >= (3, 12):
        return arg >> 1
    if base == "LOAD_SUPER_ATTR":
        return arg >> 2
    if base == "IMPORT_NAME" and code.version >= (3, 15):
        return arg >> 2
    return arg


def name_of(code: CodeObject, insn: Instruction) -> str:
    index = name_index(code, insn)
    if not 0 <= index < len(code.names):
        raise PythonFormatError(f"name index {index} out of range at offset {insn.offset}")
    return code.names[index]


def const_of(code: CodeObject, insn: Instruction) -> object:
    index = insn.arg or 0
    if not 0 <= index < len(code.consts):
        raise PythonFormatError(f"const index {index} out of range at offset {insn.offset}")
    return code.consts[index]


def jump_target(code: CodeObject, insn: Instruction) -> int | None:
    """Where a jump instruction goes, or None if it is not one."""
    table = opcode_table(code.version)
    base = table.base(insn.opcode)
    arg = insn.arg or 0
    if table.has_kind(base, "a"):
        return arg * 2 if code.version >= (3, 10) else arg
    if not table.has_kind(base, "j"):
        return None
    if code.version < (3, 10):
        return insn.offset + insn.size + arg
    name = _name(table, base)
    if "BACKWARD" in name or (name == "END_ASYNC_FOR" and code.version >= (3, 14)):
        arg = -arg
    return insn.offset + insn.size + arg * 2


# --- line numbers ------------------------------------------------------------------------------


def _lnotab_starts(code: CodeObject) -> list[tuple[int, int | None]]:
    """`dis.findlinestarts` for 3.0-3.9 (line deltas signed from 3.6)."""
    table = code.linetable
    out: list[tuple[int, int | None]] = []
    last: int | None = None
    line = code.firstlineno
    addr = 0
    for k in range(0, len(table) - 1, 2):
        byte_incr, line_incr = table[k], table[k + 1]
        if byte_incr:
            if line != last:
                out.append((addr, line))
                last = line
            addr += byte_incr
        if line_incr >= 0x80 and code.version >= (3, 6):
            line_incr -= 0x100
        line += line_incr
    if line != last:
        out.append((addr, line))
    return out


def _linetable_310(code: CodeObject) -> list[tuple[int, int, int | None]]:
    out: list[tuple[int, int, int | None]] = []
    table = code.linetable
    line = code.firstlineno
    end = 0
    for k in range(0, len(table) - 1, 2):
        start = end
        end = start + table[k]
        delta = table[k + 1] - 256 if table[k + 1] >= 128 else table[k + 1]
        current: int | None
        if delta == -128:
            current = None
        else:
            line += delta
            current = line
        if end > start:
            out.append((start, end, current))
    return out


class _Bytes:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def byte(self) -> int:
        if self.pos >= len(self.data):
            raise PythonFormatError("location table truncated")
        value = self.data[self.pos]
        self.pos += 1
        return value

    def varint(self) -> int:
        value = 0
        shift = 0
        while True:
            b = self.byte()
            value |= (b & 63) << shift
            if not b & 64:
                return value
            shift += 6
            if shift > 60:
                raise PythonFormatError("location table varint too long")

    def svarint(self) -> int:
        value = self.varint()
        return -(value >> 1) if value & 1 else value >> 1


def _location_table(code: CodeObject) -> list[tuple[int, int, int | None]]:
    """3.11+ (`Objects/locations.md`): per entry a header byte `1CCCCLLL` (code, length - 1 in
    code units), then the line delta in a form the code selects."""
    out: list[tuple[int, int, int | None]] = []
    reader = _Bytes(code.linetable)
    line = code.firstlineno
    addr = 0
    while reader.pos < len(reader.data):
        head = reader.byte()
        if not head & 0x80:
            raise PythonFormatError("bad location table entry")
        kind = (head >> 3) & 15
        length = ((head & 7) + 1) * 2
        current: int | None = line
        if kind == 15:
            current = None
        elif kind == 14:
            line += reader.svarint()
            reader.varint()  # end line delta
            reader.varint()  # column + 1
            reader.varint()  # end column + 1
            current = line
        elif kind == 13:
            line += reader.svarint()
            current = line
        elif kind >= 10:
            line += kind - 10
            reader.byte()
            reader.byte()
            current = line
        else:
            reader.byte()
        out.append((addr, addr + length, current))
        addr += length
    return out


def line_ranges(code: CodeObject) -> list[tuple[int, int, int | None]]:
    """`(start, end, line)` byte ranges, as `co_lines()` gives them (not merged)."""
    if code.version >= (3, 11):
        return _location_table(code)
    if code.version >= (3, 10):
        return _linetable_310(code)
    starts = _lnotab_starts(code)
    out: list[tuple[int, int, int | None]] = []
    for k, (start, line) in enumerate(starts):
        end = starts[k + 1][0] if k + 1 < len(starts) else len(code.code)
        if end > start:
            out.append((start, end, line))
    return out


def line_of_offsets(code: CodeObject) -> dict[int, int | None]:
    """Each instruction offset -> its source line (None where the table says none)."""
    ranges = line_ranges(code)
    out: dict[int, int | None] = {}
    k = 0
    for insn in instructions(code):
        while k < len(ranges) and ranges[k][1] <= insn.offset:
            k += 1
        if k < len(ranges) and ranges[k][0] <= insn.offset:
            out[insn.offset] = ranges[k][2]
        else:
            out[insn.offset] = None
    return out
