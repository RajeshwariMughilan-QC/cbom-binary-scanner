"""A bounds-checked reader of CPython 3.x `marshal` data (dossier 0024, section 3.1).

The host's `marshal.loads` reads only its own version's code objects and is not hardened
against hostile input (arXiv 2608.12853 crashed every bytecode tool it fuzzed), so the scanner
never calls it on input. This reader decodes the type-code stream itself and builds plain
values plus a version-neutral `CodeObject`; it executes nothing.

Format facts (CPython `Python/marshal.c`, PSF-2.0): one type byte per object, bit 7
(`FLAG_REF`, marshal version 3+, CPython 3.4+) asks for the object to be remembered so a later
`r` + index can refer back to it; integers little-endian; `l` longs in 15-bit digits; `)` / `z`
/ `Z` / `a` / `A` short forms from 3.4; `:` slices from 3.14 (marshal version 5).

Code-object field order:
- 3.0-3.7: argcount, kwonlyargcount, nlocals, stacksize, flags, code, consts, names, varnames,
  freevars, cellvars, filename, name, firstlineno, lnotab;
- 3.8-3.10: posonlyargcount after argcount;
- 3.11+: argcount, posonlyargcount, kwonlyargcount, stacksize, flags, code, consts, names,
  localsplusnames, localspluskinds, filename, name, qualname, firstlineno, linetable,
  exceptiontable.

Limits: nesting depth, object count, long size and container sizes (each element needs at least
one byte, so no count may exceed the bytes left). Breaking any raises `PythonFormatError`.
"""

from __future__ import annotations

import struct
from collections.abc import Callable
from dataclasses import dataclass, field

from cbom_binary_scanner._internal.python.errors import PythonFormatError

Version = tuple[int, int]

FLAG_REF = 0x80


@dataclass(frozen=True)
class Limits:
    max_depth: int = 200
    max_objects: int = 2_000_000
    max_long_digits: int = 4096  # 61,440 bits
    max_input: int = 256 * 1024 * 1024


DEFAULT_LIMITS = Limits()


@dataclass(frozen=True, eq=False)
class CodeObject:
    """One marshalled code object, whatever the version wrote. Names missing from a version's
    layout are empty (`qualname` before 3.11; `varnames` / `freevars` / `cellvars` from 3.11
    are derived from `localsplusnames` + kinds, as CPython does)."""

    version: Version
    argcount: int
    posonlyargcount: int
    kwonlyargcount: int
    stacksize: int
    flags: int
    code: bytes
    consts: tuple[object, ...]
    names: tuple[str, ...]
    varnames: tuple[str, ...]
    freevars: tuple[str, ...]
    cellvars: tuple[str, ...]
    filename: str
    name: str
    qualname: str
    firstlineno: int
    linetable: bytes  # lnotab before 3.10
    exceptiontable: bytes = b""
    localsplusnames: tuple[str, ...] = field(default=())
    localspluskinds: bytes = b""


@dataclass(frozen=True)
class MarshalSlice:
    start: object
    stop: object
    step: object


class _Pending:
    """A remembered container still being read: a reference to it is invalid."""


_PENDING = _Pending()

# 3.11+ localspluskinds bits (Include/internal/pycore_code.h).
CO_FAST_LOCAL = 0x20
CO_FAST_CELL = 0x40
CO_FAST_FREE = 0x80


class _Reader:
    def __init__(self, data: bytes, version: Version, limits: Limits, pos: int) -> None:
        if len(data) > limits.max_input:
            raise PythonFormatError(f"marshal data of {len(data)} bytes exceeds the limit")
        self.data = data
        self.version = version
        self.limits = limits
        self.pos = pos
        self.refs: list[object] = []
        self.objects = 0

    # --- primitives ---------------------------------------------------------------------------

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise PythonFormatError(f"marshal data truncated at offset {self.pos} (need {n})")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def byte(self) -> int:
        if self.pos >= len(self.data):
            raise PythonFormatError(f"marshal data truncated at offset {self.pos}")
        value = self.data[self.pos]
        self.pos += 1
        return value

    def i32(self) -> int:
        value: int = struct.unpack("<i", self.take(4))[0]
        return value

    def u32(self) -> int:
        value: int = struct.unpack("<I", self.take(4))[0]
        return value

    def count(self, n: int, what: str) -> int:
        """A container or string length: never negative, never more than the bytes left."""
        if n < 0 or n > len(self.data) - self.pos:
            raise PythonFormatError(f"bad {what} size {n} at offset {self.pos}")
        return n

    # --- objects ------------------------------------------------------------------------------

    def obj(self, depth: int) -> object:
        if depth > self.limits.max_depth:
            raise PythonFormatError(f"marshal nesting deeper than {self.limits.max_depth}")
        self.objects += 1
        if self.objects > self.limits.max_objects:
            raise PythonFormatError(f"more than {self.limits.max_objects} marshal objects")
        at = self.pos
        code = self.byte()
        flag = bool(code & FLAG_REF)
        kind = chr(code & ~FLAG_REF)
        simple = _SIMPLE.get(kind)
        if simple is not None:
            value = simple(self)
            if flag:
                self.refs.append(value)
            return value
        if kind == "r":
            index = self.u32()
            if index >= len(self.refs) or self.refs[index] is _PENDING:
                raise PythonFormatError(f"invalid marshal reference {index} at offset {at}")
            return self.refs[index]
        container = _CONTAINERS.get(kind)
        if container is None:
            raise PythonFormatError(f"unknown marshal type {code:#04x} at offset {at}")
        slot = -1
        if flag:
            slot = len(self.refs)
            self.refs.append(_PENDING)
        value = container(self, depth + 1)
        if slot >= 0:
            self.refs[slot] = value
        return value

    def items(self, n: int, depth: int) -> list[object]:
        return [self.obj(depth) for _ in range(self.count(n, "container"))]

    # --- scalars ------------------------------------------------------------------------------

    def long(self) -> int:
        n = self.i32()
        size = abs(n)
        if size > self.limits.max_long_digits:
            raise PythonFormatError(f"marshal long of {size} digits exceeds the limit")
        raw = self.take(2 * size)
        value = 0
        for i in range(size):
            digit = raw[2 * i] | raw[2 * i + 1] << 8
            if digit >= 1 << 15:
                raise PythonFormatError("marshal long digit out of range")
            if i == size - 1 and digit == 0:
                raise PythonFormatError("unnormalised marshal long")
            value |= digit << (15 * i)
        return -value if n < 0 else value

    def text_float(self) -> float:
        raw = self.take(self.byte())
        try:
            return float(raw.decode("ascii"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise PythonFormatError(f"bad marshal float text {raw!r}") from exc

    def str_utf8(self) -> str:
        raw = self.take(self.count(self.i32(), "string"))
        try:
            return raw.decode("utf-8", "surrogatepass")
        except UnicodeDecodeError as exc:
            raise PythonFormatError(f"bad UTF-8 in marshal string at offset {self.pos}") from exc

    # --- containers ---------------------------------------------------------------------------

    def code(self, depth: int) -> CodeObject:
        v = self.version
        argcount = self.i32()
        posonly = self.i32() if v >= (3, 8) else 0
        kwonly = self.i32()
        if v < (3, 11):
            self.i32()  # nlocals: len(varnames)
        stacksize = self.i32()
        flags = self.i32()
        code = _bytes(self.obj(depth), "co_code")
        consts = _tuple(self.obj(depth), "co_consts")
        names = _strs(self.obj(depth), "co_names")
        if v >= (3, 11):
            plus_names = _strs(self.obj(depth), "co_localsplusnames")
            plus_kinds = _bytes(self.obj(depth), "co_localspluskinds")
            if len(plus_kinds) != len(plus_names):
                raise PythonFormatError("co_localspluskinds does not match co_localsplusnames")
            varnames = tuple(
                n for n, k in zip(plus_names, plus_kinds, strict=True) if k & CO_FAST_LOCAL
            )
            cellvars = tuple(
                n for n, k in zip(plus_names, plus_kinds, strict=True) if k & CO_FAST_CELL
            )
            freevars = tuple(
                n for n, k in zip(plus_names, plus_kinds, strict=True) if k & CO_FAST_FREE
            )
        else:
            plus_names, plus_kinds = (), b""
            varnames = _strs(self.obj(depth), "co_varnames")
            freevars = _strs(self.obj(depth), "co_freevars")
            cellvars = _strs(self.obj(depth), "co_cellvars")
        filename = _str(self.obj(depth), "co_filename")
        name = _str(self.obj(depth), "co_name")
        qualname = _str(self.obj(depth), "co_qualname") if v >= (3, 11) else ""
        firstlineno = self.i32()
        linetable = _bytes(self.obj(depth), "co_linetable")
        exceptiontable = _bytes(self.obj(depth), "co_exceptiontable") if v >= (3, 11) else b""
        return CodeObject(
            version=v,
            argcount=argcount,
            posonlyargcount=posonly,
            kwonlyargcount=kwonly,
            stacksize=stacksize,
            flags=flags,
            code=code,
            consts=consts,
            names=names,
            varnames=varnames,
            freevars=freevars,
            cellvars=cellvars,
            filename=filename,
            name=name,
            qualname=qualname,
            firstlineno=firstlineno,
            linetable=linetable,
            exceptiontable=exceptiontable,
            localsplusnames=plus_names,
            localspluskinds=plus_kinds,
        )

    def dict_(self, depth: int) -> dict[object, object]:
        out: dict[object, object] = {}
        while True:
            if self.pos < len(self.data) and self.data[self.pos] == ord("0"):
                self.pos += 1
                return out
            key = self.obj(depth)
            value = self.obj(depth)
            try:
                out[key] = value
            except TypeError as exc:
                raise PythonFormatError("unhashable marshal dict key") from exc

    def frozen(self, depth: int, mutable: bool) -> object:
        items = self.items(self.i32(), depth)
        try:
            return set(items) if mutable else frozenset(items)
        except TypeError as exc:
            raise PythonFormatError("unhashable marshal set item") from exc


def _bytes(value: object, what: str) -> bytes:
    if not isinstance(value, bytes):
        raise PythonFormatError(f"{what} is not bytes")
    return value


def _str(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise PythonFormatError(f"{what} is not a str")
    return value


def _tuple(value: object, what: str) -> tuple[object, ...]:
    if not isinstance(value, tuple):
        raise PythonFormatError(f"{what} is not a tuple")
    return value


def _strs(value: object, what: str) -> tuple[str, ...]:
    items = _tuple(value, what)
    if not all(isinstance(i, str) for i in items):
        raise PythonFormatError(f"{what} holds a non-str")
    return tuple(str(i) for i in items)


def _complex_text(r: _Reader) -> complex:
    return complex(r.text_float(), r.text_float())


def _complex_binary(r: _Reader) -> complex:
    real, imag = struct.unpack("<dd", r.take(16))
    return complex(real, imag)


def _float_binary(r: _Reader) -> float:
    value: float = struct.unpack("<d", r.take(8))[0]
    return value


def _int64(r: _Reader) -> int:
    value: int = struct.unpack("<q", r.take(8))[0]
    return value


def _ascii(r: _Reader, n: int) -> str:
    return r.take(r.count(n, "string")).decode("latin-1")


_SIMPLE: dict[str, Callable[[_Reader], object]] = {
    "N": lambda r: None,
    "F": lambda r: False,
    "T": lambda r: True,
    "S": lambda r: StopIteration,
    ".": lambda r: Ellipsis,
    "i": _Reader.i32,
    "I": _int64,
    "l": _Reader.long,
    "f": _Reader.text_float,
    "g": _float_binary,
    "x": _complex_text,
    "y": _complex_binary,
    "s": lambda r: r.take(r.count(r.i32(), "bytes")),
    "u": _Reader.str_utf8,
    "t": _Reader.str_utf8,
    "a": lambda r: _ascii(r, r.i32()),
    "A": lambda r: _ascii(r, r.i32()),
    "z": lambda r: _ascii(r, r.byte()),
    "Z": lambda r: _ascii(r, r.byte()),
}

_CONTAINERS: dict[str, Callable[[_Reader, int], object]] = {
    "(": lambda r, d: tuple(r.items(r.i32(), d)),
    ")": lambda r, d: tuple(r.items(r.byte(), d)),
    "[": lambda r, d: r.items(r.i32(), d),
    "{": _Reader.dict_,
    "<": lambda r, d: r.frozen(d, True),
    ">": lambda r, d: r.frozen(d, False),
    "c": _Reader.code,
    ":": lambda r, d: MarshalSlice(r.obj(d), r.obj(d), r.obj(d)),
}


def loads(
    data: bytes, version: Version, offset: int = 0, limits: Limits = DEFAULT_LIMITS
) -> tuple[object, int]:
    """One object from `data[offset:]` and the offset just past it."""
    reader = _Reader(data, version, limits, offset)
    try:
        value = reader.obj(0)
    except RecursionError as exc:  # pragma: no cover - max_depth is far below the C stack
        raise PythonFormatError("marshal nesting too deep") from exc
    return value, reader.pos


def load_code(
    data: bytes, version: Version, offset: int = 0, limits: Limits = DEFAULT_LIMITS
) -> CodeObject:
    """The code object at `data[offset:]` (a pyc body, a PYZ entry)."""
    value, _ = loads(data, version, offset, limits)
    if not isinstance(value, CodeObject):
        raise PythonFormatError(f"expected a code object, got {type(value).__name__}")
    return value


def walk(code: CodeObject) -> list[CodeObject]:
    """`code` and every code object nested in its constants, depth first, in const order."""
    out: list[CodeObject] = []
    seen: set[int] = set()
    stack = [code]
    while stack:
        current = stack.pop()
        if id(current) in seen:  # a back-reference shares one object: visit it once
            continue
        seen.add(id(current))
        out.append(current)
        stack.extend(reversed([c for c in current.consts if isinstance(c, CodeObject)]))
    return out
