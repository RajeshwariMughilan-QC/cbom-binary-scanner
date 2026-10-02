"""JVM `.class` file parsing (JVM Specification §4) — constant pool, fields
(with `ConstantValue` attributes), and method bytecode, disassembled far
enough to support the cross-class resolver (`resolver.py`).

This is not a general-purpose bytecode disassembler. It produces a flat
`Insn` stream per method covering exactly the instructions the resolver
needs (`ldc`, `getstatic`, the four `invoke*` forms, `astore`/`aload`,
`new`, `areturn`) and folds everything else into a generic `other`/
`other_local_store` instruction — enough to correctly track byte offsets
(via `jvm_opcodes.py`'s complete length table) and to know when a local
variable slot has been overwritten by something the resolver can't
interpret, without attempting to represent every JVM instruction.

**All input is hostile by this project's own standard.** Every parse
returns `None`/an empty result on malformed input rather than raising —
never a crash, matching `native/elf.py` and `dispatch/pe_structure.py`'s
established pattern for untrusted binary formats.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import Enum

from cbom_binary_scanner._internal.managed import jvm_opcodes as op

_CLASS_MAGIC = 0xCAFEBABE

_CONSTANT_UTF8 = 1
_CONSTANT_INTEGER = 3
_CONSTANT_FLOAT = 4
_CONSTANT_LONG = 5
_CONSTANT_DOUBLE = 6
_CONSTANT_CLASS = 7
_CONSTANT_STRING = 8
_CONSTANT_FIELDREF = 9
_CONSTANT_METHODREF = 10
_CONSTANT_INTERFACE_METHODREF = 11
_CONSTANT_NAME_AND_TYPE = 12
_CONSTANT_METHOD_HANDLE = 15
_CONSTANT_METHOD_TYPE = 16
_CONSTANT_DYNAMIC = 17
_CONSTANT_INVOKE_DYNAMIC = 18
_CONSTANT_MODULE = 19
_CONSTANT_PACKAGE = 20

ACC_STATIC = 0x0008
ACC_FINAL = 0x0010
ACC_NATIVE = 0x0100


@dataclass(frozen=True)
class _RawConstant:
    tag: int
    data: tuple[int, ...] = ()  # raw indices/values, meaning depends on tag
    text: str | None = None  # decoded value, CONSTANT_Utf8 only


@dataclass(frozen=True)
class MemberRef:
    """A resolved Fieldref/Methodref/InterfaceMethodref: which class it
    belongs to and its name — enough for the resolver to match against
    known JCA factory methods or to look up a field/method elsewhere in
    the same artifact."""

    owner_internal_name: str  # e.g. "javax/crypto/Cipher"
    member_name: str
    descriptor: str


class InsnKind(Enum):
    LDC_STRING = "ldc_string"  # ldc/ldc_w of a CONSTANT_String
    LDC_CLASS = "ldc_class"  # ldc/ldc_w of a CONSTANT_Class (e.g. `Foo.class`)
    GETSTATIC = "getstatic"
    INVOKE = "invoke"
    ASTORE = "astore"
    ALOAD = "aload"
    OTHER_LOCAL_STORE = "other_local_store"  # istore/lstore/fstore/dstore/iinc
    NEW = "new"
    INVOKEDYNAMIC = "invokedynamic"  # `member` is the call site: owner "", name + descriptor
    ARETURN = "areturn"
    OTHER = "other"


@dataclass(frozen=True)
class Insn:
    offset: int
    kind: InsnKind
    text: str | None = None  # LDC_STRING: the string value; LDC_CLASS: the class internal name
    member: MemberRef | None = None  # GETSTATIC / INVOKE
    slot: int | None = None  # ASTORE / ALOAD / OTHER_LOCAL_STORE
    opcode: int = 0x00  # the real opcode byte — every instruction carries this now (needed
    # by flow.py's stack simulator to compute a push/pop effect even for `OTHER`-kind
    # instructions, which used to be silently dropped from the stream entirely; a dropped
    # instruction still has a real stack effect at runtime, so keeping it out corrupted
    # depth accounting. Defaults to NOP (0,0 effect) only for hand-built test fixtures that
    # don't exercise stack simulation and don't care what the "real" opcode would have been.
    stack_effect: tuple[int, int] | None = None  # (pops, pushes) override — only set for
    # `wide`/`multianewarray`, whose effect needs extra bytes only available at decode time
    # (the widened opcode, the dimension count) that `flow.py` has no way to re-derive from
    # the `Insn` alone. `None` means "look it up from `opcode` via `jvm_opcodes` instead."


@dataclass(frozen=True)
class ParsedField:
    name: str
    descriptor: str
    is_static: bool
    is_final: bool
    constant_value: str | None  # from a ConstantValue attribute, String constants only


@dataclass(frozen=True)
class ParsedMethod:
    name: str
    descriptor: str
    is_native: bool
    instructions: tuple[Insn, ...]


@dataclass(frozen=True)
class ParsedClass:
    this_class: str  # internal name, e.g. "com/example/CryptoUsage"
    super_class: str | None
    fields: tuple[ParsedField, ...]
    methods: tuple[ParsedMethod, ...]


class _Cursor:
    """Bounds-checked big-endian reader — every read raises `_Truncated`
    instead of indexing past the end, caught once at the top of `parse_class`."""

    __slots__ = ("data", "pos")

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def u1(self) -> int:
        return self._read(1)[0]

    def u2(self) -> int:
        value: int = struct.unpack(">H", self._read(2))[0]
        return value

    def u4(self) -> int:
        value: int = struct.unpack(">I", self._read(4))[0]
        return value

    def bytes_(self, n: int) -> bytes:
        return self._read(n)

    def _read(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise _Truncated
        chunk = self.data[self.pos : self.pos + n]
        self.pos += n
        return chunk


class _Truncated(Exception):
    pass


def parse_class(data: bytes) -> ParsedClass | None:
    try:
        return _parse_class(data)
    except (_Truncated, _MalformedConstantPool, struct.error, IndexError):
        return None


class _MalformedConstantPool(Exception):
    pass


def _parse_class(data: bytes) -> ParsedClass | None:
    cursor = _Cursor(data)
    if cursor.u4() != _CLASS_MAGIC:
        return None
    cursor.u2()  # minor_version
    cursor.u2()  # major_version

    constant_pool_count = cursor.u2()
    raw_pool = _read_raw_constant_pool(cursor, constant_pool_count)
    utf8, class_names, member_refs, string_values, call_sites = _resolve_constant_pool(raw_pool)

    cursor.u2()  # access_flags — not needed
    this_class_index = cursor.u2()
    super_class_index = cursor.u2()
    this_class = class_names.get(this_class_index)
    if this_class is None:
        return None
    super_class = class_names.get(super_class_index)

    interfaces_count = cursor.u2()
    for _ in range(interfaces_count):
        cursor.u2()

    fields = _parse_fields(cursor, utf8, string_values)
    methods = _parse_methods(cursor, utf8, class_names, member_refs, string_values, call_sites)

    return ParsedClass(
        this_class=this_class, super_class=super_class, fields=fields, methods=methods
    )


def _read_raw_constant_pool(cursor: _Cursor, count: int) -> dict[int, _RawConstant]:
    pool: dict[int, _RawConstant] = {}
    index = 1
    while index < count:
        tag = cursor.u1()
        if tag == _CONSTANT_UTF8:
            length = cursor.u2()
            raw_bytes = cursor.bytes_(length)
            pool[index] = _RawConstant(tag, text=raw_bytes.decode("utf-8", errors="replace"))
            index += 1
        elif tag in (_CONSTANT_INTEGER, _CONSTANT_FLOAT):
            cursor.u4()
            pool[index] = _RawConstant(tag, ())
            index += 1
        elif tag in (_CONSTANT_LONG, _CONSTANT_DOUBLE):
            cursor.u4()
            cursor.u4()
            pool[index] = _RawConstant(tag, ())
            index += 2  # 8-byte constants occupy two pool slots (JVM spec §4.4.5)
        elif tag in (_CONSTANT_CLASS, _CONSTANT_STRING):
            pool[index] = _RawConstant(tag, (cursor.u2(),))
            index += 1
        elif tag in (
            _CONSTANT_FIELDREF,
            _CONSTANT_METHODREF,
            _CONSTANT_INTERFACE_METHODREF,
            _CONSTANT_NAME_AND_TYPE,
        ):
            pool[index] = _RawConstant(tag, (cursor.u2(), cursor.u2()))
            index += 1
        elif tag == _CONSTANT_METHOD_HANDLE:
            cursor.u1()
            cursor.u2()
            pool[index] = _RawConstant(tag, ())
            index += 1
        elif tag == _CONSTANT_METHOD_TYPE:
            pool[index] = _RawConstant(tag, (cursor.u2(),))
            index += 1
        elif tag in (_CONSTANT_DYNAMIC, _CONSTANT_INVOKE_DYNAMIC):
            pool[index] = _RawConstant(tag, (cursor.u2(), cursor.u2()))
            index += 1
        elif tag in (_CONSTANT_MODULE, _CONSTANT_PACKAGE):
            pool[index] = _RawConstant(tag, (cursor.u2(),))
            index += 1
        else:
            raise _MalformedConstantPool
    return pool


def _resolve_constant_pool(
    pool: dict[int, _RawConstant],
) -> tuple[
    dict[int, str], dict[int, str], dict[int, MemberRef], dict[int, str], dict[int, MemberRef]
]:
    utf8: dict[int, str] = {
        i: c.text for i, c in pool.items() if c.tag == _CONSTANT_UTF8 and c.text is not None
    }

    def name_and_type(nat_index: int) -> tuple[str, str] | None:
        entry = pool.get(nat_index)
        if entry is None or entry.tag != _CONSTANT_NAME_AND_TYPE:
            return None
        name_idx, desc_idx = entry.data
        name = utf8.get(name_idx)
        desc = utf8.get(desc_idx)
        if name is None or desc is None:
            return None
        return name, desc

    class_names: dict[int, str] = {}
    for i, c in pool.items():
        if c.tag == _CONSTANT_CLASS:
            (name_index,) = c.data
            name = utf8.get(name_index)
            if name is not None:
                class_names[i] = name

    member_refs: dict[int, MemberRef] = {}
    for i, c in pool.items():
        if c.tag in (_CONSTANT_FIELDREF, _CONSTANT_METHODREF, _CONSTANT_INTERFACE_METHODREF):
            class_index, nat_index = c.data
            owner = class_names.get(class_index)
            nat = name_and_type(nat_index)
            if owner is not None and nat is not None:
                member_refs[i] = MemberRef(owner, nat[0], nat[1])

    string_values: dict[int, str] = {}
    for i, c in pool.items():
        if c.tag == _CONSTANT_STRING:
            (utf8_index,) = c.data
            text = utf8.get(utf8_index)
            if text is not None:
                string_values[i] = text

    # An invokedynamic call site has no owner class — its target is chosen at
    # run time by a bootstrap method — but its NameAndType descriptor fixes
    # exactly what it pops and pushes, which is all the stack simulator needs.
    call_sites: dict[int, MemberRef] = {}
    for i, c in pool.items():
        if c.tag == _CONSTANT_INVOKE_DYNAMIC:
            _bootstrap_index, nat_index = c.data
            nat = name_and_type(nat_index)
            if nat is not None:
                call_sites[i] = MemberRef("", nat[0], nat[1])

    return utf8, class_names, member_refs, string_values, call_sites


def _parse_fields(
    cursor: _Cursor, utf8: dict[int, str], string_values: dict[int, str]
) -> tuple[ParsedField, ...]:
    count = cursor.u2()
    fields = []
    for _ in range(count):
        access_flags = cursor.u2()
        name = utf8.get(cursor.u2(), "")
        descriptor = utf8.get(cursor.u2(), "")
        constant_value: str | None = None
        attr_count = cursor.u2()
        for _ in range(attr_count):
            attr_name = utf8.get(cursor.u2(), "")
            attr_length = cursor.u4()
            attr_start = cursor.pos
            if attr_name == "ConstantValue" and attr_length == 2:
                value_index = cursor.u2()
                constant_value = string_values.get(value_index)
            cursor.pos = attr_start + attr_length  # skip any attribute we don't parse
        fields.append(
            ParsedField(
                name=name,
                descriptor=descriptor,
                is_static=bool(access_flags & ACC_STATIC),
                is_final=bool(access_flags & ACC_FINAL),
                constant_value=constant_value,
            )
        )
    return tuple(fields)


def _parse_methods(
    cursor: _Cursor,
    utf8: dict[int, str],
    class_names: dict[int, str],
    member_refs: dict[int, MemberRef],
    string_values: dict[int, str],
    call_sites: dict[int, MemberRef],
) -> tuple[ParsedMethod, ...]:
    count = cursor.u2()
    methods = []
    for _ in range(count):
        access_flags = cursor.u2()
        name = utf8.get(cursor.u2(), "")
        descriptor = utf8.get(cursor.u2(), "")
        instructions: tuple[Insn, ...] = ()
        attr_count = cursor.u2()
        for _ in range(attr_count):
            attr_name = utf8.get(cursor.u2(), "")
            attr_length = cursor.u4()
            attr_start = cursor.pos
            if attr_name == "Code":
                instructions = _parse_code_attribute(
                    cursor, class_names, member_refs, string_values, call_sites
                )
            cursor.pos = attr_start + attr_length
        methods.append(
            ParsedMethod(
                name=name,
                descriptor=descriptor,
                is_native=bool(access_flags & ACC_NATIVE),
                instructions=instructions,
            )
        )
    return tuple(methods)


def _parse_code_attribute(
    cursor: _Cursor,
    class_names: dict[int, str],
    member_refs: dict[int, MemberRef],
    string_values: dict[int, str],
    call_sites: dict[int, MemberRef],
) -> tuple[Insn, ...]:
    cursor.u2()  # max_stack
    cursor.u2()  # max_locals
    code_length = cursor.u4()
    code = cursor.bytes_(code_length)
    instructions = _disassemble(code, class_names, member_refs, string_values, call_sites)

    exception_table_length = cursor.u2()
    for _ in range(exception_table_length):
        cursor.u2()
        cursor.u2()
        cursor.u2()
        cursor.u2()
    attr_count = cursor.u2()
    for _ in range(attr_count):
        cursor.u2()
        length = cursor.u4()
        cursor.pos += length  # nested attributes (LineNumberTable etc.) — not needed
    return instructions


_ASTORE_SHORT = {op.ASTORE_0: 0, op.ASTORE_1: 1, op.ASTORE_2: 2, op.ASTORE_3: 3}
_ALOAD_SHORT = {op.ALOAD_0: 0, op.ALOAD_1: 1, op.ALOAD_2: 2, op.ALOAD_3: 3}
_INVOKE_OPCODES = frozenset(
    {op.INVOKEVIRTUAL, op.INVOKESPECIAL, op.INVOKESTATIC, op.INVOKEINTERFACE}
)


def _short_form_slots(base: int) -> dict[int, int]:
    return {base: 0, base + 1: 1, base + 2: 2, base + 3: 3}


# istore_0..3 / lstore_0..3 / fstore_0..3 / dstore_0..3 each occupy 4
# consecutive opcodes starting at their respective base (JVM spec §6.5).
_OTHER_LOCAL_STORE_SHORT: dict[int, int] = {
    **_short_form_slots(op.ISTORE_0),
    **_short_form_slots(op.LSTORE_0),
    **_short_form_slots(op.FSTORE_0),
    **_short_form_slots(op.DSTORE_0),
}


def _disassemble(
    code: bytes,
    class_names: dict[int, str],
    member_refs: dict[int, MemberRef],
    string_values: dict[int, str],
    call_sites: dict[int, MemberRef],
) -> tuple[Insn, ...]:
    instructions: list[Insn] = []
    offset = 0
    while offset < len(code):
        opcode = code[offset]
        length = op.instruction_length(opcode, code, offset)
        if length is None or offset + length > len(code):
            break  # unrecognized opcode or truncated operand — stop, don't guess
        # Every recognized opcode produces an Insn now, even ones classfile.py
        # doesn't semantically interpret — an instruction silently dropped
        # from the stream still has a real stack effect at runtime, and
        # flow.py's stack simulator needs every one of them to keep depth
        # accounting (and therefore argument-position lookup) correct.
        instructions.append(
            _decode(opcode, code, offset, class_names, member_refs, string_values, call_sites)
        )
        offset += length
    return tuple(instructions)


def _decode(
    opcode: int,
    code: bytes,
    offset: int,
    class_names: dict[int, str],
    member_refs: dict[int, MemberRef],
    string_values: dict[int, str],
    call_sites: dict[int, MemberRef],
) -> Insn:
    if opcode in (op.LDC, op.LDC_W):
        index = (
            code[offset + 1]
            if opcode == op.LDC
            else int.from_bytes(code[offset + 2 : offset + 4], "big")
        )
        if index in string_values:
            return Insn(offset, InsnKind.LDC_STRING, text=string_values[index], opcode=opcode)
        if index in class_names:
            return Insn(offset, InsnKind.LDC_CLASS, text=class_names[index], opcode=opcode)
        return Insn(offset, InsnKind.OTHER, opcode=opcode)  # numeric/other constant
    if opcode == op.GETSTATIC:
        index = int.from_bytes(code[offset + 1 : offset + 3], "big")
        member = member_refs.get(index)
        return Insn(offset, InsnKind.GETSTATIC, member=member, opcode=opcode)
    if opcode in _INVOKE_OPCODES:
        index = int.from_bytes(code[offset + 1 : offset + 3], "big")
        member = member_refs.get(index)
        if member is None:
            return Insn(offset, InsnKind.OTHER, opcode=opcode)  # malformed constant pool ref
        return Insn(offset, InsnKind.INVOKE, member=member, opcode=opcode)
    if opcode == op.INVOKEDYNAMIC:
        index = int.from_bytes(code[offset + 1 : offset + 3], "big")
        call_site = call_sites.get(index)
        if call_site is None:
            return Insn(offset, InsnKind.OTHER, opcode=opcode)  # malformed constant pool ref
        return Insn(offset, InsnKind.INVOKEDYNAMIC, member=call_site, opcode=opcode)
    if opcode == op.ASTORE:
        return Insn(offset, InsnKind.ASTORE, slot=code[offset + 1], opcode=opcode)
    if opcode in _ASTORE_SHORT:
        return Insn(offset, InsnKind.ASTORE, slot=_ASTORE_SHORT[opcode], opcode=opcode)
    if opcode == op.ALOAD:
        return Insn(offset, InsnKind.ALOAD, slot=code[offset + 1], opcode=opcode)
    if opcode in _ALOAD_SHORT:
        return Insn(offset, InsnKind.ALOAD, slot=_ALOAD_SHORT[opcode], opcode=opcode)
    if opcode in (op.ISTORE, op.LSTORE, op.FSTORE, op.DSTORE):
        return Insn(offset, InsnKind.OTHER_LOCAL_STORE, slot=code[offset + 1], opcode=opcode)
    if opcode in _OTHER_LOCAL_STORE_SHORT:
        return Insn(
            offset, InsnKind.OTHER_LOCAL_STORE, slot=_OTHER_LOCAL_STORE_SHORT[opcode], opcode=opcode
        )
    if opcode == op.IINC:
        return Insn(offset, InsnKind.OTHER_LOCAL_STORE, slot=code[offset + 1], opcode=opcode)
    if opcode == op.NEW:
        index = int.from_bytes(code[offset + 1 : offset + 3], "big")
        name = class_names.get(index)
        if name is None:
            return Insn(offset, InsnKind.OTHER, opcode=opcode)  # malformed constant pool ref
        return Insn(offset, InsnKind.NEW, text=name, opcode=opcode)
    if opcode == op.ARETURN:
        return Insn(offset, InsnKind.ARETURN, opcode=opcode)
    if opcode == op.WIDE:
        return Insn(
            offset, InsnKind.OTHER, opcode=opcode, stack_effect=op.wide_stack_effect(code, offset)
        )
    if opcode == op.MULTIANEWARRAY:
        return Insn(
            offset,
            InsnKind.OTHER,
            opcode=opcode,
            stack_effect=op.multianewarray_stack_effect(code, offset),
        )
    return Insn(offset, InsnKind.OTHER, opcode=opcode)  # everything else — see flow.py
