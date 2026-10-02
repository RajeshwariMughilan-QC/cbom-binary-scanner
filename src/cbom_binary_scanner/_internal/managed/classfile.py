"""JVM `.class` file parsing (JVM Specification §4) — constant pool, fields
(with `ConstantValue` attributes), and method bytecode, disassembled far
enough to support the cross-class resolver (`resolver.py`).

This is not a general-purpose bytecode disassembler. It produces a flat
`Insn` stream per method covering exactly the instructions the resolver
needs (`ldc`, `getstatic`, the four `invoke*` forms, `astore`/`aload`,
`new`, `areturn`, plus the integer constants/locals and `invokedynamic` string
concatenation recipes that carry key sizes and algorithm names) and folds everything
else into a generic `other`/`other_local_store` instruction — enough to correctly track byte offsets
(via `jvm_opcodes.py`'s complete length table) and to know when a local
variable slot has been overwritten by something the resolver can't
interpret, without attempting to represent every JVM instruction.

**All input is hostile by this project's own standard.** Every parse
returns `None`/an empty result on malformed input rather than raising —
never a crash, matching `native/elf.py` and `dispatch/pe_structure.py`'s
established pattern for untrusted binary formats.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, replace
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
    INT_CONST = "int_const"  # iconst_*/bipush/sipush/ldc of a CONSTANT_Integer: `int_value`
    ILOAD = "iload"  # iload/iload_n: `slot`
    ISTORE = "istore"  # istore/istore_n: `slot`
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
    int_value: int | None = None  # INT_CONST only
    bootstrap_index: int | None = None  # INVOKEDYNAMIC only: index into BootstrapMethods
    # INVOKEDYNAMIC only, set when the bootstrap method is StringConcatFactory: the
    # concatenation recipe with every constant already substituted, `\x01` marking where
    # the next dynamic argument goes (JDK 9+ lowers every `"a" + b` to this).
    concat_recipe: str | None = None
    # Absolute code offsets this instruction may jump to (conditional branches, `goto`,
    # the switches), and whether control can *not* fall through to the next instruction
    # (`goto`, the switches, every `return`, `athrow`). flow.py uses both to merge the
    # operand stack at join points, which is what makes `flag ? 1024 : 2048` yield both.
    branch_targets: tuple[int, ...] = ()
    ends_flow: bool = False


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
    int_values = {i: c.data[0] for i, c in raw_pool.items() if c.tag == _CONSTANT_INTEGER}
    indy_bootstrap = {
        i: c.data[0] for i, c in raw_pool.items() if c.tag == _CONSTANT_INVOKE_DYNAMIC
    }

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
    methods = _parse_methods(
        cursor,
        utf8,
        class_names,
        member_refs,
        string_values,
        call_sites,
        int_values,
        indy_bootstrap,
    )
    bootstraps = _parse_bootstrap_methods(cursor, utf8)
    if bootstraps:
        recipes = _concat_recipes(bootstraps, raw_pool, member_refs, string_values, int_values)
        methods = tuple(_with_recipes(method, recipes) for method in methods)

    return ParsedClass(
        this_class=this_class, super_class=super_class, fields=fields, methods=methods
    )


_STRING_CONCAT_FACTORY = "java/lang/invoke/StringConcatFactory"
_RECIPE_ARGUMENT = "\x01"
_RECIPE_CONSTANT = "\x02"
_DESCRIPTOR_PARAM = re.compile(r"\[*(?:[BCDFIJSZ]|L[^;]*;)")


def _parse_bootstrap_methods(
    cursor: _Cursor, utf8: dict[int, str]
) -> list[tuple[int, tuple[int, ...]]]:
    """The class-level `BootstrapMethods` attribute: (method handle index, argument
    constant indices) per bootstrap method. Empty when the class has none."""
    found: list[tuple[int, tuple[int, ...]]] = []
    for _ in range(cursor.u2()):
        name = utf8.get(cursor.u2(), "")
        length = cursor.u4()
        start = cursor.pos
        if name == "BootstrapMethods":
            for _ in range(cursor.u2()):
                handle = cursor.u2()
                found.append((handle, tuple(cursor.u2() for _ in range(cursor.u2()))))
        cursor.pos = start + length
    return found


def _concat_recipes(
    bootstraps: list[tuple[int, tuple[int, ...]]],
    raw_pool: dict[int, _RawConstant],
    member_refs: dict[int, MemberRef],
    string_values: dict[int, str],
    int_values: dict[int, int],
) -> dict[int, str | None]:
    """bootstrap index -> the finished concatenation recipe, or `None` when the
    bootstrap is `makeConcat` (no recipe: every argument, in order) — absent from the
    result for any other bootstrap method."""
    recipes: dict[int, str | None] = {}
    for index, (handle, args) in enumerate(bootstraps):
        entry = raw_pool.get(handle)
        if entry is None or entry.tag != _CONSTANT_METHOD_HANDLE or len(entry.data) != 2:
            continue
        target = member_refs.get(entry.data[1])
        if target is None or target.owner_internal_name != _STRING_CONCAT_FACTORY:
            continue
        if target.member_name == "makeConcat":
            recipes[index] = None
            continue
        if target.member_name != "makeConcatWithConstants" or not args:
            continue
        template = string_values.get(args[0])
        constants: list[str] = []
        for arg in args[1:]:
            if arg in string_values:
                constants.append(string_values[arg])
            elif arg in int_values:
                constants.append(str(int_values[arg]))
            else:
                constants.append("")  # a Class/MethodHandle constant: renders as nothing we know
        if template is None:
            continue
        pieces: list[str] = []
        used = 0
        for char in template:
            if char == _RECIPE_CONSTANT:
                pieces.append(constants[used] if used < len(constants) else "")
                used += 1
            else:
                pieces.append(char)
        recipes[index] = "".join(pieces)
    return recipes


def _with_recipes(method: ParsedMethod, recipes: dict[int, str | None]) -> ParsedMethod:
    rebuilt: list[Insn] = []
    changed = False
    for insn in method.instructions:
        if (
            insn.kind is InsnKind.INVOKEDYNAMIC
            and insn.bootstrap_index is not None
            and insn.bootstrap_index in recipes
            and insn.member is not None
        ):
            recipe = recipes[insn.bootstrap_index]
            if recipe is None:
                descriptor = insn.member.descriptor
                parameters = _DESCRIPTOR_PARAM.findall(descriptor[1 : descriptor.find(")")])
                recipe = _RECIPE_ARGUMENT * len(parameters)
            insn = replace(insn, concat_recipe=recipe)
            changed = True
        rebuilt.append(insn)
    return replace(method, instructions=tuple(rebuilt)) if changed else method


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
        elif tag == _CONSTANT_INTEGER:
            raw_int = cursor.u4()
            pool[index] = _RawConstant(
                tag, (raw_int - (1 << 32) if raw_int & 0x80000000 else raw_int,)
            )
            index += 1
        elif tag == _CONSTANT_FLOAT:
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
            handle_kind = cursor.u1()
            pool[index] = _RawConstant(tag, (handle_kind, cursor.u2()))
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
    int_values: dict[int, int],
    indy_bootstrap: dict[int, int],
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
                    cursor,
                    class_names,
                    member_refs,
                    string_values,
                    call_sites,
                    int_values,
                    indy_bootstrap,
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
    int_values: dict[int, int],
    indy_bootstrap: dict[int, int],
) -> tuple[Insn, ...]:
    cursor.u2()  # max_stack
    cursor.u2()  # max_locals
    code_length = cursor.u4()
    code = cursor.bytes_(code_length)
    instructions = _disassemble(
        code, class_names, member_refs, string_values, call_sites, int_values, indy_bootstrap
    )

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


_ICONST_M1, _ICONST_0, _ICONST_5 = 0x02, 0x03, 0x08
_BIPUSH, _SIPUSH = 0x10, 0x11
_ILOAD, _ILOAD_0 = 0x15, 0x1A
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
    int_values: dict[int, int],
    indy_bootstrap: dict[int, int],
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
        decoded = _decode(
            opcode,
            code,
            offset,
            class_names,
            member_refs,
            string_values,
            call_sites,
            int_values,
            indy_bootstrap,
        )
        targets, ends = _branch_info(opcode, code, offset)
        instructions.append(
            replace(decoded, branch_targets=targets, ends_flow=ends) if targets or ends else decoded
        )
        offset += length
    return tuple(instructions)


_CONDITIONAL_BRANCHES = frozenset(range(0x99, 0xA7)) | {0xC6, 0xC7}  # if*, ifnull, ifnonnull
_GOTO, _GOTO_W = 0xA7, 0xC8
_RETURNS = frozenset(range(0xAC, 0xB2)) | {op.ATHROW}  # ireturn..return, athrow


def _branch_info(opcode: int, code: bytes, offset: int) -> tuple[tuple[int, ...], bool]:
    """(absolute jump targets, whether control cannot fall through) for one instruction.

    Operand bounds were already checked by `jvm_opcodes.instruction_length`, which the
    caller consulted first; a target outside the method is dropped rather than followed.
    """
    size = len(code)
    if opcode in _CONDITIONAL_BRANCHES:
        target = offset + int.from_bytes(code[offset + 1 : offset + 3], "big", signed=True)
        return ((target,) if 0 <= target < size else ()), False
    if opcode == _GOTO:
        target = offset + int.from_bytes(code[offset + 1 : offset + 3], "big", signed=True)
        return ((target,) if 0 <= target < size else ()), True
    if opcode == _GOTO_W:
        target = offset + int.from_bytes(code[offset + 1 : offset + 5], "big", signed=True)
        return ((target,) if 0 <= target < size else ()), True
    if opcode == op.TABLESWITCH:
        start = offset + 1 + (4 - (offset + 1) % 4) % 4
        low = int.from_bytes(code[start + 4 : start + 8], "big", signed=True)
        high = int.from_bytes(code[start + 8 : start + 12], "big", signed=True)
        deltas = [int.from_bytes(code[start : start + 4], "big", signed=True)]
        for i in range(high - low + 1):
            at = start + 12 + 4 * i
            deltas.append(int.from_bytes(code[at : at + 4], "big", signed=True))
        return tuple(t for d in deltas if 0 <= (t := offset + d) < size), True
    if opcode == op.LOOKUPSWITCH:
        start = offset + 1 + (4 - (offset + 1) % 4) % 4
        pairs = int.from_bytes(code[start + 4 : start + 8], "big", signed=True)
        deltas = [int.from_bytes(code[start : start + 4], "big", signed=True)]
        for i in range(pairs):
            at = start + 12 + 8 * i
            deltas.append(int.from_bytes(code[at : at + 4], "big", signed=True))
        return tuple(t for d in deltas if 0 <= (t := offset + d) < size), True
    return (), opcode in _RETURNS


def _decode(
    opcode: int,
    code: bytes,
    offset: int,
    class_names: dict[int, str],
    member_refs: dict[int, MemberRef],
    string_values: dict[int, str],
    call_sites: dict[int, MemberRef],
    int_values: dict[int, int],
    indy_bootstrap: dict[int, int],
) -> Insn:
    if opcode in (op.LDC, op.LDC_W):
        index = (
            code[offset + 1]
            if opcode == op.LDC
            else int.from_bytes(code[offset + 2 : offset + 4], "big")
        )
        if index in string_values:
            return Insn(offset, InsnKind.LDC_STRING, text=string_values[index], opcode=opcode)
        if index in int_values:
            return Insn(offset, InsnKind.INT_CONST, opcode=opcode, int_value=int_values[index])
        if index in class_names:
            return Insn(offset, InsnKind.LDC_CLASS, text=class_names[index], opcode=opcode)
        return Insn(offset, InsnKind.OTHER, opcode=opcode)  # numeric/other constant
    if _ICONST_M1 <= opcode <= _ICONST_5:
        return Insn(offset, InsnKind.INT_CONST, opcode=opcode, int_value=opcode - _ICONST_0)
    if opcode == _BIPUSH:
        value = code[offset + 1]
        return Insn(
            offset,
            InsnKind.INT_CONST,
            opcode=opcode,
            int_value=value - 256 if value > 127 else value,
        )
    if opcode == _SIPUSH:
        wide = int.from_bytes(code[offset + 1 : offset + 3], "big")
        return Insn(
            offset,
            InsnKind.INT_CONST,
            opcode=opcode,
            int_value=wide - 65536 if wide > 32767 else wide,
        )
    if opcode == _ILOAD:
        return Insn(offset, InsnKind.ILOAD, slot=code[offset + 1], opcode=opcode)
    if _ILOAD_0 <= opcode <= _ILOAD_0 + 3:
        return Insn(offset, InsnKind.ILOAD, slot=opcode - _ILOAD_0, opcode=opcode)
    if opcode == op.ISTORE:
        return Insn(offset, InsnKind.ISTORE, slot=code[offset + 1], opcode=opcode)
    if op.ISTORE_0 <= opcode <= op.ISTORE_0 + 3:
        return Insn(offset, InsnKind.ISTORE, slot=opcode - op.ISTORE_0, opcode=opcode)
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
        return Insn(
            offset,
            InsnKind.INVOKEDYNAMIC,
            member=call_site,
            opcode=opcode,
            bootstrap_index=indy_bootstrap.get(index),
        )
    if opcode == op.ASTORE:
        return Insn(offset, InsnKind.ASTORE, slot=code[offset + 1], opcode=opcode)
    if opcode in _ASTORE_SHORT:
        return Insn(offset, InsnKind.ASTORE, slot=_ASTORE_SHORT[opcode], opcode=opcode)
    if opcode == op.ALOAD:
        return Insn(offset, InsnKind.ALOAD, slot=code[offset + 1], opcode=opcode)
    if opcode in _ALOAD_SHORT:
        return Insn(offset, InsnKind.ALOAD, slot=_ALOAD_SHORT[opcode], opcode=opcode)
    if opcode in (op.LSTORE, op.FSTORE, op.DSTORE):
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
