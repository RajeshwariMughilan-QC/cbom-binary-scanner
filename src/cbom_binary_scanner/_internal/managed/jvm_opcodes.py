"""JVM bytecode opcode lengths (JVM Specification §6.5) — needed to correctly
walk a `Code` attribute's instruction stream, which is variable-length and
has no other way to find instruction boundaries.

This table must be complete for every standard opcode, not just the ones
`classfile.py` produces rich `Insn` objects for: input bytecode is untrusted
(a hostile or corrupted `.class` file could contain any byte value), and a
wrong length for even one opcode desyncs every instruction after it. Three
opcodes are genuinely variable-length (`tableswitch`, `lookupswitch`,
`wide`) and are handled by dedicated length functions, not the flat table.
An opcode outside 0x00-0xc9 (reserved/unassigned in the spec, or a
compiler-internal pseudo-opcode never emitted to a real class file) stops
disassembly of that method rather than guessing a length — see
`classfile.py`'s handling of `None` from `instruction_length`.
"""

from __future__ import annotations

# opcode -> total instruction length in bytes, including the opcode byte
# itself. Only the fixed-length opcodes are listed here.
_FIXED_LENGTHS: dict[int, int] = {}


def _register(length: int, *opcodes: int) -> None:
    for op in opcodes:
        _FIXED_LENGTHS[op] = length


_register(1, 0x00)  # nop
_register(1, 0x01)  # aconst_null
_register(1, *range(0x02, 0x09))  # iconst_m1..iconst_5
_register(1, 0x09, 0x0A)  # lconst_0/1
_register(1, 0x0B, 0x0C, 0x0D)  # fconst_0/1/2
_register(1, 0x0E, 0x0F)  # dconst_0/1
_register(2, 0x10)  # bipush
_register(3, 0x11)  # sipush
_register(2, 0x12)  # ldc
_register(3, 0x13)  # ldc_w
_register(3, 0x14)  # ldc2_w
_register(2, 0x15, 0x16, 0x17, 0x18, 0x19)  # iload/lload/fload/dload/aload
_register(1, *range(0x1A, 0x2E))  # iload_0..aload_3 (0x1a-0x2d)
_register(1, 0x2E, 0x2F, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35)  # xaload family
_register(2, 0x36, 0x37, 0x38, 0x39, 0x3A)  # istore/lstore/fstore/dstore/astore
_register(1, *range(0x3B, 0x4F))  # istore_0..astore_3 (0x3b-0x4e)
_register(1, 0x4F, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56)  # xastore family
_register(1, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F)  # pop/dup/swap family
_register(1, *range(0x60, 0x84))  # arithmetic + logical + conversions (0x60-0x83)
_register(3, 0x84)  # iinc
_register(1, *range(0x85, 0x94))  # conversions i2l..i2s (0x85-0x93)
_register(1, 0x94, 0x95, 0x96, 0x97, 0x98)  # lcmp/fcmpl/fcmpg/dcmpl/dcmpg
_register(3, *range(0x99, 0xA7))  # if<cond>/if_icmp<cond>/if_acmp<cond> (0x99-0xa6)
_register(3, 0xA7)  # goto
_register(3, 0xA8)  # jsr
_register(2, 0xA9)  # ret
# 0xAA tableswitch, 0xAB lookupswitch — variable length, handled separately.
_register(1, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0, 0xB1)  # ireturn..return
_register(3, 0xB2, 0xB3, 0xB4, 0xB5)  # getstatic/putstatic/getfield/putfield
_register(3, 0xB6, 0xB7, 0xB8)  # invokevirtual/invokespecial/invokestatic
_register(5, 0xB9)  # invokeinterface (index:2, count:1, 0:1)
_register(5, 0xBA)  # invokedynamic (index:2, 0:2)
_register(3, 0xBB)  # new
_register(2, 0xBC)  # newarray
_register(3, 0xBD)  # anewarray
_register(1, 0xBE, 0xBF)  # arraylength/athrow
_register(3, 0xC0, 0xC1)  # checkcast/instanceof
_register(1, 0xC2, 0xC3)  # monitorenter/monitorexit
# 0xC4 wide — variable length, handled separately.
_register(4, 0xC5)  # multianewarray
_register(3, 0xC6, 0xC7)  # ifnull/ifnonnull
_register(5, 0xC8, 0xC9)  # goto_w/jsr_w

LDC = 0x12
LDC_W = 0x13
LDC2_W = 0x14
GETSTATIC = 0xB2
PUTSTATIC = 0xB3
GETFIELD = 0xB4
PUTFIELD = 0xB5
INVOKEVIRTUAL = 0xB6
INVOKESPECIAL = 0xB7
INVOKESTATIC = 0xB8
INVOKEINTERFACE = 0xB9
INVOKEDYNAMIC = 0xBA
ASTORE = 0x3A
ASTORE_0, ASTORE_1, ASTORE_2, ASTORE_3 = 0x4B, 0x4C, 0x4D, 0x4E
ALOAD = 0x19
ALOAD_0, ALOAD_1, ALOAD_2, ALOAD_3 = 0x2A, 0x2B, 0x2C, 0x2D
ARETURN = 0xB0
NEW = 0xBB
TABLESWITCH = 0xAA
LOOKUPSWITCH = 0xAB
WIDE = 0xC4
# Local-slot-writing opcodes other than astore family — seeing one of these
# hit the same numeric slot a tracked reference candidate lives in means the
# slot has been repurposed, and any tracked candidate for it must be
# invalidated (see resolver.py).
ISTORE, LSTORE, FSTORE, DSTORE = 0x36, 0x37, 0x38, 0x39
ISTORE_0, LSTORE_0, FSTORE_0, DSTORE_0 = 0x3B, 0x3F, 0x43, 0x47
IINC = 0x84
POP = 0x57
POP2 = 0x58
DUP = 0x59
DUP_X1 = 0x5A
DUP_X2 = 0x5B
DUP2 = 0x5C
DUP2_X1 = 0x5D
DUP2_X2 = 0x5E
SWAP = 0x5F
CHECKCAST = 0xC0
INSTANCEOF = 0xC1
ARRAYLENGTH = 0xBE
ATHROW = 0xBF
NEWARRAY = 0xBC
ANEWARRAY = 0xBD
MULTIANEWARRAY = 0xC5
MONITORENTER = 0xC2
MONITOREXIT = 0xC3
# Opcodes whose stack effect cannot be looked up in the flat table below —
# it depends on further data the opcode byte alone doesn't carry (a method
# descriptor for invoke*/invokedynamic, a dimension count for
# multianewarray, or the widened opcode for wide). Callers (flow.py) compute
# these from the already-decoded `Insn`.
VARIABLE_STACK_EFFECT_OPCODES = frozenset(
    {INVOKEVIRTUAL, INVOKESPECIAL, INVOKESTATIC, INVOKEINTERFACE, INVOKEDYNAMIC, MULTIANEWARRAY}
)

# Stack-shape opcodes (dup/dup2/dup_x1/.../swap/pop/pop2) genuinely
# *rearrange* stack entries rather than just changing depth by a fixed
# amount — `fixed_stack_effect` below reports their net depth change (so
# depth-only accounting stays correct even where content-tracking doesn't
# apply), but flow.py's simulator special-cases these opcodes to actually
# reorder/duplicate the tracked stack entries so a value stays associated
# with its origin across a `dup` the way real JVM execution would carry it.
STACK_SHAPE_OPCODES = frozenset({POP, POP2, DUP, DUP_X1, DUP_X2, DUP2, DUP2_X1, DUP2_X2, SWAP})


def instruction_length(opcode: int, code: bytes, offset: int) -> int | None:
    """Returns the byte length of the instruction at `code[offset]` (opcode
    included), or None if `opcode` isn't a recognized JVM opcode — the
    caller must stop disassembling rather than guess."""
    if opcode in _FIXED_LENGTHS:
        return _FIXED_LENGTHS[opcode]
    if opcode == TABLESWITCH:
        return _tableswitch_length(code, offset)
    if opcode == LOOKUPSWITCH:
        return _lookupswitch_length(code, offset)
    if opcode == WIDE:
        return _wide_length(code, offset)
    return None


def _padding_after_opcode(offset: int) -> int:
    # tableswitch/lookupswitch operands are aligned to the next 4-byte
    # boundary measured from the start of the method's bytecode (offset 0),
    # per JVM spec §6.5 — padding is 0-3 bytes after the single opcode byte.
    return (4 - (offset + 1) % 4) % 4


def _tableswitch_length(code: bytes, offset: int) -> int | None:
    pad = _padding_after_opcode(offset)
    header_start = offset + 1 + pad
    if header_start + 12 > len(code):
        return None
    low = int.from_bytes(code[header_start + 4 : header_start + 8], "big", signed=True)
    high = int.from_bytes(code[header_start + 8 : header_start + 12], "big", signed=True)
    if high < low:
        return None
    entry_count = high - low + 1
    return 1 + pad + 12 + entry_count * 4


def _lookupswitch_length(code: bytes, offset: int) -> int | None:
    pad = _padding_after_opcode(offset)
    header_start = offset + 1 + pad
    if header_start + 8 > len(code):
        return None
    npairs = int.from_bytes(code[header_start + 4 : header_start + 8], "big", signed=True)
    if npairs < 0:
        return None
    return 1 + pad + 8 + npairs * 8


def _wide_length(code: bytes, offset: int) -> int | None:
    if offset + 2 > len(code):
        return None
    widened_opcode = code[offset + 1]
    if widened_opcode == IINC:
        return 6  # wide(1) + opcode(1) + index(2) + const(2)
    return 4  # wide(1) + opcode(1) + index(2)


# opcode -> (pops, pushes), counting *logical values* (a category-2 long/
# double push/pop counts as 1, same as any other value) — this project only
# ever needs to know "how many values", never real JVM word-width, so a
# uniform logical-value model keeps the table simple without losing
# correctness for anything this project inspects (see JVM Spec §3.11 for
# the authoritative per-instruction stack-effect definitions this
# transcribes).
_STACK_EFFECTS: dict[int, tuple[int, int]] = {}


def _register_effect(pops: int, pushes: int, *opcodes: int) -> None:
    for op in opcodes:
        _STACK_EFFECTS[op] = (pops, pushes)


_register_effect(0, 0, 0x00)  # nop
_register_effect(0, 1, 0x01)  # aconst_null
_register_effect(0, 1, *range(0x02, 0x09))  # iconst_m1..iconst_5
_register_effect(0, 1, 0x09, 0x0A)  # lconst_0/1
_register_effect(0, 1, 0x0B, 0x0C, 0x0D)  # fconst_0/1/2
_register_effect(0, 1, 0x0E, 0x0F)  # dconst_0/1
_register_effect(0, 1, 0x10)  # bipush
_register_effect(0, 1, 0x11)  # sipush
_register_effect(0, 1, LDC, LDC_W, LDC2_W)
_register_effect(0, 1, 0x15, 0x16, 0x17, 0x18, ALOAD)  # iload/lload/fload/dload/aload
_register_effect(0, 1, *range(0x1A, 0x2E))  # iload_0..aload_3
_register_effect(2, 1, *range(0x2E, 0x36))  # xaload family (arrayref, index -> value)
_register_effect(1, 0, ISTORE, LSTORE, FSTORE, DSTORE, ASTORE)
_register_effect(1, 0, *range(0x3B, 0x4F))  # istore_0..astore_3
_register_effect(3, 0, *range(0x4F, 0x57))  # xastore family (arrayref, index, value)
_register_effect(1, 0, POP)
_register_effect(2, 0, POP2)  # assumes 2 category-1 values (see module docstring note below)
# dup/dup2 family: reported here as net depth change only — flow.py's
# simulator special-cases these opcodes for actual entry duplication/
# reordering rather than using this table's (pops, pushes) directly.
_register_effect(0, 1, DUP)
_register_effect(0, 1, DUP_X1)
_register_effect(0, 1, DUP_X2)
_register_effect(0, 2, DUP2)  # assumes 2 category-1 values, see STACK_SHAPE_OPCODES docstring
_register_effect(0, 2, DUP2_X1)
_register_effect(0, 2, DUP2_X2)
_register_effect(0, 0, SWAP)
_register_effect(2, 1, *range(0x60, 0x64))  # iadd/ladd/fadd/dadd
_register_effect(2, 1, *range(0x64, 0x68))  # isub/lsub/fsub/dsub
_register_effect(2, 1, *range(0x68, 0x6C))  # imul/lmul/fmul/dmul
_register_effect(2, 1, *range(0x6C, 0x70))  # idiv/ldiv/fdiv/ddiv
_register_effect(2, 1, *range(0x70, 0x74))  # irem/lrem/frem/drem
_register_effect(1, 1, *range(0x74, 0x78))  # ineg/lneg/fneg/dneg
_register_effect(2, 1, 0x78, 0x79)  # ishl/lshl
_register_effect(2, 1, 0x7A, 0x7B)  # ishr/lshr
_register_effect(2, 1, 0x7C, 0x7D)  # iushr/lushr
_register_effect(2, 1, 0x7E, 0x7F)  # iand/land
_register_effect(2, 1, 0x80, 0x81)  # ior/lor
_register_effect(2, 1, 0x82, 0x83)  # ixor/lxor
_register_effect(0, 0, IINC)
_register_effect(1, 1, *range(0x85, 0x94))  # i2l..i2s conversions
_register_effect(2, 1, 0x94, 0x95, 0x96, 0x97, 0x98)  # lcmp/fcmpl/fcmpg/dcmpl/dcmpg
_register_effect(1, 0, *range(0x99, 0x9F))  # if<cond> (unary)
_register_effect(2, 0, *range(0x9F, 0xA5))  # if_icmp<cond>
_register_effect(2, 0, 0xA5, 0xA6)  # if_acmpeq/ne
_register_effect(0, 0, 0xA7)  # goto
_register_effect(0, 1, 0xA8)  # jsr (pushes return address)
_register_effect(0, 0, 0xA9)  # ret
_register_effect(1, 0, TABLESWITCH, LOOKUPSWITCH)  # pop the int key
_register_effect(1, 0, 0xAC, 0xAD, 0xAE, 0xAF, ARETURN)  # ireturn/lreturn/freturn/dreturn/areturn
_register_effect(0, 0, 0xB1)  # return
_register_effect(0, 1, GETSTATIC)
_register_effect(1, 0, PUTSTATIC)
_register_effect(1, 1, GETFIELD)  # objectref -> value
_register_effect(2, 0, PUTFIELD)  # objectref, value ->
_register_effect(0, 1, NEW)
_register_effect(1, 1, NEWARRAY, ANEWARRAY, ARRAYLENGTH)
_register_effect(1, 0, ATHROW)
_register_effect(1, 1, CHECKCAST)  # objectref -> objectref (same value, see flow.py passthrough)
_register_effect(1, 1, INSTANCEOF)  # objectref -> a fresh int, not a passthrough
_register_effect(1, 0, MONITORENTER, MONITOREXIT)
_register_effect(1, 0, 0xC6, 0xC7)  # ifnull/ifnonnull
_register_effect(0, 0, 0xC8)  # goto_w
_register_effect(0, 1, 0xC9)  # jsr_w


def fixed_stack_effect(opcode: int) -> tuple[int, int] | None:
    """(pops, pushes), in logical values, for every opcode whose effect
    doesn't depend on additional operand data. Returns `None` for
    `VARIABLE_STACK_EFFECT_OPCODES` (invoke*/multianewarray — the caller has
    the decoded `Insn`'s member/dimension data these need) and for `wide`
    (use `wide_stack_effect` instead, which needs the following byte)."""
    return _STACK_EFFECTS.get(opcode)


def wide_stack_effect(code: bytes, offset: int) -> tuple[int, int] | None:
    """Stack effect of a `wide`-prefixed instruction — same as the widened
    opcode's own effect (`wide` only changes the *width* of a local-variable
    index or `iinc` constant, never what gets pushed/popped)."""
    if offset + 2 > len(code):
        return None
    widened_opcode = code[offset + 1]
    return _STACK_EFFECTS.get(widened_opcode)


def invoke_stack_effect(
    has_this_receiver: bool, argument_count: int, pushes_result: bool
) -> tuple[int, int]:
    """`has_this_receiver` is `False` only for `invokestatic`; the other
    three invoke forms implicitly pop a receiver. `argument_count` and
    `pushes_result` (return type isn't `void`) come from the method
    descriptor, which only the caller (holding the resolved `MemberRef`)
    has parsed."""
    pops = argument_count + (1 if has_this_receiver else 0)
    return pops, 1 if pushes_result else 0


def multianewarray_stack_effect(code: bytes, offset: int) -> tuple[int, int] | None:
    """`multianewarray`: index(2) dimensions(1) — pops `dimensions` values
    (one per array dimension) and pushes the new array reference."""
    if offset + 4 > len(code):
        return None
    dimensions = code[offset + 3]
    return dimensions, 1
