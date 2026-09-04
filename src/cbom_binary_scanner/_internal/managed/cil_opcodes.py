"""CIL (Common Intermediate Language) opcode lengths and stack effects
(ECMA-335 Partition III) — the .NET analog of `jvm_opcodes.py`.

CIL has two opcode spaces: a one-byte space (0x00-0xFD, 0xFF) and a
two-byte space reached via the 0xFE prefix byte (0xFE00-0xFE1E in use).
Both are represented here as a single `int` key: a one-byte opcode is its
own byte value; a two-byte opcode is `0xFE00 | second_byte`, which can
never collide with a real one-byte value (those top out at 0xFF) and
keeps every table below a flat `dict[int, ...]` the same way the JVM
module works, rather than needing two parallel tables everywhere.

This table must be complete for every standard opcode CIL defines, not
just the ones `dotnet_metadata.py`'s method-body reader produces rich
`Insn` objects for: input IL is untrusted (a hostile or corrupted
assembly could contain any byte value), and a wrong length for even one
opcode desyncs every instruction after it. `switch` is the one genuinely
variable-length opcode and is handled by a dedicated length function, not
the flat table — the same shape as the JVM module's tableswitch/
lookupswitch/wide handling. An unassigned/reserved opcode stops
disassembly of that method rather than guessing a length.
"""

from __future__ import annotations

# opcode (see module docstring for the one-byte/two-byte encoding) -> total
# instruction length in bytes, including the opcode byte(s) themselves.
# Only fixed-length opcodes are listed here.
_FIXED_LENGTHS: dict[int, int] = {}


def _register(length: int, *opcodes: int) -> None:
    for op in opcodes:
        _FIXED_LENGTHS[op] = length


# --- one-byte opcodes (ECMA-335 III.2, Op1 space) ---
_register(1, 0x00)  # nop
_register(1, 0x01)  # break
_register(1, 0x02, 0x03, 0x04, 0x05)  # ldarg.0..3
_register(1, 0x06, 0x07, 0x08, 0x09)  # ldloc.0..3
_register(1, 0x0A, 0x0B, 0x0C, 0x0D)  # stloc.0..3
# ldarg.s/ldarga.s/starg.s/ldloc.s/ldloca.s/stloc.s
_register(2, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13)

_register(1, 0x14)  # ldnull
_register(1, *range(0x15, 0x1F))  # ldc.i4.m1..ldc.i4.8 (0x15-0x1e)
_register(2, 0x1F)  # ldc.i4.s (int8)
_register(5, 0x20)  # ldc.i4 (int32)
_register(9, 0x21)  # ldc.i8 (int64)
_register(5, 0x22)  # ldc.r4 (float32)
_register(9, 0x23)  # ldc.r8 (float64)
_register(1, 0x25)  # dup
_register(1, 0x26)  # pop
_register(5, 0x27)  # jmp (inline method token)
_register(5, 0x28)  # call (inline method token)
_register(5, 0x29)  # calli (inline sig token)
_register(1, 0x2A)  # ret
_register(2, *range(0x2B, 0x38))  # br.s..blt.un.s (int8 target)
_register(5, *range(0x38, 0x45))  # br..blt.un (int32 target)
# 0x45 switch — variable length, handled separately.
_register(1, *range(0x46, 0x51))  # ldind.i1..ldind.ref
_register(1, *range(0x51, 0x58))  # stind.ref..stind.r8
_register(1, *range(0x58, 0x67))  # add..not (0x58-0x66)
_register(1, *range(0x67, 0x6F))  # conv.i1..conv.u8 (0x67-0x6e); callvirt is the separate 0x6f
_register(5, 0x6F)  # callvirt (inline method token)
_register(5, 0x70)  # cpobj (inline type token)
_register(5, 0x71)  # ldobj (inline type token)
_register(5, 0x72)  # ldstr (inline string token)
_register(5, 0x73)  # newobj (inline method token)
_register(5, 0x74)  # castclass (inline type token)
_register(5, 0x75)  # isinst (inline type token)
_register(1, 0x76)  # conv.r.un
_register(5, 0x79)  # unbox (inline type token)
_register(1, 0x7A)  # throw
_register(5, 0x7B)  # ldfld (inline field token)
_register(5, 0x7C)  # ldflda (inline field token)
_register(5, 0x7D)  # stfld (inline field token)
_register(5, 0x7E)  # ldsfld (inline field token)
_register(5, 0x7F)  # ldsflda (inline field token)
_register(5, 0x80)  # stsfld (inline field token)
_register(5, 0x81)  # stobj (inline type token)
_register(1, *range(0x82, 0x8C))  # conv.ovf.i1.un..conv.ovf.u.un (0x82-0x8b)
_register(5, 0x8C)  # box (inline type token)
_register(5, 0x8D)  # newarr (inline type token)
_register(1, 0x8E)  # ldlen
_register(5, 0x8F)  # ldelema (inline type token)
_register(1, *range(0x90, 0x9B))  # ldelem.i1..ldelem.ref
_register(1, *range(0x9B, 0xA3))  # stelem.i..stelem.ref
_register(5, 0xA3)  # ldelem (inline type token)
_register(5, 0xA4)  # stelem (inline type token)
_register(5, 0xA5)  # unbox.any (inline type token)
_register(1, *range(0xB3, 0xBB))  # conv.ovf.i1..conv.ovf.u8
_register(5, 0xC2)  # refanyval (inline type token)
_register(1, 0xC3)  # ckfinite
_register(5, 0xC6)  # mkrefany (inline type token)
_register(5, 0xD0)  # ldtoken (inline token)
_register(1, 0xD1, 0xD2, 0xD3)  # conv.u2/conv.u1/conv.i
_register(1, 0xD4, 0xD5)  # conv.ovf.i/conv.ovf.u
_register(1, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB)  # add.ovf(.un)/mul.ovf(.un)/sub.ovf(.un)
_register(1, 0xDC)  # endfinally
_register(5, 0xDD)  # leave (int32)
_register(2, 0xDE)  # leave.s (int8)
_register(1, 0xDF)  # stind.i
_register(1, 0xE0)  # conv.u

# --- two-byte opcodes (ECMA-335 III.2, Op2 space, 0xFE prefix). Encoded
# here as 0xFE00 | second_byte, per this module's own key convention. ---
_register(2, 0xFE00)  # arglist
_register(2, 0xFE01, 0xFE02, 0xFE03, 0xFE04, 0xFE05)  # ceq/cgt(.un)/clt(.un)
_register(6, 0xFE06)  # ldftn (inline method token)
_register(6, 0xFE07)  # ldvirtftn (inline method token)
# ldarg/ldarga/starg/ldloc/ldloca/stloc, wide (uint16) form
_register(4, 0xFE09, 0xFE0A, 0xFE0B, 0xFE0C, 0xFE0D, 0xFE0E)
_register(2, 0xFE0F)  # localloc
_register(2, 0xFE11)  # endfilter
_register(3, 0xFE12)  # unaligned. (uint8)
_register(2, 0xFE13)  # volatile.
_register(2, 0xFE14)  # tail.
_register(6, 0xFE15)  # initobj (inline type token)
_register(6, 0xFE16)  # constrained. (inline type token)
_register(2, 0xFE17)  # cpblk
_register(2, 0xFE18)  # initblk
_register(3, 0xFE19)  # no. (uint8)
_register(2, 0xFE1A)  # rethrow
_register(6, 0xFE1C)  # sizeof (inline type token)
_register(2, 0xFE1D)  # refanytype
_register(2, 0xFE1E)  # readonly.

# --- named constants used by cilfile.py / cil_flow.py / dotnet_resolver.py ---
NOP = 0x00
LDARG_0, LDARG_1, LDARG_2, LDARG_3 = 0x02, 0x03, 0x04, 0x05
LDLOC_0, LDLOC_1, LDLOC_2, LDLOC_3 = 0x06, 0x07, 0x08, 0x09
STLOC_0, STLOC_1, STLOC_2, STLOC_3 = 0x0A, 0x0B, 0x0C, 0x0D
LDARG_S = 0x0E
LDARGA_S = 0x0F
STARG_S = 0x10
LDLOC_S = 0x11
LDLOCA_S = 0x12
STLOC_S = 0x13
LDNULL = 0x14
LDC_I4_S = 0x1F
LDC_I4 = 0x20
LDC_I8 = 0x21
LDC_R4 = 0x22
LDC_R8 = 0x23
DUP = 0x25
POP = 0x26
JMP = 0x27
CALL = 0x28
CALLI = 0x29
RET = 0x2A
SWITCH = 0x45
CALLVIRT = 0x6F
LDSTR = 0x72
NEWOBJ = 0x73
CASTCLASS = 0x74
ISINST = 0x75
UNBOX = 0x79
THROW = 0x7A
LDFLD = 0x7B
LDFLDA = 0x7C
STFLD = 0x7D
LDSFLD = 0x7E
LDSFLDA = 0x7F
STSFLD = 0x80
BOX = 0x8C
NEWARR = 0x8D
LDLEN = 0x8E
LDELEM_REF = 0x9A
UNBOX_ANY = 0xA5
LDTOKEN = 0xD0
LEAVE = 0xDD
LEAVE_S = 0xDE
LDARG = 0xFE09
LDARGA = 0xFE0A
STARG = 0xFE0B
LDLOC = 0xFE0C
LDLOCA = 0xFE0D
STLOC = 0xFE0E
CONSTRAINED = 0xFE16
SIZEOF = 0xFE1C

# call/callvirt/newobj/calli: (pops, pushes) depends on the callee's
# decoded signature (param count, HASTHIS, void vs non-void return) — the
# caller (cil_flow.py, holding the resolved MethodDef/MemberRef signature)
# computes this, mirroring the JVM module's invoke_stack_effect.
VARIABLE_STACK_EFFECT_OPCODES = frozenset({CALL, CALLVIRT, NEWOBJ, CALLI})

# CIL's only stack-*reordering* opcodes (as opposed to opcodes that just
# change depth by a fixed amount) are dup and pop — a much smaller set than
# the JVM's dup/dup2/dup_x1/.../swap family, since CIL has separate
# argument- and local-variable slot arrays doing the work the JVM's stack
# tricks are often used for.
STACK_SHAPE_OPCODES = frozenset({DUP, POP})


def decode_opcode(code: bytes, offset: int) -> tuple[int, int] | None:
    """Returns `(opcode, opcode_byte_length)` — `opcode_byte_length` is 1
    for a one-byte opcode or 2 for a two-byte (0xFE-prefixed) opcode.
    Returns `None` if `code[offset]` is `0xFE` with no following byte."""
    if offset >= len(code):
        return None
    first = code[offset]
    if first == 0xFE:
        if offset + 1 >= len(code):
            return None
        return (0xFE00 | code[offset + 1], 2)
    return (first, 1)


def instruction_length(
    opcode: int, opcode_byte_length: int, code: bytes, offset: int
) -> int | None:
    """Returns the byte length of the instruction at `code[offset]`
    (opcode byte(s) included), or `None` if `opcode` isn't a recognized
    CIL opcode or `switch`'s operand is truncated — the caller must stop
    disassembling rather than guess."""
    if opcode in _FIXED_LENGTHS:
        return _FIXED_LENGTHS[opcode]
    if opcode == SWITCH:
        return _switch_length(code, offset, opcode_byte_length)
    return None


def _switch_length(code: bytes, offset: int, opcode_byte_length: int) -> int | None:
    count_pos = offset + opcode_byte_length
    if count_pos + 4 > len(code):
        return None
    count = int.from_bytes(code[count_pos : count_pos + 4], "little", signed=False)
    return opcode_byte_length + 4 + count * 4


# opcode -> (pops, pushes), counting *logical values* (this project only
# ever needs "how many values", never real CLR stack-slot width — see the
# JVM module's identical rationale). ECMA-335 Partition III §2's per-opcode
# stack-transition column is the source for each entry below.
_STACK_EFFECTS: dict[int, tuple[int, int]] = {}


def _register_effect(pops: int, pushes: int, *opcodes: int) -> None:
    for op in opcodes:
        _STACK_EFFECTS[op] = (pops, pushes)


_register_effect(0, 0, NOP, 0x01)  # nop/break
_register_effect(0, 1, LDARG_0, LDARG_1, LDARG_2, LDARG_3, LDARG_S, LDARG)
_register_effect(0, 1, LDLOC_0, LDLOC_1, LDLOC_2, LDLOC_3, LDLOC_S, LDLOC)
_register_effect(1, 0, STLOC_0, STLOC_1, STLOC_2, STLOC_3, STLOC_S, STLOC)
_register_effect(1, 0, STARG_S, STARG)
_register_effect(0, 1, LDARGA_S, LDARGA, LDLOCA_S, LDLOCA)  # pushes a managed pointer
_register_effect(0, 1, LDNULL)
_register_effect(0, 1, *range(0x15, 0x1F))  # ldc.i4.m1..ldc.i4.8 (0x15-0x1e)
_register_effect(0, 1, LDC_I4_S, LDC_I4, LDC_I8, LDC_R4, LDC_R8)
_register_effect(0, 0, JMP)  # tail-transfers, doesn't touch the *current* stack
_register_effect(0, 0, RET)
_register_effect(0, 0, 0x2B, 0x38)  # br.s / br (unconditional, no pop)
_register_effect(1, 0, 0x2C, 0x2D, 0x39, 0x3A)  # brfalse(.s)/brtrue(.s)
_register_effect(2, 0, *range(0x2E, 0x38))  # beq.s..blt.un.s
_register_effect(2, 0, *range(0x3B, 0x45))  # beq..blt.un
_register_effect(1, 0, SWITCH)  # pops the selector
_register_effect(1, 1, *range(0x46, 0x51))  # ldind.* (addr -> value)
_register_effect(2, 0, *range(0x51, 0x58))  # stind.* (addr, value ->)
_register_effect(2, 1, *range(0x58, 0x62))  # add/sub/mul/div(.un)/rem(.un)/and/or/xor
_register_effect(2, 1, 0x62, 0x63, 0x64)  # shl/shr/shr.un
_register_effect(1, 1, 0x65, 0x66)  # neg/not
# conv.i1..conv.u8 (callvirt at 0x6f is variable-effect, not registered here)
_register_effect(1, 1, *range(0x67, 0x6F))
_register_effect(1, 1, 0x76)  # conv.r.un
_register_effect(0, 1, LDSTR)
_register_effect(1, 1, CASTCLASS, ISINST)
_register_effect(1, 1, UNBOX)
_register_effect(1, 0, THROW)
_register_effect(1, 1, LDFLD, LDFLDA)
_register_effect(2, 0, STFLD)
_register_effect(0, 1, LDSFLD, LDSFLDA)
_register_effect(1, 0, STSFLD)
_register_effect(2, 0, 0x81)  # stobj (addr, value ->)
_register_effect(2, 0, 0x70)  # cpobj (dest addr, src addr ->)
_register_effect(1, 1, 0x71)  # ldobj (addr -> value)
_register_effect(1, 1, *range(0x82, 0x8C))  # conv.ovf.i1.un..conv.ovf.u.un (0x82-0x8b)
_register_effect(1, 1, BOX)
_register_effect(1, 1, NEWARR)  # size -> array
_register_effect(1, 1, LDLEN)
_register_effect(2, 1, 0x8F)  # ldelema (array, index -> addr)
_register_effect(2, 1, *range(0x90, 0x9B))  # ldelem.* (array, index -> value)
_register_effect(3, 0, *range(0x9B, 0xA3))  # stelem.* (array, index, value ->)
_register_effect(2, 1, 0xA3)  # ldelem (array, index -> value)
_register_effect(3, 0, 0xA4)  # stelem (array, index, value ->)
_register_effect(1, 1, UNBOX_ANY)
_register_effect(1, 1, *range(0xB3, 0xBB))  # conv.ovf.i1..conv.ovf.u8
_register_effect(1, 1, 0xC2)  # refanyval
_register_effect(1, 1, 0xC3)  # ckfinite
# mkrefany (addr -> typed reference; class token is an inline operand, not a pop)
_register_effect(1, 1, 0xC6)
_register_effect(0, 1, LDTOKEN)
_register_effect(1, 1, 0xD1, 0xD2, 0xD3)  # conv.u2/conv.u1/conv.i
_register_effect(1, 1, 0xD4, 0xD5)  # conv.ovf.i/conv.ovf.u
_register_effect(2, 1, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB)  # add.ovf(.un)/mul.ovf(.un)/sub.ovf(.un)
_register_effect(0, 0, 0xDC)  # endfinally
_register_effect(0, 0, LEAVE, LEAVE_S)
# stind.i (added after the original stind.* block at 0x51-0x57; addr, value ->)
_register_effect(2, 0, 0xDF)
_register_effect(1, 1, 0xE0)  # conv.u
_register_effect(0, 1, 0xFE00)  # arglist
_register_effect(2, 1, 0xFE01, 0xFE02, 0xFE03, 0xFE04, 0xFE05)  # ceq/cgt(.un)/clt(.un)
_register_effect(0, 1, 0xFE06)  # ldftn
_register_effect(1, 1, 0xFE07)  # ldvirtftn (obj -> fn ptr)
_register_effect(1, 1, 0xFE0F)  # localloc (size -> addr)
_register_effect(1, 0, 0xFE11)  # endfilter
# unaligned./volatile./tail./constrained./readonly. prefixes
_register_effect(0, 0, 0xFE12, 0xFE13, 0xFE14, 0xFE16, 0xFE1E)
_register_effect(1, 0, 0xFE15)  # initobj (addr ->)
_register_effect(3, 0, 0xFE17, 0xFE18)  # cpblk/initblk (dest, src/val, size ->)
_register_effect(0, 0, 0xFE19)  # no. prefix
_register_effect(0, 0, 0xFE1A)  # rethrow
_register_effect(0, 1, 0xFE1C)  # sizeof
_register_effect(1, 1, 0xFE1D)  # refanytype

# dup/pop themselves are *not* registered here with a flat count — like the
# JVM module's dup/swap family, cil_flow.py's simulator special-cases
# STACK_SHAPE_OPCODES to actually duplicate/drop the tracked top-of-stack
# entry rather than using a generic (pops, pushes) pair.


def fixed_stack_effect(opcode: int) -> tuple[int, int] | None:
    """(pops, pushes), in logical values, for every opcode whose effect
    doesn't depend on additional operand data. Returns `None` for
    `VARIABLE_STACK_EFFECT_OPCODES` (call/callvirt/newobj/calli — the
    caller has the decoded signature these need) and for `dup`/`pop`
    (`STACK_SHAPE_OPCODES` — the simulator handles these directly)."""
    return _STACK_EFFECTS.get(opcode)


def invoke_stack_effect(
    has_this_receiver: bool, argument_count: int, pushes_result: bool
) -> tuple[int, int]:
    """`has_this_receiver` is true for `callvirt` and instance `call`
    (never for `newobj`, which constructs its own receiver, or a `static`
    `call`). `argument_count` and `pushes_result` come from the callee's
    decoded `MethodDefSig`/`MethodRefSig`, which only the caller (holding
    the resolved signature) has parsed."""
    pops = argument_count + (1 if has_this_receiver else 0)
    return pops, 1 if pushes_result else 0


def newobj_stack_effect(argument_count: int) -> tuple[int, int]:
    """`newobj` pops its constructor arguments (no receiver — the new
    object doesn't exist yet) and always pushes exactly the new instance."""
    return argument_count, 1
