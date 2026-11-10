"""CIL disassembly and call-target resolution, the .NET counterpart of `classfile.py`.

Turns each method's IL into an `Insn` list, using `dotnet_metadata.py`'s rows
and `#US` heap to resolve `call`/`callvirt`/`newobj` targets and `ldstr` strings,
so `cil_flow.py` never handles raw bytes or tokens.

Never raises: unresolvable targets (including generic `MethodSpec`s) or a
truncated stream stop that method's disassembly.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum

from cbom_binary_scanner._internal.managed import cil_opcodes as op
from cbom_binary_scanner._internal.managed.dotnet_metadata import (
    CilMethodDecl,
    DotNetMetadata,
    MethodSignature,
    read_user_string,
)

# Metadata token top-byte table tags this module resolves directly.
_METHODDEF_TOKEN_TAG = 0x06
# Opcodes whose operand is a metadata token naming a method, field or type (ECMA-335 Partition
# III, operand types InlineMethod, InlineField, InlineType, InlineTok): jmp, call, callvirt,
# newobj, ldftn, ldvirtftn; ldfld, ldflda, stfld, ldsfld, ldsflda, stsfld; cpobj, ldobj, castclass,
# isinst, unbox, stobj, box, newarr, ldelema, ldelem, stelem, unbox.any, refanyval, mkrefany,
# ldtoken, initobj, constrained., sizeof.
TOKEN_OPCODES = frozenset(
    {0x27, 0x28, 0x6F, 0x73, 0xFE06, 0xFE07}
    | {0x7B, 0x7C, 0x7D, 0x7E, 0x7F, 0x80}
    | {0x70, 0x71, 0x74, 0x75, 0x79, 0x81, 0x8C, 0x8D, 0x8F, 0xA3, 0xA4, 0xA5, 0xC2, 0xC6}
    | {0xD0, 0xFE15, 0xFE16, 0xFE1C}
)
_MEMBERREF_TOKEN_TAG = 0x0A
_USER_STRING_TOKEN_TAG = 0x70


class InsnKind(Enum):
    LDSTR = "ldstr"
    CALL = "call"  # call/callvirt/newobj all resolve to a CilMemberRef
    LDARG = "ldarg"
    STARG = "starg"
    LDLOC = "ldloc"
    STLOC = "stloc"
    RET = "ret"
    LDC_I4 = "ldc_i4"  # every ldc.i4 form: `int_value`
    OTHER = "other"


@dataclass(frozen=True)
class CilMemberRef:
    owner_name: str
    name: str
    signature: MethodSignature
    # Set only for a same-assembly MethodDef whose body was captured —
    # cil_flow.py's chain resolver may recurse into it. `None` for any
    # external MemberRef target (no body available) or a MethodDef with
    # no body (abstract/extern/P-Invoke) — both honest recursion stops.
    method_rid: int | None
    owner_namespace: str = ""  # the declaring type's namespace ("" when unknown)


@dataclass(frozen=True)
class Insn:
    offset: int
    kind: InsnKind
    opcode: int
    text: str | None = None  # LDSTR literal
    member: CilMemberRef | None = None  # CALL — None means resolution failed, an honest gap
    slot: int | None = None  # LDARG/STARG/LDLOC/STLOC slot index
    int_value: int | None = None  # LDC_I4 only
    # Absolute IL offsets this instruction may branch to, and whether control cannot
    # fall through to the next instruction (br, leave, ret, throw). cil_flow.py merges
    # the operand stack at join points with these.
    branch_targets: tuple[int, ...] = ()
    ends_flow: bool = False
    # The metadata token operand of an instruction that names a method, field or type (ECMA-335
    # Partition III: InlineMethod / InlineField / InlineType / InlineTok): what the code can
    # reach, for reachability (managed/class_reach.py, dossier 0027).
    token: int | None = None


@dataclass(frozen=True)
class CilMethod:
    owner_namespace: str
    owner_name: str
    name: str
    signature: MethodSignature
    local_count: int
    instructions: tuple[Insn, ...]


def _resolve_call_target(metadata: DotNetMetadata, token: int) -> CilMemberRef | None:
    table = (token >> 24) & 0xFF
    rid = token & 0x00FFFFFF
    if table == _METHODDEF_TOKEN_TAG:
        decl = metadata.methods_by_rid.get(rid)
        if decl is None:
            return None
        return CilMemberRef(
            owner_name=decl.owner_name,
            name=decl.name,
            signature=decl.signature,
            method_rid=rid if decl.il is not None else None,
            owner_namespace=decl.owner_namespace,
        )
    if table == _MEMBERREF_TOKEN_TAG:
        row = metadata.member_refs_by_rid.get(rid)
        if row is None or row.signature is None:
            return None
        return CilMemberRef(
            owner_name=row.owner_name,
            name=row.name,
            signature=row.signature,
            method_rid=None,
            owner_namespace=row.owner_namespace,
        )
    return None  # MethodSpec (generic instantiation) or anything else — out of scope


def _read_u16(code: bytes, pos: int) -> int | None:
    if pos + 2 > len(code):
        return None
    return code[pos] | (code[pos + 1] << 8)


def _read_u32(code: bytes, pos: int) -> int | None:
    if pos + 4 > len(code):
        return None
    return code[pos] | (code[pos + 1] << 8) | (code[pos + 2] << 16) | (code[pos + 3] << 24)


def _disassemble(data: bytes, metadata: DotNetMetadata, code: bytes) -> tuple[Insn, ...]:
    instructions: list[Insn] = []
    offset = 0
    while offset < len(code):
        decoded = op.decode_opcode(code, offset)
        if decoded is None:
            break
        opcode, opcode_len = decoded
        length = op.instruction_length(opcode, opcode_len, code, offset)
        if length is None:
            break
        insn = _decode(data, metadata, code, offset, opcode, opcode_len)
        if opcode in TOKEN_OPCODES:
            token = _read_u32(code, offset + opcode_len)
            if token is not None:
                insn = replace(insn, token=token)
        targets, ends = _branch_info(opcode, opcode_len, code, offset, length)
        if targets or ends:
            insn = replace(insn, branch_targets=targets, ends_flow=ends)
        instructions.append(insn)
        offset += length
    return tuple(instructions)


_LDC_I4_M1, _LDC_I4_0, _LDC_I4_8 = 0x15, 0x16, 0x1E
_BR_S, _BLT_UN_S, _BR, _BLT_UN = 0x2B, 0x37, 0x38, 0x44  # br.s .. blt.un.s, br .. blt.un
_ENDFINALLY = 0xDC
_RETHROW = 0xFE1A


def _branch_info(
    opcode: int, opcode_len: int, code: bytes, offset: int, length: int
) -> tuple[tuple[int, ...], bool]:
    """`(branch targets, cannot fall through)` for one instruction.

    Offsets are relative to the instruction's end; targets outside the body are dropped."""
    end = offset + length
    size = len(code)
    operand_pos = offset + opcode_len
    if _BR_S <= opcode <= _BLT_UN_S or opcode == op.LEAVE_S:
        if operand_pos >= size:
            return (), False
        target = end + int.from_bytes(code[operand_pos : operand_pos + 1], "little", signed=True)
        unconditional = opcode in (_BR_S, op.LEAVE_S)
        return ((target,) if 0 <= target < size else ()), unconditional
    if _BR <= opcode <= _BLT_UN or opcode == op.LEAVE:
        if operand_pos + 4 > size:
            return (), False
        target = end + int.from_bytes(code[operand_pos : operand_pos + 4], "little", signed=True)
        unconditional = opcode in (_BR, op.LEAVE)
        return ((target,) if 0 <= target < size else ()), unconditional
    if opcode == op.SWITCH:
        count = (
            int.from_bytes(code[operand_pos : operand_pos + 4], "little")
            if operand_pos + 4 <= size
            else 0
        )
        targets = []
        for i in range(count):
            at = operand_pos + 4 + 4 * i
            if at + 4 > size:
                break
            target = end + int.from_bytes(code[at : at + 4], "little", signed=True)
            if 0 <= target < size:
                targets.append(target)
        return tuple(targets), False  # a switch that matches nothing falls through
    return (), opcode in (op.RET, op.THROW, _ENDFINALLY, _RETHROW)


def _decode(
    data: bytes, metadata: DotNetMetadata, code: bytes, offset: int, opcode: int, opcode_len: int
) -> Insn:
    # One dispatch branch per opcode family — mirrors classfile.py's own `_decode`.
    operand_pos = offset + opcode_len

    if opcode in (op.LDARG_0, op.LDARG_1, op.LDARG_2, op.LDARG_3):
        return Insn(offset, InsnKind.LDARG, opcode, slot=opcode - op.LDARG_0)
    if opcode == op.LDARG_S:
        slot = code[operand_pos] if operand_pos < len(code) else None
        return Insn(offset, InsnKind.LDARG, opcode, slot=slot)
    if opcode == op.LDARG:
        return Insn(offset, InsnKind.LDARG, opcode, slot=_read_u16(code, operand_pos))
    if opcode == op.STARG_S:
        slot = code[operand_pos] if operand_pos < len(code) else None
        return Insn(offset, InsnKind.STARG, opcode, slot=slot)
    if opcode == op.STARG:
        return Insn(offset, InsnKind.STARG, opcode, slot=_read_u16(code, operand_pos))

    if opcode in (op.LDLOC_0, op.LDLOC_1, op.LDLOC_2, op.LDLOC_3):
        return Insn(offset, InsnKind.LDLOC, opcode, slot=opcode - op.LDLOC_0)
    if opcode == op.LDLOC_S:
        slot = code[operand_pos] if operand_pos < len(code) else None
        return Insn(offset, InsnKind.LDLOC, opcode, slot=slot)
    if opcode == op.LDLOC:
        return Insn(offset, InsnKind.LDLOC, opcode, slot=_read_u16(code, operand_pos))
    if opcode in (op.STLOC_0, op.STLOC_1, op.STLOC_2, op.STLOC_3):
        return Insn(offset, InsnKind.STLOC, opcode, slot=opcode - op.STLOC_0)
    if opcode == op.STLOC_S:
        slot = code[operand_pos] if operand_pos < len(code) else None
        return Insn(offset, InsnKind.STLOC, opcode, slot=slot)
    if opcode == op.STLOC:
        return Insn(offset, InsnKind.STLOC, opcode, slot=_read_u16(code, operand_pos))

    if opcode == op.LDSTR:
        token = _read_u32(code, operand_pos)
        text = None
        if token is not None and (token >> 24) & 0xFF == _USER_STRING_TOKEN_TAG:
            text = read_user_string(data, metadata.user_strings_offset, token & 0x00FFFFFF)
        return Insn(offset, InsnKind.LDSTR, opcode, text=text)

    if opcode in (op.CALL, op.CALLVIRT, op.NEWOBJ):
        token = _read_u32(code, operand_pos)
        member = _resolve_call_target(metadata, token) if token is not None else None
        return Insn(offset, InsnKind.CALL, opcode, member=member)

    if opcode == op.RET:
        return Insn(offset, InsnKind.RET, opcode)
    if _LDC_I4_M1 <= opcode <= _LDC_I4_8:
        return Insn(offset, InsnKind.LDC_I4, opcode, int_value=opcode - _LDC_I4_0)
    if opcode == op.LDC_I4_S and operand_pos < len(code):
        value = code[operand_pos]
        return Insn(
            offset, InsnKind.LDC_I4, opcode, int_value=value - 256 if value > 127 else value
        )
    if opcode == op.LDC_I4:
        raw = _read_u32(code, operand_pos)
        if raw is not None:
            return Insn(
                offset,
                InsnKind.LDC_I4,
                opcode,
                int_value=raw - (1 << 32) if raw & 0x80000000 else raw,
            )

    return Insn(offset, InsnKind.OTHER, opcode)


def build_cil_method(
    data: bytes, metadata: DotNetMetadata, decl: CilMethodDecl
) -> CilMethod | None:
    """Disassemble `decl`'s body; `None` if it has none (abstract, extern, P/Invoke, bad header)."""
    if decl.il is None:
        return None
    return CilMethod(
        owner_namespace=decl.owner_namespace,
        owner_name=decl.owner_name,
        name=decl.name,
        signature=decl.signature,
        local_count=decl.local_count,
        instructions=_disassemble(data, metadata, decl.il),
    )


def build_cil_methods_by_rid(data: bytes, metadata: DotNetMetadata) -> dict[int, CilMethod]:
    methods: dict[int, CilMethod] = {}
    for rid, decl in metadata.methods_by_rid.items():
        built = build_cil_method(data, metadata, decl)
        if built is not None:
            methods[rid] = built
    return methods
