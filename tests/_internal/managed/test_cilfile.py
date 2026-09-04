"""Tests against the real `CryptoIl.dll` fixture (see
test_dotnet_metadata.py's `CIL_FIXTURE` docstring) — cilfile.py's
disassembly output is checked directly against the ground-truth IL bytes
already verified there via `System.Reflection.Metadata`."""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.managed.cil_opcodes import (
    CALL,
    CALLVIRT,
    LDARG,
    LDARG_S,
    LDARGA_S,
    LDLOC,
    LDLOC_S,
    LDSTR,
    POP,
    RET,
    STARG,
    STARG_S,
    STLOC,
    STLOC_S,
)
from cbom_binary_scanner._internal.managed.cilfile import (
    CilMethod,
    InsnKind,
    _decode,
    _disassemble,
    build_cil_method,
    build_cil_methods_by_rid,
)
from cbom_binary_scanner._internal.managed.dotnet_metadata import (
    DotNetMetadata,
    parse_dotnet_metadata,
)

FIXTURE = (
    Path(__file__).parent.parent.parent / "fixtures" / "managed" / "dotnet_dll" / "CryptoIl.dll"
)


def _methods_by_name(data: bytes) -> dict[tuple[str, str], CilMethod]:
    metadata = parse_dotnet_metadata(data)
    assert metadata is not None
    methods = build_cil_methods_by_rid(data, metadata)
    return {(m.owner_name, m.name): m for m in methods.values()}


def test_direct_literal_disassembles_to_ldstr_call_pop_ret() -> None:
    data = FIXTURE.read_bytes()
    method = _methods_by_name(data)[("DirectLiteral", "UseCipher")]
    kinds = [insn.kind for insn in method.instructions]
    assert kinds == [InsnKind.LDSTR, InsnKind.CALL, InsnKind.OTHER, InsnKind.RET]
    ldstr, call, pop, ret = method.instructions
    assert ldstr.text == "AES"
    assert call.opcode == CALL
    assert call.member is not None
    assert call.member.owner_name == "CryptoConfig"
    assert call.member.name == "CreateFromName"
    assert call.member.signature.has_this is False
    assert call.member.signature.param_count == 1
    assert call.member.signature.returns_void is False
    assert call.member.method_rid is None  # external BCL target, no body to recurse into
    assert pop.opcode == POP
    assert ret.opcode == RET


def test_const_folded_ldstr_is_a_literal_too() -> None:
    data = FIXTURE.read_bytes()
    method = _methods_by_name(data)[("ConstFolded", "UseCipher")]
    ldstr = method.instructions[0]
    assert ldstr.kind == InsnKind.LDSTR
    assert ldstr.text == "DES"


def test_branch_merged_uses_local_slot_store_and_load() -> None:
    data = FIXTURE.read_bytes()
    method = _methods_by_name(data)[("BranchMerged", "UseCipher")]
    kinds = [insn.kind for insn in method.instructions]
    # ldarg.1 brfalse.s ldstr("AES") stloc.0 br.s ldstr("TripleDES") stloc.0
    # ldloc.0 call(CreateFromName) pop ret
    assert kinds == [
        InsnKind.LDARG,  # ldarg.1
        InsnKind.OTHER,  # brfalse.s
        InsnKind.LDSTR,
        InsnKind.STLOC,
        InsnKind.OTHER,  # br.s
        InsnKind.LDSTR,
        InsnKind.STLOC,
        InsnKind.LDLOC,
        InsnKind.CALL,
        InsnKind.OTHER,  # pop
        InsnKind.RET,
    ]
    literals = [insn.text for insn in method.instructions if insn.kind == InsnKind.LDSTR]
    assert literals == ["AES", "TripleDES"]
    stloc_slots = {insn.slot for insn in method.instructions if insn.kind == InsnKind.STLOC}
    assert stloc_slots == {0}
    ldloc_slots = {insn.slot for insn in method.instructions if insn.kind == InsnKind.LDLOC}
    assert ldloc_slots == {0}


def test_cross_method_call_targets_resolve_to_same_assembly_method_rids() -> None:
    data = FIXTURE.read_bytes()
    metadata = parse_dotnet_metadata(data)
    assert metadata is not None
    methods = build_cil_methods_by_rid(data, metadata)
    use_cipher = _methods_by_name(data)[("CrossMethodChain", "UseCipher")]
    call_insns = [insn for insn in use_cipher.instructions if insn.kind == InsnKind.CALL]
    assert len(call_insns) == 2
    get_algorithm_name_call, create_from_name_call = call_insns
    assert get_algorithm_name_call.member is not None
    assert get_algorithm_name_call.member.name == "GetAlgorithmName"
    assert get_algorithm_name_call.member.method_rid is not None
    assert get_algorithm_name_call.member.method_rid in methods
    assert create_from_name_call.member is not None
    assert create_from_name_call.member.method_rid is None


def test_parameter_passthrough_ldarg_slot_is_one_not_zero() -> None:
    # Instance method: ldarg.0 is `this`; ldarg.1 is the first real parameter.
    data = FIXTURE.read_bytes()
    method = _methods_by_name(data)[("ParameterPassthrough", "UseCipher")]
    ldarg = method.instructions[0]
    assert ldarg.kind == InsnKind.LDARG
    assert ldarg.slot == 1


def test_too_deep_chain_every_hop_resolves_to_a_bodied_method_rid() -> None:
    data = FIXTURE.read_bytes()
    metadata = parse_dotnet_metadata(data)
    assert metadata is not None
    methods = build_cil_methods_by_rid(data, metadata)
    by_name = {(m.owner_name, m.name): m for m in methods.values()}
    for caller, callee in (
        ("UseCipher", "Hop1"),
        ("Hop1", "Hop2"),
        ("Hop2", "Hop3"),
        ("Hop3", "Hop4"),
    ):
        method = by_name[("TooDeepChain", caller)]
        calls = [insn for insn in method.instructions if insn.kind == InsnKind.CALL]
        target = next(c for c in calls if c.member is not None and c.member.name == callee)
        assert target.member is not None
        assert target.member.method_rid is not None


def test_build_cil_method_returns_none_for_a_real_abstract_method() -> None:
    # AbstractCipher.UseCipher (RVA 0, ground-truth confirmed) — no IL body
    # to disassemble.
    data = FIXTURE.read_bytes()
    metadata = parse_dotnet_metadata(data)
    assert metadata is not None
    decl = next(m for m in metadata.methods_by_rid.values() if m.owner_name == "AbstractCipher")
    assert build_cil_method(data, metadata, decl) is None


def test_build_cil_methods_by_rid_excludes_the_abstract_method() -> None:
    # AbstractCipher has two MethodDef rows: the abstract `UseCipher`
    # (RVA 0, no body) and a real, compiler-generated `.ctor` (has a
    # body) — only the former should be missing from the built dict.
    data = FIXTURE.read_bytes()
    metadata = parse_dotnet_metadata(data)
    assert metadata is not None
    methods = build_cil_methods_by_rid(data, metadata)
    names = {(m.owner_name, m.name) for m in methods.values()}
    assert ("AbstractCipher", "UseCipher") not in names
    assert ("AbstractCipher", ".ctor") in names


_EMPTY_METADATA = DotNetMetadata(type_references=(), type_definitions=())


def test_callvirt_opcode_is_recognized_as_call_kind() -> None:
    # None of this fixture's own call sites use callvirt (CreateFromName is
    # static, and the private helper calls are non-virtual `call`s) — this
    # confirms the opcode-family dispatch itself, independent of the fixture.
    code = bytes([CALLVIRT, 0, 0, 0, 0])
    insn = _decode(b"", _EMPTY_METADATA, code, 0, CALLVIRT, 1)
    assert insn.kind == InsnKind.CALL
    assert insn.member is None  # token 0 resolves to nothing — an honest gap, not a crash


def test_ldstr_with_non_user_string_token_tag_yields_no_text() -> None:
    # Top byte 0x02 (Field table) instead of 0x70 — malformed/hostile input.
    code = bytes([LDSTR]) + (0x02000001).to_bytes(4, "little")
    insn = _decode(b"", _EMPTY_METADATA, code, 0, LDSTR, 1)
    assert insn.kind == InsnKind.LDSTR
    assert insn.text is None


def test_ldarg_short_form_reads_operand_byte() -> None:
    code = bytes([LDARG_S, 0x07])
    insn = _decode(b"", _EMPTY_METADATA, code, 0, LDARG_S, 1)
    assert insn.kind == InsnKind.LDARG
    assert insn.slot == 7


def test_ldarg_short_form_truncated_operand_yields_no_slot() -> None:
    code = bytes([LDARG_S])
    insn = _decode(b"", _EMPTY_METADATA, code, 0, LDARG_S, 1)
    assert insn.kind == InsnKind.LDARG
    assert insn.slot is None


def test_ldarg_wide_form_reads_u16_operand() -> None:
    code = bytes([0xFE, 0x09, 0x0A, 0x01])  # slot 0x010A
    insn = _decode(b"", _EMPTY_METADATA, code, 0, LDARG, 2)
    assert insn.kind == InsnKind.LDARG
    assert insn.slot == 0x010A


def test_ldarga_short_form_is_opaque_not_a_tracked_load() -> None:
    # Taking an argument's address pushes a pointer, not the slot's own
    # tracked value — treated as InsnKind.OTHER (opaque), never LDARG.
    code = bytes([LDARGA_S, 0x01])
    insn = _decode(b"", _EMPTY_METADATA, code, 0, LDARGA_S, 1)
    assert insn.kind == InsnKind.OTHER


def test_starg_short_form_reads_operand_byte() -> None:
    code = bytes([STARG_S, 0x02])
    insn = _decode(b"", _EMPTY_METADATA, code, 0, STARG_S, 1)
    assert insn.kind == InsnKind.STARG
    assert insn.slot == 2


def test_starg_wide_form_reads_u16_operand() -> None:
    code = bytes([0xFE, 0x0B, 0x05, 0x00])
    insn = _decode(b"", _EMPTY_METADATA, code, 0, STARG, 2)
    assert insn.kind == InsnKind.STARG
    assert insn.slot == 5


def test_ldloc_short_form_reads_operand_byte() -> None:
    code = bytes([LDLOC_S, 0x03])
    insn = _decode(b"", _EMPTY_METADATA, code, 0, LDLOC_S, 1)
    assert insn.kind == InsnKind.LDLOC
    assert insn.slot == 3


def test_ldloc_wide_form_reads_u16_operand() -> None:
    code = bytes([0xFE, 0x0C, 0x09, 0x00])
    insn = _decode(b"", _EMPTY_METADATA, code, 0, LDLOC, 2)
    assert insn.kind == InsnKind.LDLOC
    assert insn.slot == 9


def test_stloc_short_form_reads_operand_byte() -> None:
    code = bytes([STLOC_S, 0x04])
    insn = _decode(b"", _EMPTY_METADATA, code, 0, STLOC_S, 1)
    assert insn.kind == InsnKind.STLOC
    assert insn.slot == 4


def test_stloc_wide_form_reads_u16_operand() -> None:
    code = bytes([0xFE, 0x0E, 0x08, 0x00])
    insn = _decode(b"", _EMPTY_METADATA, code, 0, STLOC, 2)
    assert insn.kind == InsnKind.STLOC
    assert insn.slot == 8


def test_disassemble_a_truncated_call_token_yields_an_unresolved_member() -> None:
    # `call`'s declared length (5) exceeds what's actually left in the
    # buffer — the instruction is still appended (never a crash), but its
    # token can't be read, so `member` is `None`: an honest gap for
    # cil_flow.py's simulator to stop on, not a guess.
    code = bytes([CALL, 0x00, 0x00])
    instructions = _disassemble(b"", _EMPTY_METADATA, code)
    assert len(instructions) == 1
    assert instructions[0].kind == InsnKind.CALL
    assert instructions[0].member is None


def test_disassemble_stops_at_an_unrecognized_opcode() -> None:
    code = bytes([RET, 0x24])  # 0x24 is a reserved/unassigned one-byte opcode
    instructions = _disassemble(b"", _EMPTY_METADATA, code)
    assert len(instructions) == 1
    assert instructions[0].kind == InsnKind.RET
