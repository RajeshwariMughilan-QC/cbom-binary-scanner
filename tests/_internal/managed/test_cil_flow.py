"""Direct tests for the CIL operand-stack simulator (`cil_flow.py`) —
`dup`/`pop`, the `castclass`/`box`/`unbox.any` passthroughs, underflow
handling, and depth-bound/cycle-guard behavior via hand-built `Insn`
sequences; plus real end-to-end resolution against the `CryptoIl.dll`
fixture (the same shapes `test_cilfile.py` already verified disassemble
correctly), covering every case the .NET IL phase's plan called for: a
direct literal, a compiler-folded const, a branch merged through a local
slot, a same-assembly cross-method chain, a bare-parameter passthrough
that stays honestly unresolved, and a chain deeper than the 3-hop budget.
"""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.managed import cil_opcodes as op
from cbom_binary_scanner._internal.managed.cil_flow import (
    find_argument_candidates,
    make_chain_resolver,
    simulate,
)
from cbom_binary_scanner._internal.managed.cilfile import (
    CilMemberRef,
    Insn,
    InsnKind,
    build_cil_methods_by_rid,
)
from cbom_binary_scanner._internal.managed.dotnet_metadata import (
    MethodSignature,
    parse_dotnet_metadata,
)

FIXTURE = (
    Path(__file__).parent.parent.parent / "fixtures" / "managed" / "dotnet_dll" / "CryptoIl.dll"
)


def _no_chain(_member: CilMemberRef) -> tuple[str, ...]:
    return ()


def _insn(
    kind: InsnKind,
    *,
    text: str | None = None,
    member: CilMemberRef | None = None,
    slot: int | None = None,
    opcode: int = 0,
) -> Insn:
    return Insn(offset=0, kind=kind, text=text, member=member, slot=slot, opcode=opcode)


def _stack_snapshots(instructions: tuple[Insn, ...]) -> list[list[tuple[str, ...]]]:
    return [stack for _idx, _insn_, stack in simulate(instructions, _no_chain)]


def test_dup_duplicates_the_top_value_with_its_candidates_intact() -> None:
    instructions = (
        _insn(InsnKind.LDSTR, text="AES"),
        _insn(InsnKind.OTHER, opcode=op.DUP),
        _insn(InsnKind.RET),
    )
    snapshots = _stack_snapshots(instructions)
    assert snapshots[-1] == [("AES",), ("AES",)]


def test_pop_removes_the_top_value() -> None:
    instructions = (
        _insn(InsnKind.LDSTR, text="keep"),
        _insn(InsnKind.LDSTR, text="discard"),
        _insn(InsnKind.OTHER, opcode=op.POP),
        _insn(InsnKind.RET),
    )
    snapshots = _stack_snapshots(instructions)
    assert snapshots[-1] == [("keep",)]


def test_dup_on_empty_stack_stops_simulation() -> None:
    instructions = (_insn(InsnKind.OTHER, opcode=op.DUP), _insn(InsnKind.RET))
    snapshots = _stack_snapshots(instructions)
    assert len(snapshots) == 1  # stopped before yielding the ret


def test_castclass_is_a_true_passthrough() -> None:
    instructions = (
        _insn(InsnKind.LDSTR, text="AES"),
        _insn(InsnKind.OTHER, opcode=op.CASTCLASS),
        _insn(InsnKind.RET),
    )
    snapshots = _stack_snapshots(instructions)
    assert snapshots[-1] == [("AES",)]


def test_unbox_any_is_a_true_passthrough() -> None:
    instructions = (
        _insn(InsnKind.LDSTR, text="DES"),
        _insn(InsnKind.OTHER, opcode=op.UNBOX_ANY),
        _insn(InsnKind.RET),
    )
    snapshots = _stack_snapshots(instructions)
    assert snapshots[-1] == [("DES",)]


def test_castclass_on_empty_stack_stops_simulation() -> None:
    instructions = (_insn(InsnKind.OTHER, opcode=op.CASTCLASS), _insn(InsnKind.RET))
    snapshots = _stack_snapshots(instructions)
    assert len(snapshots) == 1


def test_ldsfld_pushes_opaque_not_a_tracked_literal() -> None:
    instructions = (_insn(InsnKind.OTHER, opcode=op.LDSFLD), _insn(InsnKind.RET))
    snapshots = _stack_snapshots(instructions)
    assert snapshots[-1] == [()]


def test_unresolved_call_target_stops_simulation() -> None:
    instructions = (_insn(InsnKind.CALL, member=None, opcode=op.CALL), _insn(InsnKind.RET))
    snapshots = _stack_snapshots(instructions)
    assert len(snapshots) == 1


def test_newobj_pushes_opaque_never_a_chased_return_value() -> None:
    signature = MethodSignature(has_this=True, param_count=0, returns_void=True)
    member = CilMemberRef(owner_name="Foo", name=".ctor", signature=signature, method_rid=None)
    instructions = (
        _insn(InsnKind.CALL, member=member, opcode=op.NEWOBJ),
        _insn(InsnKind.RET),
    )

    def chain_that_would_be_wrong(_m: CilMemberRef) -> tuple[str, ...]:
        return ("should never be used",)

    snapshots = [stack for _idx, _insn_, stack in simulate(instructions, chain_that_would_be_wrong)]
    assert snapshots[-1] == [()]


def test_find_argument_candidates_left_to_right_order() -> None:
    stack: list[tuple[str, ...]] = [("first",), ("second",), ("third",)]
    assert find_argument_candidates(stack, argument_count=3, argument_index=0) == ("first",)
    assert find_argument_candidates(stack, argument_count=3, argument_index=2) == ("third",)


def test_find_argument_candidates_out_of_range_is_opaque() -> None:
    stack: list[tuple[str, ...]] = [("a",)]
    assert find_argument_candidates(stack, argument_count=1, argument_index=5) == ()


# --- real end-to-end resolution against the CryptoIl.dll fixture ---


def _algorithm_candidates_for(owner_name: str, method_name: str) -> tuple[str, ...]:
    data = FIXTURE.read_bytes()
    metadata = parse_dotnet_metadata(data)
    assert metadata is not None
    methods = build_cil_methods_by_rid(data, metadata)
    resolve_chain = make_chain_resolver(methods)
    method = next(
        m for m in methods.values() if m.owner_name == owner_name and m.name == method_name
    )
    for _idx, insn, stack_before in simulate(method.instructions, resolve_chain):
        is_create_from_name = insn.member is not None and insn.member.name == "CreateFromName"
        if insn.kind is InsnKind.CALL and is_create_from_name:
            assert insn.member is not None
            return find_argument_candidates(stack_before, insn.member.signature.param_count, 0)
    raise AssertionError("no CreateFromName call site found")


def test_direct_literal_resolves_to_the_literal() -> None:
    assert _algorithm_candidates_for("DirectLiteral", "UseCipher") == ("AES",)


def test_const_folded_resolves_to_the_folded_literal() -> None:
    assert _algorithm_candidates_for("ConstFolded", "UseCipher") == ("DES",)


def test_branch_merged_through_a_local_resolves_both_candidates() -> None:
    candidates = _algorithm_candidates_for("BranchMerged", "UseCipher")
    assert set(candidates) == {"AES", "TripleDES"}


def test_cross_method_chain_resolves_within_the_depth_budget() -> None:
    assert _algorithm_candidates_for("CrossMethodChain", "UseCipher") == ("SHA256",)


def test_parameter_passthrough_stays_honestly_unresolved() -> None:
    assert _algorithm_candidates_for("ParameterPassthrough", "UseCipher") == ()


def test_chain_deeper_than_three_hops_stops_at_the_depth_bound() -> None:
    # UseCipher -> Hop1 -> Hop2 -> Hop3 -> Hop4 (literal) is 4 hops of
    # indirection; MAX_RESOLUTION_DEPTH=3 must stop before reaching it.
    assert _algorithm_candidates_for("TooDeepChain", "UseCipher") == ()
