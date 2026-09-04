"""Direct tests for the operand-stack simulator (`flow.py`) — the dup/swap
family's real stack-manipulation semantics, underflow handling, and the
`new`/`dup`/`invokespecial <init>` object-construction idiom the simulator
exists to correctly account for. `test_resolver.py`/`test_reflection.py`/
`test_native_delegation.py` cover this indirectly through their own
call-site-resolution scenarios; these tests exercise `simulate()` and
`find_argument_candidates()` directly, including opcodes no real
`CryptoUsage.class`/BouncyCastle call site happens to use (`dup2`, `pop`,
`swap`).
"""

from __future__ import annotations

from cbom_binary_scanner._internal.managed import jvm_opcodes as op
from cbom_binary_scanner._internal.managed.classfile import Insn, InsnKind, MemberRef
from cbom_binary_scanner._internal.managed.flow import find_argument_candidates, simulate


def _no_chain(_member: MemberRef) -> tuple[str, ...]:
    return ()


def _insn(
    kind: InsnKind,
    *,
    text: str | None = None,
    member: MemberRef | None = None,
    opcode: int = 0,
) -> Insn:
    return Insn(offset=0, kind=kind, text=text, member=member, opcode=opcode)


def _stack_snapshots(instructions: tuple[Insn, ...]) -> list[list[tuple[str, ...]]]:
    return [stack for _idx, _insn, stack in simulate(instructions, _no_chain)]


def test_dup_duplicates_the_top_value_with_its_candidates_intact() -> None:
    instructions = (
        _insn(InsnKind.LDC_STRING, text="AES"),
        _insn(InsnKind.OTHER, opcode=op.DUP),
        _insn(InsnKind.ARETURN),
    )
    snapshots = _stack_snapshots(instructions)
    assert snapshots[-1] == [("AES",), ("AES",)]


def test_swap_exchanges_the_top_two_values() -> None:
    instructions = (
        _insn(InsnKind.LDC_STRING, text="first"),
        _insn(InsnKind.LDC_STRING, text="second"),
        _insn(InsnKind.OTHER, opcode=op.SWAP),
        _insn(InsnKind.ARETURN),
    )
    snapshots = _stack_snapshots(instructions)
    assert snapshots[-1] == [("second",), ("first",)]


def test_pop_removes_the_top_value() -> None:
    instructions = (
        _insn(InsnKind.LDC_STRING, text="keep"),
        _insn(InsnKind.LDC_STRING, text="discard"),
        _insn(InsnKind.OTHER, opcode=op.POP),
        _insn(InsnKind.ARETURN),
    )
    snapshots = _stack_snapshots(instructions)
    assert snapshots[-1] == [("keep",)]


def test_dup_x1_inserts_a_copy_two_down() -> None:
    instructions = (
        _insn(InsnKind.LDC_STRING, text="a"),
        _insn(InsnKind.LDC_STRING, text="b"),
        _insn(InsnKind.OTHER, opcode=op.DUP_X1),
        _insn(InsnKind.ARETURN),
    )
    snapshots = _stack_snapshots(instructions)
    assert snapshots[-1] == [("b",), ("a",), ("b",)]


def test_dup2_duplicates_the_top_two_values() -> None:
    instructions = (
        _insn(InsnKind.LDC_STRING, text="a"),
        _insn(InsnKind.LDC_STRING, text="b"),
        _insn(InsnKind.OTHER, opcode=op.DUP2),
        _insn(InsnKind.ARETURN),
    )
    snapshots = _stack_snapshots(instructions)
    assert snapshots[-1] == [("a",), ("b",), ("a",), ("b",)]


def test_dup_x2_inserts_a_copy_three_down() -> None:
    instructions = (
        _insn(InsnKind.LDC_STRING, text="a"),
        _insn(InsnKind.LDC_STRING, text="b"),
        _insn(InsnKind.LDC_STRING, text="c"),
        _insn(InsnKind.OTHER, opcode=op.DUP_X2),
        _insn(InsnKind.ARETURN),
    )
    snapshots = _stack_snapshots(instructions)
    assert snapshots[-1] == [("c",), ("a",), ("b",), ("c",)]


def test_dup2_x1_inserts_the_top_pair_three_down() -> None:
    instructions = (
        _insn(InsnKind.LDC_STRING, text="a"),
        _insn(InsnKind.LDC_STRING, text="b"),
        _insn(InsnKind.LDC_STRING, text="c"),
        _insn(InsnKind.OTHER, opcode=op.DUP2_X1),
        _insn(InsnKind.ARETURN),
    )
    snapshots = _stack_snapshots(instructions)
    assert snapshots[-1] == [("b",), ("c",), ("a",), ("b",), ("c",)]


def test_dup2_x2_inserts_the_top_pair_four_down() -> None:
    instructions = (
        _insn(InsnKind.LDC_STRING, text="a"),
        _insn(InsnKind.LDC_STRING, text="b"),
        _insn(InsnKind.LDC_STRING, text="c"),
        _insn(InsnKind.LDC_STRING, text="d"),
        _insn(InsnKind.OTHER, opcode=op.DUP2_X2),
        _insn(InsnKind.ARETURN),
    )
    snapshots = _stack_snapshots(instructions)
    assert snapshots[-1] == [("c",), ("d",), ("a",), ("b",), ("c",), ("d",)]


def test_pop2_removes_the_top_two_values() -> None:
    instructions = (
        _insn(InsnKind.LDC_STRING, text="keep"),
        _insn(InsnKind.LDC_STRING, text="a"),
        _insn(InsnKind.LDC_STRING, text="b"),
        _insn(InsnKind.OTHER, opcode=op.POP2),
        _insn(InsnKind.ARETURN),
    )
    snapshots = _stack_snapshots(instructions)
    assert snapshots[-1] == [("keep",)]


def test_stack_shape_op_underflow_stops_simulation_honestly() -> None:
    # A bare DUP with nothing on the stack — malformed/hostile input.
    instructions = (
        _insn(InsnKind.OTHER, opcode=op.DUP),
        _insn(InsnKind.LDC_STRING, text="never reached"),
    )
    yielded = list(simulate(instructions, _no_chain))
    # Only the DUP itself gets yielded (stack_before=[]); simulation stops
    # before the second instruction rather than proceeding on bad state.
    assert len(yielded) == 1


def test_generic_opcode_underflow_stops_simulation_honestly() -> None:
    # iadd (pops 2) with nothing on the stack.
    instructions = (_insn(InsnKind.OTHER, opcode=0x60), _insn(InsnKind.LDC_STRING, text="x"))
    yielded = list(simulate(instructions, _no_chain))
    assert len(yielded) == 1


def test_invokedynamic_has_no_determinable_effect_and_stops_simulation() -> None:
    instructions = (
        _insn(InsnKind.OTHER, opcode=op.INVOKEDYNAMIC),
        _insn(InsnKind.LDC_STRING, text="never reached"),
    )
    yielded = list(simulate(instructions, _no_chain))
    assert len(yielded) == 1


def test_new_dup_invokespecial_init_idiom_leaves_one_usable_reference() -> None:
    # The real bytecode shape for `new Foo()` used as a method argument:
    # new; dup; invokespecial <init>; — leaves exactly one object reference
    # on the stack afterward (the duplicate that survived the constructor
    # call consuming the receiver).
    instructions = (
        _insn(InsnKind.LDC_STRING, text="AES"),
        _insn(InsnKind.NEW, text="pkg/Foo"),
        _insn(InsnKind.OTHER, opcode=op.DUP),
        _insn(
            InsnKind.INVOKE,
            member=MemberRef("pkg/Foo", "<init>", "()V"),
            opcode=op.INVOKESPECIAL,
        ),
        _insn(
            InsnKind.INVOKE,
            member=MemberRef("pkg/Bar", "use", "(Ljava/lang/String;Lpkg/Foo;)V"),
            opcode=op.INVOKESTATIC,
        ),
    )
    snapshots = _stack_snapshots(instructions)
    stack_before_use_call = snapshots[-1]
    assert len(stack_before_use_call) == 2
    candidates = find_argument_candidates(stack_before_use_call, argument_count=2, argument_index=0)
    assert candidates == ("AES",)


def test_find_argument_candidates_out_of_range_index_returns_opaque() -> None:
    assert find_argument_candidates([("a",), ("b",)], argument_count=2, argument_index=2) == ()
    assert find_argument_candidates([("a",), ("b",)], argument_count=2, argument_index=-1) == ()


def test_find_argument_candidates_insufficient_stack_returns_opaque() -> None:
    assert find_argument_candidates([("a",)], argument_count=2, argument_index=0) == ()


def test_multianewarray_pops_its_dimension_count() -> None:
    # index bytes (2) + dimensions=2 -> pops 2 opaque values, pushes 1.
    code = bytes([op.MULTIANEWARRAY, 0x00, 0x01, 0x02])
    effect = op.multianewarray_stack_effect(code, 0)
    assert effect == (2, 1)
    instructions = (
        _insn(InsnKind.OTHER, opcode=0x03),  # iconst (dimension 1)
        _insn(InsnKind.OTHER, opcode=0x03),  # iconst (dimension 2)
        Insn(offset=0, kind=InsnKind.OTHER, opcode=op.MULTIANEWARRAY, stack_effect=effect),
        _insn(InsnKind.ARETURN),
    )
    snapshots = _stack_snapshots(instructions)
    assert snapshots[-1] == [()]  # one opaque array reference, dimensions consumed


def test_checkcast_is_a_true_passthrough_not_an_opaque_reset() -> None:
    # `(Foo) someChainedCall()` — a cast between a resolved value and its
    # use must not silently discard the value being cast.
    instructions = (
        _insn(InsnKind.LDC_STRING, text="AES"),
        _insn(InsnKind.OTHER, opcode=op.CHECKCAST),
        _insn(InsnKind.ARETURN),
    )
    snapshots = _stack_snapshots(instructions)
    assert snapshots[-1] == [("AES",)]


def test_checkcast_underflow_stops_simulation_honestly() -> None:
    instructions = (
        _insn(InsnKind.OTHER, opcode=op.CHECKCAST),
        _insn(InsnKind.LDC_STRING, text="never reached"),
    )
    yielded = list(simulate(instructions, _no_chain))
    assert len(yielded) == 1
