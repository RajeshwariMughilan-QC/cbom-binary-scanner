from __future__ import annotations

from cbom_binary_scanner._internal.managed import cil_opcodes as op

# One-byte opcodes ECMA-335 leaves unassigned/reserved — excluded from the
# exhaustive completeness sweep below the same way the JVM module's own
# test excludes its three genuinely-variable-length opcodes.
_UNUSED_ONE_BYTE = frozenset(
    {0x24, 0x77, 0x78}
    | set(range(0xA6, 0xB3))
    | set(range(0xBB, 0xC2))
    | {0xC4, 0xC5}
    | set(range(0xC7, 0xD0))
    | set(range(0xE1, 0xFE))  # includes the never-standardized prefix1..prefixref slots
    | {0xFF}
)
_UNUSED_TWO_BYTE = frozenset({0xFE08, 0xFE10, 0xFE1B})


def _one_byte_range() -> range:
    return range(0x00, 0xE1)  # 0x00..0xe0 inclusive


def _two_byte_range() -> range:
    return range(0xFE00, 0xFE1F)  # 0xfe00..0xfe1e inclusive


def test_decode_opcode_one_byte() -> None:
    assert op.decode_opcode(bytes([op.LDSTR, 0, 0, 0, 0]), 0) == (op.LDSTR, 1)


def test_decode_opcode_two_byte() -> None:
    code = bytes([0xFE, 0x01])  # ceq
    assert op.decode_opcode(code, 0) == (0xFE01, 2)


def test_decode_opcode_truncated_prefix_returns_none() -> None:
    assert op.decode_opcode(bytes([0xFE]), 0) is None


def test_decode_opcode_out_of_bounds_returns_none() -> None:
    assert op.decode_opcode(b"", 0) is None


def test_ldstr_is_five_bytes() -> None:
    code = bytes([op.LDSTR]) + (0x70000001).to_bytes(4, "little")
    assert op.instruction_length(op.LDSTR, 1, code, 0) == 5


def test_call_is_five_bytes() -> None:
    code = bytes([op.CALL, 0, 0, 0, 0])
    assert op.instruction_length(op.CALL, 1, code, 0) == 5


def test_callvirt_is_five_bytes() -> None:
    code = bytes([op.CALLVIRT, 0, 0, 0, 0])
    assert op.instruction_length(op.CALLVIRT, 1, code, 0) == 5


def test_newobj_is_five_bytes() -> None:
    code = bytes([op.NEWOBJ, 0, 0, 0, 0])
    assert op.instruction_length(op.NEWOBJ, 1, code, 0) == 5


def test_ldarg_s_is_two_bytes() -> None:
    code = bytes([op.LDARG_S, 0x02])
    assert op.instruction_length(op.LDARG_S, 1, code, 0) == 2


def test_two_byte_ldarg_is_four_bytes() -> None:
    # ldarg (wide form): 0xfe 0x09 + uint16 index.
    code = bytes([0xFE, 0x09, 0x0A, 0x00])
    opcode, opcode_len = op.decode_opcode(code, 0)  # type: ignore[misc]
    assert op.instruction_length(opcode, opcode_len, code, 0) == 4


def test_unaligned_prefix_is_three_bytes() -> None:
    code = bytes([0xFE, 0x12, 0x01])
    assert op.instruction_length(0xFE12, 2, code, 0) == 3


def test_switch_length_with_three_targets() -> None:
    count = (3).to_bytes(4, "little")
    targets = (0).to_bytes(4, "little", signed=True) * 3
    code = bytes([op.SWITCH]) + count + targets
    assert op.instruction_length(op.SWITCH, 1, code, 0) == len(code)


def test_switch_truncated_count_returns_none() -> None:
    code = bytes([op.SWITCH, 0x01, 0x00])
    assert op.instruction_length(op.SWITCH, 1, code, 0) is None


def test_unassigned_one_byte_opcode_returns_none() -> None:
    assert op.instruction_length(0x24, 1, bytes([0x24]), 0) is None


def test_unassigned_two_byte_opcode_returns_none() -> None:
    code = bytes([0xFE, 0x08])
    assert op.instruction_length(0xFE08, 2, code, 0) is None


def test_fixed_length_covers_every_assigned_opcode() -> None:
    missing_one_byte = [
        code
        for code in _one_byte_range()
        if code not in _UNUSED_ONE_BYTE
        and code != op.SWITCH
        and op.instruction_length(code, 1, bytes([code, 0, 0, 0, 0, 0, 0, 0, 0]), 0) is None
    ]
    assert missing_one_byte == []

    missing_two_byte = [
        code
        for code in _two_byte_range()
        if code not in _UNUSED_TWO_BYTE
        and op.instruction_length(code, 2, bytes([0xFE, code & 0xFF, 0, 0, 0, 0, 0, 0]), 0) is None
    ]
    assert missing_two_byte == []


def test_fixed_stack_effect_covers_every_opcode_not_needing_extra_data() -> None:
    variable = op.VARIABLE_STACK_EFFECT_OPCODES | op.STACK_SHAPE_OPCODES

    missing_one_byte = [
        code
        for code in _one_byte_range()
        if code not in _UNUSED_ONE_BYTE
        and code not in variable
        and code != op.SWITCH  # registered explicitly below; still present in the table
        and op.fixed_stack_effect(code) is None
    ]
    assert missing_one_byte == []

    missing_two_byte = [
        code
        for code in _two_byte_range()
        if code not in _UNUSED_TWO_BYTE
        and code not in variable
        and op.fixed_stack_effect(code) is None
    ]
    assert missing_two_byte == []


def test_switch_pops_the_selector() -> None:
    assert op.fixed_stack_effect(op.SWITCH) == (1, 0)


def test_ldstr_pushes_one_value() -> None:
    assert op.fixed_stack_effect(op.LDSTR) == (0, 1)


def test_dup_and_pop_have_no_fixed_effect() -> None:
    assert op.fixed_stack_effect(op.DUP) is None
    assert op.fixed_stack_effect(op.POP) is None


def test_call_family_has_no_fixed_effect() -> None:
    assert op.fixed_stack_effect(op.CALL) is None
    assert op.fixed_stack_effect(op.CALLVIRT) is None
    assert op.fixed_stack_effect(op.NEWOBJ) is None
    assert op.fixed_stack_effect(op.CALLI) is None


def test_castclass_is_a_one_for_one_passthrough_shape() -> None:
    assert op.fixed_stack_effect(op.CASTCLASS) == (1, 1)


def test_invoke_stack_effect_static_no_receiver() -> None:
    result = op.invoke_stack_effect(has_this_receiver=False, argument_count=2, pushes_result=True)
    assert result == (2, 1)


def test_invoke_stack_effect_instance_call_has_receiver() -> None:
    result = op.invoke_stack_effect(has_this_receiver=True, argument_count=1, pushes_result=False)
    assert result == (2, 0)


def test_newobj_stack_effect_never_pops_a_receiver() -> None:
    assert op.newobj_stack_effect(argument_count=2) == (2, 1)
    assert op.newobj_stack_effect(argument_count=0) == (0, 1)
