from __future__ import annotations

from cbom_binary_scanner._internal.managed import jvm_opcodes as op


def test_ldc_is_two_bytes() -> None:
    assert op.instruction_length(op.LDC, b"\x12\x05", 0) == 2


def test_ldc_w_is_three_bytes() -> None:
    assert op.instruction_length(op.LDC_W, b"\x13\x00\x05", 0) == 3


def test_invokeinterface_is_five_bytes() -> None:
    code = bytes([op.INVOKEINTERFACE, 0x00, 0x01, 0x01, 0x00])
    assert op.instruction_length(op.INVOKEINTERFACE, code, 0) == 5


def test_wide_iinc_is_six_bytes() -> None:
    code = bytes([op.WIDE, op.IINC, 0x00, 0x01, 0x00, 0x01])
    assert op.instruction_length(op.WIDE, code, 0) == 6


def test_wide_load_store_is_four_bytes() -> None:
    code = bytes([op.WIDE, op.ASTORE, 0x00, 0x05])
    assert op.instruction_length(op.WIDE, code, 0) == 4


def test_wide_truncated_returns_none() -> None:
    code = bytes([op.WIDE])
    assert op.instruction_length(op.WIDE, code, 0) is None


def test_unassigned_opcode_returns_none() -> None:
    assert op.instruction_length(0xFF, b"\xff", 0) is None


def test_tableswitch_length_with_three_entries() -> None:
    # tableswitch at offset 0: 1 opcode byte + 3 padding bytes to reach the
    # 4-byte boundary, then default(4) low(4) high(4) + 3 jump offsets(4 each).
    padding = b"\x00\x00\x00"
    default_ = (0).to_bytes(4, "big")
    low = (0).to_bytes(4, "big", signed=True)
    high = (2).to_bytes(4, "big", signed=True)
    entries = (0).to_bytes(4, "big") * 3
    code = bytes([op.TABLESWITCH]) + padding + default_ + low + high + entries
    assert op.instruction_length(op.TABLESWITCH, code, 0) == len(code)


def test_tableswitch_inverted_bounds_returns_none() -> None:
    padding = b"\x00\x00\x00"
    default_ = (0).to_bytes(4, "big")
    low = (5).to_bytes(4, "big", signed=True)
    high = (1).to_bytes(4, "big", signed=True)  # high < low — malformed
    code = bytes([op.TABLESWITCH]) + padding + default_ + low + high
    assert op.instruction_length(op.TABLESWITCH, code, 0) is None


def test_lookupswitch_length_with_two_pairs() -> None:
    padding = b"\x00\x00\x00"
    default_ = (0).to_bytes(4, "big")
    npairs = (2).to_bytes(4, "big", signed=True)
    pairs = (0).to_bytes(4, "big") * 4  # 2 pairs * (match, offset)
    code = bytes([op.LOOKUPSWITCH]) + padding + default_ + npairs + pairs
    assert op.instruction_length(op.LOOKUPSWITCH, code, 0) == len(code)


def test_lookupswitch_negative_npairs_returns_none() -> None:
    padding = b"\x00\x00\x00"
    default_ = (0).to_bytes(4, "big")
    npairs = (-1).to_bytes(4, "big", signed=True)
    code = bytes([op.LOOKUPSWITCH]) + padding + default_ + npairs
    assert op.instruction_length(op.LOOKUPSWITCH, code, 0) is None


def test_tableswitch_alignment_depends_on_offset() -> None:
    # Placing the opcode at offset 1 shifts the required padding.
    padding = b"\x00\x00"  # offset+1=2, needs 2 bytes to reach next multiple of 4
    default_ = (0).to_bytes(4, "big")
    low = (0).to_bytes(4, "big", signed=True)
    high = (0).to_bytes(4, "big", signed=True)  # high == low -> exactly one entry
    entry = (0).to_bytes(4, "big")
    code = b"\x00" + bytes([op.TABLESWITCH]) + padding + default_ + low + high + entry
    assert op.instruction_length(op.TABLESWITCH, code, 1) == 1 + 2 + 12 + 4


def test_fixed_length_covers_every_documented_standard_opcode() -> None:
    # Every opcode 0x00-0xc9 except the three genuinely variable-length ones
    # must be in the fixed table — an omission would silently desync the
    # disassembler on real bytecode using that opcode.
    variable = {op.TABLESWITCH, op.LOOKUPSWITCH, op.WIDE}
    missing = [
        code
        for code in range(0x00, 0xCA)
        if code not in variable and op.instruction_length(code, bytes([code]), 0) is None
    ]
    assert missing == []


def test_fixed_stack_effect_covers_every_opcode_not_needing_extra_data() -> None:
    # Every opcode 0x00-0xc9 except invoke*/multianewarray (need descriptor/
    # dimension data only the caller has) and wide (needs the following
    # byte) must have a fixed stack effect — a gap here would silently
    # desync depth accounting for real bytecode using that opcode.
    variable = op.VARIABLE_STACK_EFFECT_OPCODES | {op.WIDE}
    missing = [
        code
        for code in range(0x00, 0xCA)
        if code not in variable and op.fixed_stack_effect(code) is None
    ]
    assert missing == []


def test_ldc_pushes_one_value() -> None:
    assert op.fixed_stack_effect(op.LDC) == (0, 1)


def test_binary_arithmetic_pops_two_pushes_one() -> None:
    assert op.fixed_stack_effect(0x60) == (2, 1)  # iadd


def test_dup_reports_net_positive_one() -> None:
    assert op.fixed_stack_effect(op.DUP) == (0, 1)


def test_swap_reports_net_zero() -> None:
    assert op.fixed_stack_effect(op.SWAP) == (0, 0)


def test_checkcast_is_a_one_for_one_passthrough_shape() -> None:
    assert op.fixed_stack_effect(op.CHECKCAST) == (1, 1)


def test_invoke_opcodes_have_no_fixed_effect() -> None:
    assert op.fixed_stack_effect(op.INVOKESTATIC) is None
    assert op.fixed_stack_effect(op.INVOKEVIRTUAL) is None
    assert op.fixed_stack_effect(op.MULTIANEWARRAY) is None


def test_invoke_stack_effect_static_no_receiver() -> None:
    result = op.invoke_stack_effect(has_this_receiver=False, argument_count=2, pushes_result=True)
    assert result == (2, 1)


def test_invoke_stack_effect_virtual_has_receiver() -> None:
    result = op.invoke_stack_effect(has_this_receiver=True, argument_count=1, pushes_result=False)
    assert result == (2, 0)


def test_multianewarray_stack_effect_reads_dimension_byte() -> None:
    code = bytes([op.MULTIANEWARRAY, 0x00, 0x01, 0x03])  # index=1, dimensions=3
    assert op.multianewarray_stack_effect(code, 0) == (3, 1)


def test_multianewarray_stack_effect_truncated_returns_none() -> None:
    code = bytes([op.MULTIANEWARRAY, 0x00])
    assert op.multianewarray_stack_effect(code, 0) is None


def test_wide_stack_effect_matches_widened_opcode() -> None:
    code = bytes([op.WIDE, op.ALOAD, 0x00, 0x05])
    assert op.wide_stack_effect(code, 0) == op.fixed_stack_effect(op.ALOAD)


def test_wide_stack_effect_truncated_returns_none() -> None:
    assert op.wide_stack_effect(bytes([op.WIDE]), 0) is None
