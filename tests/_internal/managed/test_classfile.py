"""Real fixture: tests/fixtures/managed/java_classes/CryptoUsage*.class were
compiled from tests/fixtures/managed/java_src/CryptoUsage.java with
`javac -encoding UTF-8` inside the project's Docker build environment
(openjdk-17-jdk), then disassembled with `javap -p -c -constants` to confirm
the exact bytecode shapes these tests assert against — a direct `ldc`
adjacent to `invokestatic`, javac's inlining of a compile-time-constant
`static final` field at its use site, a divergent `if`/`else` branch feeding
a shared local slot, and a chained-getter call. See
docs/decisions/0004-managed-code-resolver-evidence.md for the real
BouncyCastle jar findings that additionally grounded this design.
"""

from __future__ import annotations

import struct
from pathlib import Path

from cbom_binary_scanner._internal.managed.classfile import (
    InsnKind,
    ParsedMethod,
    parse_class,
)

FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "managed" / "java_classes"
CRYPTO_USAGE = FIXTURES / "CryptoUsage.class"
AES_MAPPINGS = FIXTURES / "CryptoUsage$AESMappings.class"


def _method(methods: tuple[ParsedMethod, ...], name: str) -> ParsedMethod:
    for m in methods:
        if m.name == name:
            return m
    raise AssertionError(f"method {name!r} not found among {[m.name for m in methods]}")


def _ldc_strings(method: ParsedMethod) -> list[str]:
    return [i.text for i in method.instructions if i.kind is InsnKind.LDC_STRING and i.text]


def test_real_classfile_this_class_name() -> None:
    parsed = parse_class(CRYPTO_USAGE.read_bytes())
    assert parsed is not None
    assert parsed.this_class == "CryptoUsage"
    assert parsed.super_class == "java/lang/Object"


def test_native_method_is_flagged() -> None:
    parsed = parse_class(CRYPTO_USAGE.read_bytes())
    assert parsed is not None
    native_encrypt = _method(parsed.methods, "nativeEncrypt")
    assert native_encrypt.is_native is True


def test_static_initializer_loads_native_library() -> None:
    parsed = parse_class(CRYPTO_USAGE.read_bytes())
    assert parsed is not None
    clinit = _method(parsed.methods, "<clinit>")
    invoked_names = {i.member.member_name for i in clinit.instructions if i.member is not None}
    assert "loadLibrary" in invoked_names


def test_direct_call_has_adjacent_ldc_and_invoke() -> None:
    parsed = parse_class(CRYPTO_USAGE.read_bytes())
    assert parsed is not None
    direct_call = _method(parsed.methods, "directCall")
    kinds = [i.kind for i in direct_call.instructions]
    ldc_index = kinds.index(InsnKind.LDC_STRING)
    assert kinds[ldc_index + 1] is InsnKind.INVOKE
    assert direct_call.instructions[ldc_index].text == "AES/CBC/PKCS5Padding"
    invoke = direct_call.instructions[ldc_index + 1]
    assert invoke.member is not None
    assert invoke.member.owner_internal_name == "javax/crypto/Cipher"
    assert invoke.member.member_name == "getInstance"


def test_field_indirection_is_inlined_by_javac_to_a_direct_ldc() -> None:
    # javac constant-folds compile-time-constant `static final` fields at
    # every use site — confirmed via javap disassembly (see module docstring)
    # — so this method's bytecode is indistinguishable from directCall()'s:
    # no getstatic is emitted at all.
    parsed = parse_class(CRYPTO_USAGE.read_bytes())
    assert parsed is not None
    field_indirection = _method(parsed.methods, "fieldIndirection")
    assert "DES/ECB/NoPadding" in _ldc_strings(field_indirection)
    getstatic_kinds = [i for i in field_indirection.instructions if i.kind is InsnKind.GETSTATIC]
    assert getstatic_kinds == []


def test_field_still_carries_constant_value_attribute() -> None:
    parsed = parse_class(CRYPTO_USAGE.read_bytes())
    assert parsed is not None
    fields_by_name = {f.name: f for f in parsed.fields}
    algo_const = fields_by_name["ALGO_CONST"]
    assert algo_const.is_static is True
    assert algo_const.is_final is True
    assert algo_const.constant_value == "DES/ECB/NoPadding"


def test_divergent_branch_produces_both_literals_on_the_same_slot() -> None:
    parsed = parse_class(CRYPTO_USAGE.read_bytes())
    assert parsed is not None
    divergent = _method(parsed.methods, "divergentBranch")
    literals = _ldc_strings(divergent)
    assert "AES/GCM/NoPadding" in literals
    assert "AES/CBC/PKCS5Padding" in literals
    # Both literals are stored into the same local slot on their respective
    # branches (astore_2 in the real compiled bytecode), then read back once
    # before the shared Cipher.getInstance call — the exact shape Step 2's
    # resolver must trace across, per ADR 0004 finding #4.
    astore_slots = {i.slot for i in divergent.instructions if i.kind is InsnKind.ASTORE}
    assert astore_slots == {2}
    aload_slots = {i.slot for i in divergent.instructions if i.kind is InsnKind.ALOAD}
    assert 2 in aload_slots


def test_chained_getter_invokes_are_adjacent() -> None:
    parsed = parse_class(CRYPTO_USAGE.read_bytes())
    assert parsed is not None
    chained = _method(parsed.methods, "chainedGetter")
    invokes = [i for i in chained.instructions if i.kind is InsnKind.INVOKE]
    assert len(invokes) == 2
    assert invokes[0].member is not None
    assert invokes[0].member.member_name == "getAlgorithmName"
    assert invokes[1].member is not None
    assert invokes[1].member.member_name == "getInstance"

    get_algorithm_name = _method(parsed.methods, "getAlgorithmName")
    assert "RC4" in _ldc_strings(get_algorithm_name)
    assert any(i.kind is InsnKind.ARETURN for i in get_algorithm_name.instructions)


def test_reflective_lookup_uses_class_for_name() -> None:
    parsed = parse_class(CRYPTO_USAGE.read_bytes())
    assert parsed is not None
    reflective = _method(parsed.methods, "reflectiveLookup")
    invokes = [i.member for i in reflective.instructions if i.kind is InsnKind.INVOKE]
    assert any(
        m is not None and m.owner_internal_name == "java/lang/Class" and m.member_name == "forName"
        for m in invokes
    )


def test_plain_object_has_no_crypto_relevant_instructions() -> None:
    parsed = parse_class(CRYPTO_USAGE.read_bytes())
    assert parsed is not None
    plain = _method(parsed.methods, "plainObject")
    assert _ldc_strings(plain) == []
    news = [i for i in plain.instructions if i.kind is InsnKind.NEW]
    assert any(i.text == "java/lang/Object" for i in news)


def test_inner_class_getstatic_and_println_call() -> None:
    parsed = parse_class(AES_MAPPINGS.read_bytes())
    assert parsed is not None
    assert parsed.this_class == "CryptoUsage$AESMappings"
    register = _method(parsed.methods, "register")
    assert "AES" in _ldc_strings(register)
    getstatics = [i.member for i in register.instructions if i.kind is InsnKind.GETSTATIC]
    assert any(m is not None and m.member_name == "out" for m in getstatics)
    invokes = [i.member for i in register.instructions if i.kind is InsnKind.INVOKE]
    assert any(m is not None and m.member_name == "println" for m in invokes)


def test_malformed_magic_returns_none_not_an_exception() -> None:
    assert parse_class(b"not a class file at all") is None


def test_truncated_after_magic_returns_none_not_an_exception() -> None:
    real = CRYPTO_USAGE.read_bytes()
    assert parse_class(real[:16]) is None


def test_corrupt_constant_pool_count_returns_none_not_an_exception() -> None:
    real = bytearray(CRYPTO_USAGE.read_bytes())
    # constant_pool_count is the u2 at offset 8 (after magic:4, minor:2, major:2).
    real[8:10] = (0xFFFF).to_bytes(2, "big")
    assert parse_class(bytes(real)) is None


def _u2(n: int) -> bytes:
    return struct.pack(">H", n)


def _u4(n: int) -> bytes:
    return struct.pack(">I", n)


def _utf8_entry(text: str) -> bytes:
    encoded = text.encode("utf-8")
    return bytes([1]) + _u2(len(encoded)) + encoded


def _class_entry(name_index: int) -> bytes:
    return bytes([7]) + _u2(name_index)


def _long_entry(value: int) -> bytes:
    return bytes([5]) + struct.pack(">q", value)


def _minimal_classfile(pool_entries: list[bytes], this_index: int, super_index: int) -> bytes:
    # Hand-built minimal classfile bytes — no compiler produces a Long
    # constant in a trivial fixture like this, so this structural edge case
    # (the two-pool-slot skip for Long/Double, JVM spec §4.4.5) is exercised
    # with purpose-built bytes rather than a real-world sample.
    cp_count = 1 + sum(2 if e[0] in (5, 6) else 1 for e in pool_entries)
    body = b"".join(pool_entries)
    header = _u4(0xCAFEBABE) + _u2(0) + _u2(52) + _u2(cp_count) + body
    tail = (
        _u2(0)  # access_flags
        + _u2(this_index)
        + _u2(super_index)
        + _u2(0)  # interfaces_count
        + _u2(0)  # fields_count
        + _u2(0)  # methods_count
        + _u2(0)  # attributes_count
    )
    return header + tail


def test_long_constant_correctly_consumes_two_pool_slots() -> None:
    # Entries: 1=Utf8"x" 2=Class->1 3=Utf8"java/lang/Object" 4=Class->3
    # 5,6=Long(42, two slots) 7=Utf8"tail" (unreferenced, just proves the
    # pool didn't desync after the Long).
    data = _minimal_classfile(
        [
            _utf8_entry("x"),
            _class_entry(1),
            _utf8_entry("java/lang/Object"),
            _class_entry(3),
            _long_entry(42),
            _utf8_entry("tail"),
        ],
        this_index=2,
        super_index=4,
    )
    parsed = parse_class(data)
    assert parsed is not None
    assert parsed.this_class == "x"
    assert parsed.super_class == "java/lang/Object"


def test_unknown_constant_pool_tag_returns_none_not_an_exception() -> None:
    data = _minimal_classfile(
        [_utf8_entry("x"), _class_entry(1), bytes([200])],  # tag 200 is unassigned
        this_index=2,
        super_index=2,
    )
    assert parse_class(data) is None
