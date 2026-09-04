"""Reflection detector tests against the real CryptoUsage.class fixture's
`reflectiveLookup(String name)` (`return Class.forName(name);` — `name` is a
method parameter, never locally assigned, so genuinely unresolvable), plus
hand-built ParsedClass/ParsedMethod/Insn fixtures for the resolvable literal
case and the three-argument overload — neither of which CryptoUsage.java
happens to exercise.
"""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.evidence import FamilyOnlyTier, hypothesis_name
from cbom_binary_scanner._internal.managed import jvm_opcodes as op
from cbom_binary_scanner._internal.managed.classfile import (
    Insn,
    InsnKind,
    MemberRef,
    ParsedClass,
    ParsedMethod,
    parse_class,
)
from cbom_binary_scanner._internal.managed.reflection import analyze_reflection

FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "managed" / "java_classes"
CRYPTO_USAGE = FIXTURES / "CryptoUsage.class"


def _load(path: Path) -> ParsedClass:
    parsed = parse_class(path.read_bytes())
    assert parsed is not None
    return parsed


def test_unresolvable_reflective_lookup_in_real_fixture_emits_low_confidence_finding() -> None:
    result = analyze_reflection((_load(CRYPTO_USAGE),), "CryptoUsage.jar", ())
    matched = [e for e in result.evidence if e.location.function == "reflectiveLookup"]
    assert len(matched) == 1
    assert hypothesis_name(matched[0].hypothesis) == "reflective class load (target unresolved)"
    assert matched[0].producer_tier is FamilyOnlyTier.REFLECTION_UNVERIFIED


def test_methods_with_no_reflection_produce_no_findings() -> None:
    result = analyze_reflection((_load(CRYPTO_USAGE),), "CryptoUsage.jar", ())
    functions_with_findings = {e.location.function for e in result.evidence}
    assert functions_with_findings == {"reflectiveLookup"}


def _insn(
    kind: InsnKind,
    *,
    text: str | None = None,
    member: MemberRef | None = None,
    opcode: int | None = None,
) -> Insn:
    # Real INVOKE opcodes let the stack simulator know whether a call has
    # an implicit receiver; every hand-built test INVOKE here models a
    # static factory/getter call unless a test overrides it, so default to
    # invokestatic rather than leaving opcode at its Insn-default of NOP
    # (which the simulator would otherwise read as "has a receiver").
    resolved_opcode = opcode if opcode is not None else op.INVOKESTATIC
    return Insn(offset=0, kind=kind, text=text, member=member, opcode=resolved_opcode)


def test_resolvable_class_name_literal_produces_no_finding() -> None:
    for_name = MemberRef("java/lang/Class", "forName", "(Ljava/lang/String;)Ljava/lang/Class;")
    method = ParsedMethod(
        name="loadIt",
        descriptor="()Ljava/lang/Class;",
        is_native=False,
        instructions=(
            _insn(InsnKind.LDC_STRING, text="com.example.Foo"),
            _insn(InsnKind.INVOKE, member=for_name),
            _insn(InsnKind.ARETURN),
        ),
    )
    cls = ParsedClass(
        this_class="pkg/X", super_class="java/lang/Object", fields=(), methods=(method,)
    )
    result = analyze_reflection((cls,), "artifact.jar", ())
    assert result.evidence == ()


def test_three_argument_overload_resolves_argument_zero_too() -> None:
    # Class.forName(String, boolean, ClassLoader) — real bytecode for
    # `Class.forName("com.example.Foo", false, null)`. The trailing
    # boolean/ClassLoader arguments no longer block resolving argument 0
    # (the class name): real stack simulation locates it regardless of what
    # the other arguments are, the same fix that let resolver.py drop its
    # old string-argument-only restriction.
    for_name_three_arg = MemberRef(
        "java/lang/Class",
        "forName",
        "(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;",
    )
    method = ParsedMethod(
        name="loadItDynamically",
        descriptor="()Ljava/lang/Class;",
        is_native=False,
        instructions=(
            _insn(InsnKind.LDC_STRING, text="com.example.Foo"),
            Insn(offset=0, kind=InsnKind.OTHER, opcode=0x03),  # iconst_0 (false)
            Insn(offset=0, kind=InsnKind.OTHER, opcode=0x01),  # aconst_null
            _insn(InsnKind.INVOKE, member=for_name_three_arg),
            _insn(InsnKind.ARETURN),
        ),
    )
    cls = ParsedClass(
        this_class="pkg/X", super_class="java/lang/Object", fields=(), methods=(method,)
    )
    result = analyze_reflection((cls,), "artifact.jar", ())
    assert result.evidence == ()


def test_three_argument_overload_with_unresolvable_name_still_flags() -> None:
    for_name_three_arg = MemberRef(
        "java/lang/Class",
        "forName",
        "(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;",
    )
    method = ParsedMethod(
        name="loadItDynamically",
        descriptor="()Ljava/lang/Class;",
        is_native=False,
        instructions=(
            Insn(offset=0, kind=InsnKind.NEW, text="pkg/Unrelated"),  # opaque, not a name literal
            Insn(offset=0, kind=InsnKind.OTHER, opcode=0x03),  # iconst_0 (false)
            Insn(offset=0, kind=InsnKind.OTHER, opcode=0x01),  # aconst_null
            _insn(InsnKind.INVOKE, member=for_name_three_arg),
            _insn(InsnKind.ARETURN),
        ),
    )
    cls = ParsedClass(
        this_class="pkg/X", super_class="java/lang/Object", fields=(), methods=(method,)
    )
    result = analyze_reflection((cls,), "artifact.jar", ())
    assert len(result.evidence) == 1
    assert (
        hypothesis_name(result.evidence[0].hypothesis)
        == "reflective class load (target unresolved)"
    )


def test_chained_getter_resolving_class_name_produces_no_finding() -> None:
    # A resolvable chain (Step 2's machinery, reused here) should count as
    # resolved even though the literal isn't directly adjacent to forName.
    getter = ParsedMethod(
        name="className",
        descriptor="()Ljava/lang/String;",
        is_native=False,
        instructions=(
            _insn(InsnKind.LDC_STRING, text="com.example.Bar"),
            _insn(InsnKind.ARETURN),
        ),
    )
    for_name = MemberRef("java/lang/Class", "forName", "(Ljava/lang/String;)Ljava/lang/Class;")
    caller = ParsedMethod(
        name="loadIt",
        descriptor="()Ljava/lang/Class;",
        is_native=False,
        instructions=(
            _insn(
                InsnKind.INVOKE,
                member=MemberRef("pkg/X", "className", "()Ljava/lang/String;"),
            ),
            _insn(InsnKind.INVOKE, member=for_name),
            _insn(InsnKind.ARETURN),
        ),
    )
    cls = ParsedClass(
        this_class="pkg/X", super_class="java/lang/Object", fields=(), methods=(getter, caller)
    )
    result = analyze_reflection((cls,), "artifact.jar", ())
    assert result.evidence == ()
