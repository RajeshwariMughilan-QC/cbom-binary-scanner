"""Native-delegation detector tests against the real CryptoUsage.class
fixture (`native byte[] nativeEncrypt(...)` + `static { System.loadLibrary(
"nativecrypto"); }` — exactly the same-class convention this module
detects), plus hand-built fixtures for the unresolved-argument and
no-co-occurrence cases CryptoUsage.java doesn't happen to exercise.
"""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.managed import jvm_opcodes as op
from cbom_binary_scanner._internal.managed.classfile import (
    Insn,
    InsnKind,
    MemberRef,
    ParsedClass,
    ParsedMethod,
    parse_class,
)
from cbom_binary_scanner._internal.managed.native_delegation import find_native_delegations

FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "managed" / "java_classes"
CRYPTO_USAGE = FIXTURES / "CryptoUsage.class"
AES_MAPPINGS = FIXTURES / "CryptoUsage$AESMappings.class"


def _load(path: Path) -> ParsedClass:
    parsed = parse_class(path.read_bytes())
    assert parsed is not None
    return parsed


def test_real_fixture_detects_native_method_and_loaded_library() -> None:
    delegations = find_native_delegations((_load(CRYPTO_USAGE),))
    assert len(delegations) == 1
    delegation = delegations[0]
    assert delegation.class_name == "CryptoUsage"
    assert delegation.native_methods == ("nativeEncrypt",)
    assert delegation.library_names == ("nativecrypto",)
    assert delegation.has_unresolved_load_call is False


def test_inner_class_with_no_native_methods_produces_no_delegation() -> None:
    delegations = find_native_delegations((_load(AES_MAPPINGS),))
    assert delegations == ()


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


def test_unresolvable_load_library_argument_is_reported_honestly() -> None:
    load_library = MemberRef("java/lang/System", "loadLibrary", "(Ljava/lang/String;)V")
    getter = ParsedMethod(
        name="libName",
        descriptor="()Ljava/lang/String;",
        is_native=False,
        instructions=(_insn(InsnKind.NEW, text="java/lang/Object"), _insn(InsnKind.ARETURN)),
    )
    clinit = ParsedMethod(
        name="<clinit>",
        descriptor="()V",
        is_native=False,
        instructions=(
            _insn(
                InsnKind.INVOKE,
                member=MemberRef("pkg/X", "libName", "()Ljava/lang/String;"),
            ),
            _insn(InsnKind.INVOKE, member=load_library),
        ),
    )
    native_method = ParsedMethod(name="nativeOp", descriptor="()V", is_native=True, instructions=())
    cls = ParsedClass(
        this_class="pkg/X",
        super_class="java/lang/Object",
        fields=(),
        methods=(getter, clinit, native_method),
    )
    delegations = find_native_delegations((cls,))
    assert len(delegations) == 1
    assert delegations[0].library_names == ()
    assert delegations[0].has_unresolved_load_call is True


def test_native_method_without_any_load_call_produces_no_delegation() -> None:
    native_method = ParsedMethod(name="nativeOp", descriptor="()V", is_native=True, instructions=())
    cls = ParsedClass(
        this_class="pkg/X", super_class="java/lang/Object", fields=(), methods=(native_method,)
    )
    assert find_native_delegations((cls,)) == ()


def test_load_call_without_any_native_method_produces_no_delegation() -> None:
    load_library = MemberRef("java/lang/System", "loadLibrary", "(Ljava/lang/String;)V")
    clinit = ParsedMethod(
        name="<clinit>",
        descriptor="()V",
        is_native=False,
        instructions=(
            _insn(InsnKind.LDC_STRING, text="somelib"),
            _insn(InsnKind.INVOKE, member=load_library),
        ),
    )
    cls = ParsedClass(
        this_class="pkg/X", super_class="java/lang/Object", fields=(), methods=(clinit,)
    )
    assert find_native_delegations((cls,)) == ()
