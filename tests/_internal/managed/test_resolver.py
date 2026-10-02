"""Resolver tests against the real compiled fixtures
(tests/fixtures/managed/java_classes/CryptoUsage*.class — see
test_classfile.py's module docstring for how they were produced), plus one
synthetic cross-class fixture (hand-assembled ParsedClass/ParsedMethod/Insn
values — cross-class getter chains spanning two distinct classes aren't
present in CryptoUsage.java, so this is the structural edge case the real
compiler wouldn't naturally produce for us, per the plan's test-strategy
allowance) to prove `_make_chain_resolver` genuinely crosses class
boundaries and respects its depth bound and cycle guard.
"""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.evidence import (
    CoverageFlag,
    SpecificAlgorithmTier,
    hypothesis_name,
)
from cbom_binary_scanner._internal.managed import jvm_opcodes as op
from cbom_binary_scanner._internal.managed.classfile import (
    Insn,
    InsnKind,
    MemberRef,
    ParsedClass,
    ParsedMethod,
    parse_class,
)
from cbom_binary_scanner._internal.managed.resolver import analyze_managed_classes

FIXTURES = Path(__file__).parent.parent.parent / "fixtures" / "managed" / "java_classes"
CRYPTO_USAGE = FIXTURES / "CryptoUsage.class"
AES_MAPPINGS = FIXTURES / "CryptoUsage$AESMappings.class"


def _load(*paths: Path) -> tuple[ParsedClass, ...]:
    parsed = []
    for path in paths:
        one = parse_class(path.read_bytes())
        assert one is not None
        parsed.append(one)
    return tuple(parsed)


def test_direct_call_resolves_to_cbc() -> None:
    result = analyze_managed_classes(_load(CRYPTO_USAGE), "CryptoUsage.jar", ())
    names = {
        hypothesis_name(e.hypothesis)
        for e in result.evidence
        if e.location.function == "directCall"
    }
    assert names == {"AES"}
    matched = next(e for e in result.evidence if e.location.function == "directCall")
    assert matched.parameters.mode == "CBC"
    assert matched.parameters.padding == "PKCS5Padding"
    assert matched.producer_tier is SpecificAlgorithmTier.CALL_SITE


def test_field_indirection_resolves_via_javac_inlined_literal() -> None:
    result = analyze_managed_classes(_load(CRYPTO_USAGE), "CryptoUsage.jar", ())
    matched = [e for e in result.evidence if e.location.function == "fieldIndirection"]
    assert len(matched) == 1
    assert hypothesis_name(matched[0].hypothesis) == "DES"
    assert matched[0].parameters.mode == "ECB"


def test_divergent_branch_reports_both_candidates() -> None:
    result = analyze_managed_classes(_load(CRYPTO_USAGE), "CryptoUsage.jar", ())
    matched = [e for e in result.evidence if e.location.function == "divergentBranch"]
    modes = {e.parameters.mode for e in matched}
    assert modes == {"GCM", "CBC"}
    assert all(hypothesis_name(e.hypothesis) == "AES" for e in matched)


def test_chained_getter_resolves_through_one_hop() -> None:
    result = analyze_managed_classes(_load(CRYPTO_USAGE), "CryptoUsage.jar", ())
    matched = [e for e in result.evidence if e.location.function == "chainedGetter"]
    assert len(matched) == 1
    assert hypothesis_name(matched[0].hypothesis) == "RC4"


def test_plain_object_and_reflective_lookup_produce_no_cipher_evidence() -> None:
    result = analyze_managed_classes(_load(CRYPTO_USAGE), "CryptoUsage.jar", ())
    functions_with_evidence = {e.location.function for e in result.evidence}
    assert "plainObject" not in functions_with_evidence
    assert "reflectiveLookup" not in functions_with_evidence


def test_inner_class_register_produces_no_crypto_evidence() -> None:
    # AESMappings.register() calls println("AES"), not a JCA factory method —
    # a real negative control confirming the resolver doesn't over-fire on
    # any adjacent string literal, only ones feeding a known factory method.
    result = analyze_managed_classes(_load(AES_MAPPINGS), "CryptoUsage.jar", ())
    assert result.evidence == ()


def test_provider_internal_package_demotes_to_library_declared() -> None:
    real = _load(CRYPTO_USAGE)[0]
    renamed = ParsedClass(
        this_class="org/bouncycastle/jcajce/provider/symmetric/AES$Mappings",
        super_class=real.super_class,
        fields=real.fields,
        methods=real.methods,
    )
    result = analyze_managed_classes((renamed,), "bcprov.jar", ())
    direct_call = [e for e in result.evidence if e.location.function == "directCall"]
    assert len(direct_call) == 1
    assert direct_call[0].producer_tier is SpecificAlgorithmTier.LIBRARY_DECLARED
    assert direct_call[0].provider_internal is True


def test_no_evidence_at_all_yields_managed_no_crypto_resolved_flag() -> None:
    real = _load(CRYPTO_USAGE)[0]
    only_plain = ParsedClass(
        this_class=real.this_class,
        super_class=real.super_class,
        fields=(),
        methods=tuple(m for m in real.methods if m.name == "plainObject"),
    )
    result = analyze_managed_classes((only_plain,), "CryptoUsage.jar", ())
    assert result.evidence == ()
    assert any(c.flag is CoverageFlag.MANAGED_NO_CRYPTO_RESOLVED for c in result.coverage)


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


def test_two_string_argument_overload_resolves_algorithm_not_provider_name() -> None:
    # A real bug caught by validating against the real BouncyCastle jar
    # (docs/decisions/0004-managed-code-resolver-evidence.md, "Step 2
    # validation"): getInstance(algorithm, providerName) pushes the
    # algorithm string first, then the provider name — the naive
    # "immediately preceding instruction" heuristic picked up the provider
    # name ("BC") and reported it as the algorithm. Must never regress.
    two_arg_getinstance = MemberRef(
        "javax/crypto/Cipher", "getInstance", "(Ljava/lang/String;Ljava/lang/String;)V"
    )
    method = ParsedMethod(
        name="makeCipher",
        descriptor="()V",
        is_native=False,
        instructions=(
            _insn(InsnKind.LDC_STRING, text="AES"),
            _insn(InsnKind.LDC_STRING, text="BC"),
            _insn(InsnKind.INVOKE, member=two_arg_getinstance),
        ),
    )
    cls = ParsedClass(
        this_class="pkg/X", super_class="java/lang/Object", fields=(), methods=(method,)
    )
    result = analyze_managed_classes((cls,), "artifact.jar", ())
    names = {hypothesis_name(e.hypothesis) for e in result.evidence}
    assert names == {"AES"}
    assert "BC" not in names


def test_provider_object_overload_still_resolves_the_algorithm_argument() -> None:
    # getInstance(algorithm, Provider) — the Provider *object* argument takes
    # a real `new`/`dup`/`invokespecial <init>` construction sequence of
    # variable length (unlike a String provider name, which is always one
    # instruction). This is exactly the shape the resolver's old fixed-
    # backward-offset heuristic couldn't handle safely and left entirely
    # unresolved. Real stack simulation locates argument 0 correctly
    # regardless: the algorithm still resolves to "AES", while the Provider
    # object itself (argument 1) correctly stays untracked (this module
    # never tracks object identities, only string-producing values).
    provider_object_getinstance = MemberRef(
        "javax/crypto/Cipher",
        "getInstance",
        "(Ljava/lang/String;Ljava/security/Provider;)V",
    )
    method = ParsedMethod(
        name="makeCipher",
        descriptor="()V",
        is_native=False,
        instructions=(
            _insn(InsnKind.LDC_STRING, text="AES"),
            _insn(InsnKind.NEW, text="pkg/SomeProvider"),
            _insn(InsnKind.OTHER, opcode=op.DUP),
            _insn(
                InsnKind.INVOKE,
                member=MemberRef("pkg/SomeProvider", "<init>", "()V"),
                opcode=op.INVOKESPECIAL,
            ),
            _insn(InsnKind.INVOKE, member=provider_object_getinstance),
        ),
    )
    cls = ParsedClass(
        this_class="pkg/X", super_class="java/lang/Object", fields=(), methods=(method,)
    )
    result = analyze_managed_classes((cls,), "artifact.jar", ())
    names = {hypothesis_name(e.hypothesis) for e in result.evidence}
    assert names == {"AES"}


def test_cross_class_getter_chain_resolves_across_two_classes() -> None:
    # ClassA.getAlgorithm() -> invokestatic ClassB.constantValue(); areturn
    # ClassB.constantValue() -> ldc "Blowfish"; areturn
    # Neither is real javac output — this exact two-class chain isn't present
    # in CryptoUsage.java, so it's hand-assembled to prove cross-class
    # resolution genuinely works, not just same-class chaining.
    class_b_method = ParsedMethod(
        name="constantValue",
        descriptor="()Ljava/lang/String;",
        is_native=False,
        instructions=(
            _insn(InsnKind.LDC_STRING, text="Blowfish"),
            _insn(InsnKind.ARETURN),
        ),
    )
    class_b = ParsedClass(
        this_class="pkg/ClassB",
        super_class="java/lang/Object",
        fields=(),
        methods=(class_b_method,),
    )
    class_a_method = ParsedMethod(
        name="getAlgorithm",
        descriptor="()Ljava/lang/String;",
        is_native=False,
        instructions=(
            _insn(
                InsnKind.INVOKE,
                member=MemberRef("pkg/ClassB", "constantValue", "()Ljava/lang/String;"),
            ),
            _insn(InsnKind.ARETURN),
        ),
    )
    cipher_call_method = ParsedMethod(
        name="useIt",
        descriptor="()V",
        is_native=False,
        instructions=(
            _insn(
                InsnKind.INVOKE,
                member=MemberRef("pkg/ClassA", "getAlgorithm", "()Ljava/lang/String;"),
            ),
            _insn(
                InsnKind.INVOKE,
                member=MemberRef("javax/crypto/Cipher", "getInstance", "(Ljava/lang/String;)V"),
            ),
        ),
    )
    class_a = ParsedClass(
        this_class="pkg/ClassA",
        super_class="java/lang/Object",
        fields=(),
        methods=(class_a_method, cipher_call_method),
    )
    result = analyze_managed_classes((class_a, class_b), "artifact.jar", ())
    matched = [e for e in result.evidence if e.location.function == "useIt"]
    assert len(matched) == 1
    assert hypothesis_name(matched[0].hypothesis) == "Blowfish"


def test_depth_bound_stops_a_chain_longer_than_three_hops() -> None:
    # hop0 -> hop1 -> hop2 -> hop3 -> ldc "Twofish"; areturn : a 4-hop chain,
    # one hop past the resolver's bound, must NOT resolve.
    def getter(name: str, next_call: MemberRef | None, literal: str | None) -> ParsedMethod:
        if next_call is not None:
            instructions = (_insn(InsnKind.INVOKE, member=next_call), _insn(InsnKind.ARETURN))
        else:
            assert literal is not None
            instructions = (_insn(InsnKind.LDC_STRING, text=literal), _insn(InsnKind.ARETURN))
        return ParsedMethod(
            name=name,
            descriptor="()Ljava/lang/String;",
            is_native=False,
            instructions=instructions,
        )

    desc = "()Ljava/lang/String;"
    hop3 = getter("hop3", None, "Twofish")
    hop2 = getter("hop2", MemberRef("pkg/Chain", "hop3", desc), None)
    hop1 = getter("hop1", MemberRef("pkg/Chain", "hop2", desc), None)
    hop0 = getter("hop0", MemberRef("pkg/Chain", "hop1", desc), None)
    cipher_call = ParsedMethod(
        name="useIt",
        descriptor="()V",
        is_native=False,
        instructions=(
            _insn(InsnKind.INVOKE, member=MemberRef("pkg/Chain", "hop0", desc)),
            _insn(
                InsnKind.INVOKE,
                member=MemberRef("javax/crypto/Cipher", "getInstance", "(Ljava/lang/String;)V"),
            ),
        ),
    )
    chain_class = ParsedClass(
        this_class="pkg/Chain",
        super_class="java/lang/Object",
        fields=(),
        methods=(hop0, hop1, hop2, hop3, cipher_call),
    )
    result = analyze_managed_classes((chain_class,), "artifact.jar", ())
    matched = [e for e in result.evidence if e.location.function == "useIt"]
    assert matched == []
    assert any(
        c.flag is CoverageFlag.UNRESOLVED_CRYPTO_CALLS and c.detail and "useIt" in c.detail
        for c in result.coverage
    )


def test_self_referential_cycle_does_not_hang_or_crash() -> None:
    desc = "()Ljava/lang/String;"
    # a() calls b(); b() calls a() — a genuine cycle, no base case at all.
    method_a = ParsedMethod(
        name="a",
        descriptor=desc,
        is_native=False,
        instructions=(
            _insn(InsnKind.INVOKE, member=MemberRef("pkg/Cycle", "b", desc)),
            _insn(InsnKind.ARETURN),
        ),
    )
    method_b = ParsedMethod(
        name="b",
        descriptor=desc,
        is_native=False,
        instructions=(
            _insn(InsnKind.INVOKE, member=MemberRef("pkg/Cycle", "a", desc)),
            _insn(InsnKind.ARETURN),
        ),
    )
    cipher_call = ParsedMethod(
        name="useIt",
        descriptor="()V",
        is_native=False,
        instructions=(
            _insn(InsnKind.INVOKE, member=MemberRef("pkg/Cycle", "a", desc)),
            _insn(
                InsnKind.INVOKE,
                member=MemberRef("javax/crypto/Cipher", "getInstance", "(Ljava/lang/String;)V"),
            ),
        ),
    )
    cycle_class = ParsedClass(
        this_class="pkg/Cycle",
        super_class="java/lang/Object",
        fields=(),
        methods=(method_a, method_b, cipher_call),
    )
    result = analyze_managed_classes((cycle_class,), "artifact.jar", ())
    assert [e for e in result.evidence if e.location.function == "useIt"] == []


def test_stringbuilder_concat_resolves_crypto_transformation() -> None:
    sb_init = MemberRef("java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V")
    sb_append = MemberRef(
        "java/lang/StringBuilder",
        "append",
        "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
    )
    sb_tostring = MemberRef("java/lang/StringBuilder", "toString", "()Ljava/lang/String;")
    cipher_getinstance = MemberRef("javax/crypto/Cipher", "getInstance", "(Ljava/lang/String;)V")

    method = ParsedMethod(
        name="concatCipher",
        descriptor="()V",
        is_native=False,
        instructions=(
            _insn(InsnKind.NEW, text="java/lang/StringBuilder", opcode=op.NEW),
            _insn(InsnKind.OTHER, opcode=op.DUP),
            _insn(InsnKind.LDC_STRING, text="AES"),
            _insn(InsnKind.INVOKE, member=sb_init, opcode=op.INVOKESPECIAL),
            _insn(InsnKind.LDC_STRING, text="/GCM/NoPadding"),
            _insn(InsnKind.INVOKE, member=sb_append, opcode=op.INVOKEVIRTUAL),
            _insn(InsnKind.INVOKE, member=sb_tostring, opcode=op.INVOKEVIRTUAL),
            _insn(InsnKind.INVOKE, member=cipher_getinstance, opcode=op.INVOKESTATIC),
        ),
    )
    cls = ParsedClass(
        this_class="pkg/ConcatDemo",
        super_class="java/lang/Object",
        fields=(),
        methods=(method,),
    )
    result = analyze_managed_classes((cls,), "artifact.jar", ())
    matched = [e for e in result.evidence if e.location.function == "concatCipher"]
    assert len(matched) == 1
    assert hypothesis_name(matched[0].hypothesis) == "AES"
    assert matched[0].parameters.mode == "GCM"
    assert matched[0].parameters.padding == "NoPadding"


def test_string_concat_resolves_crypto_transformation() -> None:
    string_concat = MemberRef(
        "java/lang/String", "concat", "(Ljava/lang/String;)Ljava/lang/String;"
    )
    cipher_getinstance = MemberRef("javax/crypto/Cipher", "getInstance", "(Ljava/lang/String;)V")

    method = ParsedMethod(
        name="stringConcatCipher",
        descriptor="()V",
        is_native=False,
        instructions=(
            _insn(InsnKind.LDC_STRING, text="AES"),
            _insn(InsnKind.LDC_STRING, text="/CBC/PKCS5Padding"),
            _insn(InsnKind.INVOKE, member=string_concat, opcode=op.INVOKEVIRTUAL),
            _insn(InsnKind.INVOKE, member=cipher_getinstance, opcode=op.INVOKESTATIC),
        ),
    )
    cls = ParsedClass(
        this_class="pkg/StringConcatDemo",
        super_class="java/lang/Object",
        fields=(),
        methods=(method,),
    )
    result = analyze_managed_classes((cls,), "artifact.jar", ())
    matched = [e for e in result.evidence if e.location.function == "stringConcatCipher"]
    assert len(matched) == 1
    assert hypothesis_name(matched[0].hypothesis) == "AES"
    assert matched[0].parameters.mode == "CBC"
    assert matched[0].parameters.padding == "PKCS5Padding"


def test_static_value_of_reads_the_top_of_the_stack_not_the_bottom() -> None:
    # javac's shape for `"AES".concat(String.valueOf(o))`: the receiver "AES"
    # sits *below* valueOf's argument. Reading stack[0] for the static call
    # once resolved this to "AESAES".
    value_of = MemberRef("java/lang/String", "valueOf", "(Ljava/lang/Object;)Ljava/lang/String;")
    string_concat = MemberRef(
        "java/lang/String", "concat", "(Ljava/lang/String;)Ljava/lang/String;"
    )
    cipher_getinstance = MemberRef("javax/crypto/Cipher", "getInstance", "(Ljava/lang/String;)V")

    method = ParsedMethod(
        name="valueOfUnderReceiver",
        descriptor="()V",
        is_native=False,
        instructions=(
            _insn(InsnKind.LDC_STRING, text="AES"),
            _insn(InsnKind.LDC_STRING, text="/GCM/NoPadding"),
            _insn(InsnKind.INVOKE, member=value_of, opcode=op.INVOKESTATIC),
            _insn(InsnKind.INVOKE, member=string_concat, opcode=op.INVOKEVIRTUAL),
            _insn(InsnKind.INVOKE, member=cipher_getinstance, opcode=op.INVOKESTATIC),
        ),
    )
    cls = ParsedClass(
        this_class="pkg/ValueOfDemo",
        super_class="java/lang/Object",
        fields=(),
        methods=(method,),
    )
    result = analyze_managed_classes((cls,), "artifact.jar", ())
    matched = [e for e in result.evidence if e.location.function == "valueOfUnderReceiver"]
    assert len(matched) == 1
    assert hypothesis_name(matched[0].hypothesis) == "AES"
    assert matched[0].parameters.mode == "GCM"
    assert matched[0].parameters.padding == "NoPadding"


def test_key_agreement_get_instance_is_reported() -> None:
    key_agreement = MemberRef(
        "javax/crypto/KeyAgreement",
        "getInstance",
        "(Ljava/lang/String;)Ljavax/crypto/KeyAgreement;",
    )
    method = ParsedMethod(
        name="agree",
        descriptor="()V",
        is_native=False,
        instructions=(
            _insn(InsnKind.LDC_STRING, text="ECDH"),
            _insn(InsnKind.INVOKE, member=key_agreement, opcode=op.INVOKESTATIC),
        ),
    )
    cls = ParsedClass(
        this_class="pkg/Agree", super_class="java/lang/Object", fields=(), methods=(method,)
    )
    result = analyze_managed_classes((cls,), "artifact.jar", ())
    [hit] = [e for e in result.evidence if e.location.function == "agree"]
    assert hypothesis_name(hit.hypothesis) == "ECDH"
    assert hit.operation == "key_agreement"


INDY_CRYPTO = FIXTURES / "IndyCrypto.class"  # javac --release 11; see java_src/IndyCrypto.java


def test_invokedynamic_call_site_is_decoded_with_its_descriptor() -> None:
    (parsed,) = _load(INDY_CRYPTO)
    method = next(m for m in parsed.methods if m.name == "afterConcat")
    indy = [i for i in method.instructions if i.kind is InsnKind.INVOKEDYNAMIC]
    assert len(indy) == 1
    assert indy[0].member is not None
    assert indy[0].member.member_name == "makeConcatWithConstants"
    assert indy[0].member.descriptor == "(Ljava/lang/String;)Ljava/lang/String;"


def test_crypto_after_a_string_concatenation_or_lambda_is_still_found() -> None:
    """javac 9+ compiles `"a" + b` and every lambda to invokedynamic. The
    simulator used to stop at it, silently losing every later call in the
    method — here AES/CBC and MD5, with no coverage flag to say so."""
    result = analyze_managed_classes(_load(INDY_CRYPTO), "IndyCrypto.jar", ())
    by_function = {(e.location.function, hypothesis_name(e.hypothesis)) for e in result.evidence}
    assert ("afterConcat", "AES") in by_function
    assert ("afterLambda", "MD5") in by_function
    after_concat = next(e for e in result.evidence if e.location.function == "afterConcat")
    assert after_concat.parameters.mode == "CBC"


def test_an_algorithm_built_by_invokedynamic_is_reported_unresolved_not_dropped() -> None:
    result = analyze_managed_classes(_load(INDY_CRYPTO), "IndyCrypto.jar", ())
    assert not any(e.location.function == "concatIsTheArgument" for e in result.evidence)
    assert any(c.flag is CoverageFlag.UNRESOLVED_CRYPTO_CALLS for c in result.coverage)
