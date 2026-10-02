"""Key sizes, curves and the randomness/keystore/KEM surface on real javac output.

`tests/fixtures/managed/java_classes/ParamUsage.class` is `java_src/ParamUsage.java`
compiled with `javac --release 21` (JDK 21.0.4). Each method is one case; the
roadmap's W3 gate is that RSA-1024 and RSA-4096 are different findings and that
the parameter rides to the object it configures, however far away the call is.
"""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.evidence import EvidenceRecord, hypothesis_name
from cbom_binary_scanner._internal.managed.classfile import (
    Insn,
    InsnKind,
    ParsedClass,
    ParsedMethod,
    parse_class,
)
from cbom_binary_scanner._internal.managed.jca_parameters import (
    Arg,
    SiteParameters,
    spec_parameters,
)
from cbom_binary_scanner._internal.managed.resolver import analyze_managed_classes

FIXTURE = (
    Path(__file__).parent.parent.parent
    / "fixtures"
    / "managed"
    / "java_classes"
    / "ParamUsage.class"
)


def _class() -> ParsedClass:
    parsed = parse_class(FIXTURE.read_bytes())
    assert parsed is not None
    return parsed


def _by_function() -> dict[str, list[EvidenceRecord]]:
    result = analyze_managed_classes((_class(),), "ParamUsage.jar", ())
    grouped: dict[str, list[EvidenceRecord]] = {}
    for record in result.evidence:
        assert record.location.function is not None
        grouped.setdefault(record.location.function, []).append(record)
    return grouped


def _one(function: str, name: str) -> EvidenceRecord:
    matches = [e for e in _by_function()[function] if hypothesis_name(e.hypothesis) == name]
    assert len(matches) == 1, (function, name, matches)
    return matches[0]


def test_rsa_1024_and_rsa_4096_are_different_findings() -> None:
    assert _one("rsa1024", "RSA").parameters.key_size == 1024
    assert _one("rsa4096", "RSA").parameters.key_size == 4096


def test_key_size_from_a_local_variable_and_from_a_spec_object() -> None:
    assert _one("rsaFromLocal", "RSA").parameters.key_size == 3072
    assert _one("rsaViaSpec", "RSA").parameters.key_size == 2048


def test_curve_comes_from_the_parameter_spec() -> None:
    assert _one("ecP256", "EC").parameters.curve == "secp256r1"
    assert _one("ecP256", "EC").parameters.key_size is None
    assert _one("xdh", "XDH").parameters.curve == "X25519"


def test_symmetric_key_size_follows_the_generated_key_into_the_cipher() -> None:
    assert _one("aes256", "AES").parameters.key_size == 256
    cipher_records = [e for e in _by_function()["gcmWithGeneratedKey"] if e.operation == "cipher"]
    assert len(cipher_records) == 1
    assert cipher_records[0].parameters.key_size == 128
    assert cipher_records[0].parameters.mode == "GCM"


def test_secret_key_spec_array_length_is_the_key_size() -> None:
    records = _by_function()["keySpecLength"]
    by_operation = {e.operation: e for e in records}
    assert by_operation["secret_key_spec"].parameters.key_size == 192  # 24 bytes
    assert by_operation["cipher"].parameters.key_size == 192
    assert by_operation["cipher"].parameters.mode == "CBC"


def test_pbe_key_length_rides_to_the_secret_key_factory() -> None:
    assert _one("pbkdf2", "PBKDF2WithHmacSHA256").parameters.key_size == 256


def test_a_signature_inherits_the_key_pair_it_signs_with() -> None:
    signature = _one("signWithGeneratedPair", "SHA256withRSA")
    assert signature.parameters.key_size == 2048


def test_securerandom_keystore_trust_and_kem_surface() -> None:
    assert _one("defaultRandom", "SecureRandom").operation == "random_generation"
    assert _one("namedRandom", "SHA1PRNG").operation == "random_generation"
    assert _one("pkcs12", "PKCS12").operation == "keystore"
    assert _one("jks", "JKS").operation == "keystore"
    assert _one("trust", "PKIX").operation == "trust_manager_factory"
    assert _one("keys", "SunX509").operation == "key_manager_factory"
    assert _one("kem", "DHKEM").operation == "kem"


def test_invokedynamic_recipe_with_a_known_int_names_the_algorithm() -> None:
    """`"SHA-" + n` with `int n = 256` compiles to makeConcatWithConstants("SHA-\\1")."""
    assert _one("digestNamedByInt", "SHA-256").operation == "message_digest"


def test_invokedynamic_recipe_with_constant_pieces_resolves_the_transformation() -> None:
    record = _one("transformationFromConstants", "AES")
    assert record.parameters.mode == "GCM"
    assert record.parameters.padding == "NoPadding"


def test_the_concat_recipe_is_decoded_with_its_constants_substituted() -> None:
    method = next(m for m in _class().methods if m.name == "transformationFromConstants")
    recipes = [i.concat_recipe for i in method.instructions if i.kind is InsnKind.INVOKEDYNAMIC]
    assert recipes and all(r is not None for r in recipes)


def test_every_fixture_method_with_crypto_is_resolved_and_nothing_is_unresolved() -> None:
    result = analyze_managed_classes((_class(),), "ParamUsage.jar", ())
    assert result.coverage == ()
    resolved = {e.location.function for e in result.evidence}
    expected = {
        m.name for m in _class().methods if m.name not in ("<init>", "transformationFromConstants")
    }
    assert expected <= resolved


# --- the neutral parameter rules, directly -------------------------------------


def test_spec_parameters_by_constructor_shape() -> None:
    assert spec_parameters(
        "java/security/spec/ECGenParameterSpec", [Arg(strings=("secp384r1",))]
    ).curves == ["secp384r1"]
    assert spec_parameters(
        "java/security/spec/RSAKeyGenParameterSpec", [Arg(ints=(7680,))]
    ).key_sizes == [7680]
    pbe = spec_parameters(
        "javax/crypto/spec/PBEKeySpec", [Arg(), Arg(), Arg(ints=(1,)), Arg(ints=(128,))]
    )
    assert pbe.key_sizes == [128]
    ranged = spec_parameters(
        "javax/crypto/spec/SecretKeySpec",
        [Arg(array_lengths=(64,)), Arg(ints=(0,)), Arg(ints=(16,)), Arg()],
    )
    assert ranged.key_sizes == [128]  # the (key, off, len, alg) form uses len, not the array
    assert spec_parameters("java/security/spec/ECGenParameterSpec", []).curves == []


def test_site_parameters_ignore_non_positive_sizes_and_duplicates() -> None:
    parameters = SiteParameters()
    parameters.add_size(0, -1, 256, 256)
    parameters.add_curve("", "P-256", "P-256")
    assert parameters.key_sizes == [256]
    assert parameters.curves == ["P-256"]


def test_a_truncated_class_with_a_bootstrap_table_does_not_crash() -> None:
    data = FIXTURE.read_bytes()
    for cut in (len(data) - 3, len(data) - 40, len(data) // 2):
        parse_class(data[:cut])  # None or a class, never an exception


def test_hand_built_insn_defaults_leave_new_fields_unset() -> None:
    insn = Insn(0, InsnKind.OTHER)
    assert insn.int_value is None and insn.concat_recipe is None and insn.bootstrap_index is None
    assert ParsedMethod("m", "()V", False, (insn,)).instructions == (insn,)


# --- ternary merging: a value built across a branch on the operand stack --------


def test_ternary_key_size_reports_both_arms() -> None:
    sizes = sorted(
        e.parameters.key_size
        for e in _by_function()["ternarySize"]
        if hypothesis_name(e.hypothesis) == "RSA" and e.parameters.key_size is not None
    )
    assert sizes == [2048, 3072]


def test_ternary_transformation_reports_both_arms() -> None:
    """`Cipher.getInstance(gcm ? "AES/GCM/NoPadding" : "AES/CBC/PKCS5Padding")` used to
    resolve to the arm that came last in the bytecode and silently drop the other."""
    modes = sorted(
        str(e.parameters.mode)
        for e in _by_function()["ternaryAlgorithm"]
        if hypothesis_name(e.hypothesis) == "AES"
    )
    assert modes == ["CBC", "GCM"]


def test_branch_targets_and_flow_end_are_decoded() -> None:
    method = next(m for m in _class().methods if m.name == "ternaryAlgorithm")
    jumps = [i for i in method.instructions if i.branch_targets]
    assert len(jumps) == 2  # the conditional branch and the `goto` over the else arm
    assert any(i.ends_flow and i.branch_targets for i in jumps)  # the goto
    assert method.instructions[-1].ends_flow  # areturn
    offsets = {i.offset for i in method.instructions}
    assert all(t in offsets for i in jumps for t in i.branch_targets)


def test_switch_and_goto_w_targets_are_decoded_and_hostile_operands_are_dropped() -> None:
    from cbom_binary_scanner._internal.managed.classfile import _branch_info

    def i32(value: int) -> bytes:
        return value.to_bytes(4, "big", signed=True)

    table = bytes([0xAA, 0, 0, 0]) + i32(20) + i32(0) + i32(1) + i32(20) + i32(24)
    table = table.ljust(40, b"\x00")
    assert _branch_info(0xAA, table, 0) == ((20, 20, 24), True)

    lookup = bytes([0xAB, 0, 0, 0]) + i32(16) + i32(2) + i32(1) + i32(20) + i32(2) + i32(24)
    lookup = lookup.ljust(40, b"\x00")
    assert _branch_info(0xAB, lookup, 0) == ((16, 20, 24), True)

    wide = bytes([0xC8]) + i32(10) + bytes(20)
    assert _branch_info(0xC8, wide, 0) == ((10,), True)
    # A jump that leaves the method is dropped, not followed.
    assert _branch_info(0xA7, bytes([0xA7, 0x7F, 0xFF]) + bytes(4), 0) == ((), True)
    assert _branch_info(0xB1, b"\xb1", 0) == ((), True)  # return
    assert _branch_info(0x00, b"\x00", 0) == ((), False)  # nop
