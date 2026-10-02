"""Key sizes and curves on real `d8` output (DEX), against the same cases as the JVM.

`tests/fixtures/native/param_classes.dex` is `java_src/android/ParamUsageAndroid.java`
compiled with `javac --release 8` and `d8 --min-api 21` (build-tools 35.0.0). d8 reuses
registers heavily, which is why this needs a real dataflow and not an accumulator: the
`twoGenerators` case would otherwise give both generators both sizes.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from cbom_binary_scanner._internal.evidence import EvidenceRecord, hypothesis_name
from cbom_binary_scanner._internal.managed.dex_resolver import (
    analyze_dex_group,
    androguard_available,
)

pytestmark = pytest.mark.skipif(not androguard_available(), reason="androguard not installed")

DEX = Path(__file__).parent.parent.parent / "fixtures" / "native" / "param_classes.dex"


def _by_function() -> dict[str, list[EvidenceRecord]]:
    result = analyze_dex_group([DEX.read_bytes()], "app.apk", ())
    assert result.coverage == ()
    grouped: dict[str, list[EvidenceRecord]] = {}
    for record in result.evidence:
        assert record.location.function is not None
        grouped.setdefault(record.location.function, []).append(record)
    return grouped


def _sizes(function: str, name: str) -> list[int | None]:
    return sorted(
        (
            e.parameters.key_size
            for e in _by_function()[function]
            if hypothesis_name(e.hypothesis) == name
        ),
        key=lambda s: (s is None, s),
    )


def test_rsa_key_sizes_are_distinct_findings() -> None:
    assert _sizes("rsa1024", "RSA") == [1024]
    assert _sizes("rsa4096", "RSA") == [4096]
    assert _sizes("rsaViaSpec", "RSA") == [2048]


def test_d8_register_reuse_does_not_cross_two_generators() -> None:
    """Both generators share v0/v1: each keeps its own size."""
    assert _sizes("twoGenerators", "RSA") == [1024, 3072]


def test_both_arms_of_a_branch_chosen_size_are_reported() -> None:
    assert _sizes("ternarySize", "RSA") == [2048, 3072]


def test_curve_from_the_parameter_spec() -> None:
    (record,) = [e for e in _by_function()["ecP256"] if hypothesis_name(e.hypothesis) == "EC"]
    assert record.parameters.curve == "secp256r1"
    assert record.parameters.key_size is None


def test_symmetric_sizes_follow_keys_into_ciphers_and_signatures() -> None:
    by_op = {e.operation: e for e in _by_function()["gcmWithGeneratedKey"]}
    assert by_op["key_generation"].parameters.key_size == 128
    assert by_op["cipher"].parameters.key_size == 128
    assert by_op["cipher"].parameters.mode == "GCM"
    spec = {e.operation: e for e in _by_function()["keySpecLength"]}
    assert spec["secret_key_spec"].parameters.key_size == 192
    assert spec["cipher"].parameters.key_size == 192
    (signature,) = [
        e for e in _by_function()["signWithGeneratedPair"] if e.operation == "signature"
    ]
    assert signature.parameters.key_size == 2048


def test_pbe_length_and_the_randomness_keystore_trust_surface() -> None:
    assert _sizes("pbkdf2", "PBKDF2WithHmacSHA256") == [256]
    assert hypothesis_name(_by_function()["defaultRandom"][0].hypothesis) == "SecureRandom"
    assert _by_function()["namedRandom"][0].operation == "random_generation"
    assert _by_function()["pkcs12"][0].operation == "keystore"
    assert _by_function()["trust"][0].operation == "trust_manager_factory"
    assert _by_function()["keys"][0].operation == "key_manager_factory"


def test_android_keystore_spec_builder_carries_size_and_curve() -> None:
    (aes,) = [e for e in _by_function()["androidKeystoreAes"] if e.operation == "key_generation"]
    assert aes.parameters.key_size == 256
    (ec,) = [e for e in _by_function()["androidKeystoreEc"] if e.operation == "keypair_generation"]
    assert ec.parameters.curve == "secp256r1"


def test_jvm_and_dex_agree_on_the_same_source() -> None:
    """One source, two bytecodes (`javac` class file and `d8` DEX): the same findings."""
    from cbom_binary_scanner._internal.managed.classfile import parse_class
    from cbom_binary_scanner._internal.managed.resolver import analyze_managed_classes

    jvm_class = DEX.parent.parent / "managed" / "java_classes" / "ParamUsageAndroid.class"
    parsed = parse_class(jvm_class.read_bytes())
    assert parsed is not None
    jvm = analyze_managed_classes((parsed,), "app.jar", ())
    dex = analyze_dex_group([DEX.read_bytes()], "app.apk", ())

    def shape(records: tuple[EvidenceRecord, ...]) -> list[tuple[object, ...]]:
        return sorted(
            (
                e.location.function or "",
                hypothesis_name(e.hypothesis),
                e.operation or "",
                e.parameters.key_size or 0,
                e.parameters.curve or "",
                e.parameters.mode or "",
            )
            for e in records
            if (e.location.function or "") not in ("<init>", "<clinit>")
        )

    assert shape(jvm.evidence) == shape(dex.evidence)
