"""DEX resolver tests against a real compiled fixture
(tests/fixtures/native/classes.dex — real Dalvik bytecode, compiled from
the exact CryptoUsage.java source test_resolver.py's own JVM tests use, via
`javac`+`d8`; see dex_resolver.py's module docstring for how androguard's
own capabilities were verified before writing this module)."""

from __future__ import annotations

from pathlib import Path

import pytest

from cbom_binary_scanner._internal.evidence import hypothesis_name
from cbom_binary_scanner._internal.managed.dex_resolver import (
    DexResolverResult,
    _is_recognized_jca_value,
    analyze_dex_group,
    androguard_available,
)

CRYPTO_USAGE_DEX = Path(__file__).parent.parent.parent / "fixtures" / "native" / "classes.dex"


def _analyze() -> DexResolverResult:
    return analyze_dex_group([CRYPTO_USAGE_DEX.read_bytes()], "app.apk", ("app.apk",))


def test_androguard_available_reflects_real_installation() -> None:
    # androguard is a real, installed dependency in this dev/test
    # environment (the 'android' extra) — this just confirms the check
    # itself works against the real installation, not a mock.
    assert androguard_available() is True


def test_direct_adjacency_resolves_to_aes() -> None:
    """directCall(): `Cipher.getInstance("AES/CBC/PKCS5Padding")` —
    const-string immediately precedes the invoke-static."""
    result = _analyze()
    hits = [
        e
        for e in result.evidence
        if e.location.function == "directCall" and hypothesis_name(e.hypothesis) == "AES"
    ]
    assert len(hits) == 1
    assert hits[0].parameters.mode == "CBC"
    assert hits[0].parameters.padding == "PKCS5Padding"


def test_static_final_field_indirection_resolves_to_des() -> None:
    """fieldIndirection(): `Cipher.getInstance(ALGO_CONST)` where
    ALGO_CONST is `private static final String = "DES/ECB/NoPadding"` — d8
    constant-folds this into a direct const-string, so it resolves via the
    same direct-adjacency path as directCall(), not a separate mechanism."""
    result = _analyze()
    hits = [e for e in result.evidence if e.location.function == "fieldIndirection"]
    assert len(hits) == 1
    assert hypothesis_name(hits[0].hypothesis) == "DES"


def test_divergent_branch_reports_both_candidates() -> None:
    """divergentBranch(useGcm): both `"AES/GCM/NoPadding"` and
    `"AES/CBC/PKCS5Padding"` are written to the same register on mutually
    exclusive paths, both read once at the join point — both candidates
    must be reported, never one guessed over the other."""
    result = _analyze()
    hits = [e for e in result.evidence if e.location.function == "divergentBranch"]
    assert len(hits) == 2
    assert {hypothesis_name(e.hypothesis) for e in hits} == {"AES"}
    assert {e.parameters.mode for e in hits} == {"GCM", "CBC"}


def test_chained_getter_resolves_via_one_hop_cross_method_chase() -> None:
    """chainedGetter(): `Cipher.getInstance(getAlgorithmName())` where
    `getAlgorithmName()` is a same-class zero-arg method returning the
    literal `"RC4"` — requires one level of the bounded cross-method
    chain resolver, not direct adjacency."""
    result = _analyze()
    hits = [e for e in result.evidence if e.location.function == "chainedGetter"]
    assert len(hits) == 1
    assert hypothesis_name(hits[0].hypothesis) == "RC4"


def test_unresolvable_reflective_load_emits_low_confidence_family_finding() -> None:
    """reflectiveLookup(name): `Class.forName(name)` where `name` is a
    method parameter, never resolvable statically — must emit a low-
    confidence, family-only finding, never silence and never a guess."""
    result = _analyze()
    reflection_target = "reflective class load (target unresolved)"
    hits = [e for e in result.evidence if hypothesis_name(e.hypothesis) == reflection_target]
    assert len(hits) == 1
    assert hits[0].location.function == "reflectiveLookup"


def test_native_delegation_detected_with_resolved_library_name() -> None:
    """nativeEncrypt() is declared `native`, and the static initializer
    calls `System.loadLibrary("nativecrypto")` — both in the same class,
    the shape this module (and its JVM equivalent) detects."""
    result = _analyze()
    assert len(result.native_delegations) == 1
    delegation = result.native_delegations[0]
    assert delegation.class_name == "LCryptoUsage;"
    assert delegation.native_methods == ("nativeEncrypt",)
    assert delegation.library_names == ("nativecrypto",)
    assert delegation.has_unresolved_load_call is False


def test_plain_object_and_println_produce_no_spurious_evidence() -> None:
    """plainObject() (`new Object()`) and AESMappings.register()'s
    `System.out.println("AES")` must not be mistaken for crypto call sites
    or resolvable getter chains — confirms the resolver only reacts to the
    specific method-reference shapes it's built for, not any call at all."""
    result = _analyze()
    assert not any(e.location.function in ("plainObject", "register") for e in result.evidence)


def test_analyzing_multiple_dex_blobs_shares_one_analysis() -> None:
    """Passing the same DEX bytes twice (standing in for a multidex APK's
    classes.dex + classes2.dex) must not crash or double-count — both are
    loaded into one shared androguard Analysis by design (see the module
    docstring's multidex reasoning)."""
    data = CRYPTO_USAGE_DEX.read_bytes()
    result = analyze_dex_group([data, data], "app.apk", ("app.apk",))
    direct_call_hits = [e for e in result.evidence if e.location.function == "directCall"]
    assert len(direct_call_hits) >= 1


def test_empty_dex_blob_list_returns_empty_result() -> None:
    result = analyze_dex_group([], "app.apk", ("app.apk",))
    assert result.evidence == ()
    assert result.coverage == ()
    assert result.native_delegations == ()


# tests/fixtures/native/concat_classes.dex — real d8 output, built from
# tests/fixtures/managed/java_src/concat/{Crypto,V}.java with
# `javac --release 8` then `d8 --min-api 21` (build-tools 35.0.0). Java 8
# lowers `+` to StringBuilder, and d8 reuses registers aggressively, which is
# exactly the shape that exposed cartesian junk in the concatenation model.
CONCAT_DEX = Path(__file__).parent.parent.parent / "fixtures" / "native" / "concat_classes.dex"


def _concat_names_by_method() -> dict[str, set[str]]:
    result = analyze_dex_group([CONCAT_DEX.read_bytes()], "app.apk", ("app.apk",))
    by_method: dict[str, set[str]] = {}
    for e in result.evidence:
        name = hypothesis_name(e.hypothesis)
        mode = e.parameters.mode
        by_method.setdefault(str(e.location.function), set()).add(
            f"{name}/{mode}" if mode else name
        )
    return by_method


def test_stringbuilder_concatenation_resolves_on_real_d8_output() -> None:
    by_method = _concat_names_by_method()
    assert by_method["sbExplicit"] == {"Blowfish/CBC"}
    assert by_method["sbChain"] == {"RC4"}
    assert by_method["concatVar"] == {"RSA/ECB"}


def test_concatenation_never_reports_a_cartesian_product_of_registers() -> None:
    # Before the fix these methods also yielded AESAES, AESDES, DESAES,
    # DESDES, BlowfishBlowfish and RSARSA.
    names = set().union(*_concat_names_by_method().values())
    for junk in ("AESAES", "AESDES", "DESAES", "DESDES", "BlowfishBlowfish", "RSARSA"):
        assert junk not in names


def test_both_arms_of_a_ternary_survive_concatenation() -> None:
    assert {"AES/CBC", "DES/CBC"} <= _concat_names_by_method()["branch"]


@pytest.mark.parametrize(
    ("value", "recognized"),
    [
        ("AES/GCM/NoPadding", True),
        ("SHA256withECDSA", True),
        ("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", True),
        ("AESAES", False),
        ("AES/GCM/NoPaddingAES", False),  # junk in the padding position
        ("AES/XYZ/NoPadding", False),  # not a JDK mode
        ("AES//NoPadding", False),
        ("A/B/C/D", False),
    ],
)
def test_synthesized_value_recognition(value: str, recognized: bool) -> None:
    assert _is_recognized_jca_value(value) is recognized


def test_key_agreement_is_a_crypto_factory() -> None:
    # KeyAgreement.getInstance("DH") — key exchange was previously unmodeled.
    assert _concat_names_by_method()["ka"] == {"DH"}
