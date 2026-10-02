"""Key sizes, curves, modes and method attribution for .NET, on real compiler output.

`tests/fixtures/managed/dotnet_dll/ParamUsage.dll` is `dotnet_src/ParamUsage.cs` built with
the .NET 8.0.400 SDK (`dotnet build -c Release`). The .NET 10 post-quantum types cannot be
compiled with that SDK, so their handling is tested on hand-built IL below, and is labelled
as such.
"""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.evidence import EvidenceRecord, hypothesis_name
from cbom_binary_scanner._internal.managed import cil_opcodes as op
from cbom_binary_scanner._internal.managed.cilfile import (
    CilMemberRef,
    CilMethod,
    Insn,
    InsnKind,
    build_cil_methods_by_rid,
)
from cbom_binary_scanner._internal.managed.dotnet_metadata import (
    MethodSignature,
    parse_dotnet_metadata,
)
from cbom_binary_scanner._internal.managed.dotnet_parameters import pqc_algorithm_name
from cbom_binary_scanner._internal.managed.dotnet_resolver import analyze_cil_methods

DLL = Path(__file__).parent.parent.parent / "fixtures" / "managed" / "dotnet_dll" / "ParamUsage.dll"


def _by_function() -> dict[str, list[EvidenceRecord]]:
    data = DLL.read_bytes()
    metadata = parse_dotnet_metadata(data)
    assert metadata is not None
    result = analyze_cil_methods(build_cil_methods_by_rid(data, metadata), "ParamUsage.dll", ())
    assert result.coverage == ()
    grouped: dict[str, list[EvidenceRecord]] = {}
    for record in result.evidence:
        assert record.location.function is not None
        grouped.setdefault(record.location.function, []).append(record)
    return grouped


def _sizes(function: str) -> list[int | None]:
    return sorted((e.parameters.key_size for e in _by_function()[function]), key=lambda s: s or 0)


def test_rsa_1024_and_rsa_4096_are_different_findings_with_the_method_that_made_them() -> None:
    (small,) = _by_function()["Rsa1024"]
    (large,) = _by_function()["Rsa4096"]
    assert hypothesis_name(small.hypothesis) == hypothesis_name(large.hypothesis) == "RSA"
    assert (small.parameters.key_size, large.parameters.key_size) == (1024, 4096)
    assert small.location.file == "ParamUsage" and small.location.function == "Rsa1024"


def test_constructors_of_concrete_provider_types_carry_their_size() -> None:
    assert _sizes("RsaProvider") == [2048]  # new RSACryptoServiceProvider(2048)
    assert _sizes("RsaCngKey") == [3072]  # new RSACng(3072)
    assert _by_function()["RsaProvider"][0].operation == "algorithm_instance"


def test_size_from_a_local_variable_and_from_both_arms_of_a_conditional() -> None:
    assert _sizes("RsaFromLocal") == [3072]
    assert _sizes("TernarySize") == [2048, 4096]


def test_curve_comes_from_the_curve_argument_not_the_algorithm_name() -> None:
    (named,) = _by_function()["EcNamed"]
    assert (hypothesis_name(named.hypothesis), named.parameters.curve) == ("ECDSA", "nistP256")
    (friendly,) = _by_function()["EcFriendly"]
    assert friendly.parameters.curve == "nistP384"
    (ecdh,) = _by_function()["EcdhP521"]
    assert (hypothesis_name(ecdh.hypothesis), ecdh.parameters.curve) == ("ECDH", "nistP521")


def test_property_setters_reach_the_object_aes_create_returned() -> None:
    (aes,) = _by_function()["Aes256Cbc"]
    assert (aes.parameters.key_size, aes.parameters.mode, aes.parameters.padding) == (
        256,
        "CBC",
        "PKCS7",
    )


def test_aes_gcm_takes_its_key_size_from_the_array_it_is_given() -> None:
    (gcm,) = _by_function()["Gcm"]
    assert (gcm.parameters.key_size, gcm.parameters.mode) == (256, "GCM")  # new byte[32]; tag 16


def test_types_without_a_stated_parameter_are_still_located_findings() -> None:
    for function, algorithm in (
        ("AesManagedDefault", "AES"),
        ("TripleDesDefault", "TripleDES"),
        ("LegacyDes", "DES"),
        ("Sha256", "SHA256"),
        ("Md5Provider", "MD5"),
    ):
        (record,) = _by_function()[function]
        assert hypothesis_name(record.hypothesis) == algorithm
        assert record.parameters.key_size is None
        assert record.location.function == function


def test_random_number_generator_and_pbkdf2_hash() -> None:
    (rng,) = _by_function()["Rng"]
    assert rng.operation == "random_generation"
    (kdf,) = _by_function()["Pbkdf2"]
    assert hypothesis_name(kdf.hypothesis) == "PBKDF2"
    assert kdf.parameters.hash_algorithm == "SHA256"


# --- hand-built IL: .NET 10 post-quantum types, and the namespace guard ----------------


def _call(owner: str, name: str, *, params: int, namespace: str, static: bool = True) -> Insn:
    member = CilMemberRef(
        owner_name=owner,
        name=name,
        signature=MethodSignature(has_this=not static, param_count=params, returns_void=False),
        method_rid=None,
        owner_namespace=namespace,
    )
    return Insn(0, InsnKind.CALL, op.CALL, member=member)


def _method(*instructions: Insn) -> dict[int, CilMethod]:
    placed = tuple(
        Insn(i * 5, ins.kind, ins.opcode, ins.text, ins.member, ins.slot, ins.int_value)
        for i, ins in enumerate((*instructions, Insn(0, InsnKind.RET, op.RET)))
    )
    signature = MethodSignature(has_this=False, param_count=0, returns_void=False)
    return {1: CilMethod("App", "Keys", "Make", signature, 0, placed)}


def test_pqc_algorithm_property_names_map_to_registry_names() -> None:
    assert pqc_algorithm_name("MLKem768") == "ML-KEM-768"
    assert pqc_algorithm_name("MLDsa65") == "ML-DSA-65"
    assert pqc_algorithm_name("SlhDsaSha2_128s") == "SLH-DSA-SHA2-128s"
    assert pqc_algorithm_name("SlhDsaShake256f") == "SLH-DSA-SHAKE-256f"
    assert pqc_algorithm_name("Something") is None


def test_net10_pqc_generate_key_names_the_algorithm_from_the_algorithm_property() -> None:
    ns = "System.Security.Cryptography"
    methods = _method(
        _call("MLKemAlgorithm", "get_MLKem768", params=0, namespace=ns),
        _call("MLKem", "GenerateKey", params=1, namespace=ns),
    )
    result = analyze_cil_methods(methods, "Keys.dll", ())
    assert [hypothesis_name(e.hypothesis) for e in result.evidence] == ["ML-KEM-768"]
    assert result.evidence[0].location.function == "Make"


def test_an_applications_own_rsa_class_is_not_a_bcl_finding() -> None:
    """The guard is the namespace: `MyApp.RSA.Create(1024)` is not System.Security.Cryptography."""
    ldc = Insn(0, InsnKind.LDC_I4, op.LDC_I4, int_value=1024)
    methods = _method(ldc, _call("RSA", "Create", params=1, namespace="MyApp"))
    assert analyze_cil_methods(methods, "Keys.dll", ()).evidence == ()
