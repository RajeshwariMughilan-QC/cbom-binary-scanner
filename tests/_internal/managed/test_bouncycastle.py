"""BouncyCastle lightweight API (`managed/bouncycastle.py`) through the JVM and CIL resolvers.

Hand-assembled instruction sequences in the exact shapes javac / Roslyn emit for
`new GCMBlockCipher(new AESEngine())`, BouncyCastle 1.73+'s `newInstance` factories, and
`new HMac(new SHA256Digest())`.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.evidence import EvidenceRecord, hypothesis_name
from cbom_binary_scanner._internal.managed import bouncycastle as bc
from cbom_binary_scanner._internal.managed import cil_opcodes as cil
from cbom_binary_scanner._internal.managed import jvm_opcodes as op
from cbom_binary_scanner._internal.managed.cilfile import CilMemberRef, CilMethod
from cbom_binary_scanner._internal.managed.cilfile import Insn as CilInsn
from cbom_binary_scanner._internal.managed.cilfile import InsnKind as CilKind
from cbom_binary_scanner._internal.managed.classfile import (
    Insn,
    InsnKind,
    MemberRef,
    ParsedClass,
    ParsedMethod,
)
from cbom_binary_scanner._internal.managed.dotnet_metadata import MethodSignature
from cbom_binary_scanner._internal.managed.dotnet_resolver import analyze_cil_methods
from cbom_binary_scanner._internal.managed.resolver import analyze_managed_classes

ENGINES = "org/bouncycastle/crypto/engines/"
MODES = "org/bouncycastle/crypto/modes/"
DIGESTS = "org/bouncycastle/crypto/digests/"


# ---------------------------------------------------------------- table


def test_table_serves_both_spellings() -> None:
    assert bc.algorithm_class(ENGINES + "AESEngine") == ("AES", "cipher")
    assert bc.algorithm_class("AesEngine") == ("AES", "cipher")
    assert bc.algorithm_class("Sha256Digest") == ("SHA-256", "message_digest")
    assert bc.algorithm_class("ECDsaSigner") == ("ECDSA", "signature")
    assert bc.algorithm_class("MLKEMKeyPairGenerator") == ("ML-KEM", "keypair_generation")
    assert bc.mode_class(MODES + "SICBlockCipher") == "CTR"
    assert bc.mode_class("GcmBlockCipher") == "GCM"
    assert bc.is_hmac_class("org/bouncycastle/crypto/macs/HMac")
    assert bc.algorithm_class("SomethingElse") is None


def test_hmac_name_uses_jca_spelling() -> None:
    assert bc.hmac_name("SHA-256") == "HmacSHA256"
    assert bc.hmac_name("SHA-512/256") == "HmacSHA512256"


def test_namespace_and_package_predicates() -> None:
    assert bc.is_bouncycastle_jvm_class("org/bouncycastle/crypto/engines/AESEngine")
    assert not bc.is_bouncycastle_jvm_class("com/acme/AESEngine")
    assert bc.is_bouncycastle_namespace("Org.BouncyCastle.Crypto.Engines")
    assert bc.is_bouncycastle_namespace("Org.BouncyCastle")
    assert not bc.is_bouncycastle_namespace("Org.BouncyCastleX")
    # Spongy Castle: BouncyCastle repackaged as org.spongycastle (dossier 0033)
    assert bc.is_bouncycastle_jvm_class("org/spongycastle/crypto/engines/AESEngine")


def test_spongy_castle_lightweight_api_end_to_end() -> None:
    """A class compiled against com.madgag.spongycastle:core 1.58.0.0 (java_src/SpongyUsage)."""
    import logging
    import tempfile
    from pathlib import Path

    from cbom_binary_scanner._internal import pipeline

    path = Path(__file__).resolve().parents[2] / "fixtures/managed/java_classes/SpongyUsage.class"
    result = pipeline.scan_artifact(
        path, logger=logging.getLogger("test"), temp_dir_factory=tempfile.TemporaryDirectory
    )
    found = [(hypothesis_name(e.hypothesis), e.parameters.mode) for e in result.evidence]
    assert found == [("AES", "GCM"), ("HmacSHA256", None)]


def test_tracked_jvm_classes_keeps_only_known_bouncycastle_types() -> None:
    owners = frozenset({ENGINES + "AESEngine", MODES + "GCMBlockCipher", "com/acme/AESEngine"})
    assert bc.tracked_jvm_classes(owners) == {ENGINES + "AESEngine", MODES + "GCMBlockCipher"}
    assert "aesengine" in bc.dotnet_simple_names()


# ---------------------------------------------------------------- JVM


def _insn(
    kind: InsnKind,
    *,
    text: str | None = None,
    member: MemberRef | None = None,
    opcode: int = op.INVOKESTATIC,
) -> Insn:
    return Insn(offset=0, kind=kind, text=text, member=member, opcode=opcode)


def _new(owner: str) -> tuple[Insn, ...]:
    """`new Owner(...)` without its arguments: new, dup ... invokespecial <init>."""
    return (_insn(InsnKind.NEW, text=owner, opcode=op.NEW), _insn(InsnKind.OTHER, opcode=op.DUP))


def _init(owner: str, descriptor: str = "()V") -> Insn:
    return _insn(
        InsnKind.INVOKE, member=MemberRef(owner, "<init>", descriptor), opcode=op.INVOKESPECIAL
    )


def _jvm(this_class: str, *instructions: Insn) -> tuple[EvidenceRecord, ...]:
    method = ParsedMethod(
        name="enc",
        descriptor="()V",
        is_native=False,
        instructions=(*instructions, _insn(InsnKind.OTHER, opcode=op.POP)),
    )
    cls = ParsedClass(
        this_class=this_class, super_class="java/lang/Object", fields=(), methods=(method,)
    )
    return analyze_managed_classes((cls,), "app.jar", ()).evidence


WRAP = "(Lorg/bouncycastle/crypto/BlockCipher;)V"


def test_jvm_engine_wrapped_in_gcm_is_aes_gcm() -> None:
    evidence = _jvm(
        "com/acme/BcEngines",
        *_new(MODES + "GCMBlockCipher"),
        *_new(ENGINES + "AESEngine"),
        _init(ENGINES + "AESEngine"),
        _init(MODES + "GCMBlockCipher", WRAP),
    )
    assert [(hypothesis_name(e.hypothesis), e.parameters.mode) for e in evidence] == [
        ("AES", "GCM")
    ]
    assert evidence[0].operation == "cipher"


def test_jvm_static_newinstance_factories() -> None:
    evidence = _jvm(
        "com/acme/Modern",
        _insn(
            InsnKind.INVOKE,
            member=MemberRef(
                ENGINES + "AESEngine", "newInstance", "()Lorg/bouncycastle/crypto/MultiBlockCipher;"
            ),
        ),
        _insn(
            InsnKind.INVOKE,
            member=MemberRef(
                MODES + "CBCBlockCipher",
                "newInstance",
                "(Lorg/bouncycastle/crypto/BlockCipher;)Lorg/bouncycastle/crypto/modes/CBCModeCipher;",
            ),
        ),
    )
    assert [(hypothesis_name(e.hypothesis), e.parameters.mode) for e in evidence] == [
        ("AES", "CBC")
    ]


def test_jvm_hmac_turns_its_digest_into_an_hmac() -> None:
    evidence = _jvm(
        "com/acme/Mac",
        *_new("org/bouncycastle/crypto/macs/HMac"),
        *_new(DIGESTS + "SHA256Digest"),
        _init(DIGESTS + "SHA256Digest"),
        _init("org/bouncycastle/crypto/macs/HMac", "(Lorg/bouncycastle/crypto/Digest;)V"),
    )
    assert [(hypothesis_name(e.hypothesis), e.operation) for e in evidence] == [
        ("HmacSHA256", "mac")
    ]


def test_jvm_bare_digest_and_des_cbc() -> None:
    evidence = _jvm(
        "com/acme/DesCbc",
        *_new(MODES + "CBCBlockCipher"),
        *_new(ENGINES + "DESEngine"),
        _init(ENGINES + "DESEngine"),
        _init(MODES + "CBCBlockCipher", WRAP),
    )
    assert [(hypothesis_name(e.hypothesis), e.parameters.mode) for e in evidence] == [
        ("DES", "CBC")
    ]


def test_jvm_bouncycastle_internals_are_not_application_use() -> None:
    evidence = _jvm(
        "org/bouncycastle/jcajce/provider/symmetric/AES$ECB",
        *_new(ENGINES + "AESEngine"),
        _init(ENGINES + "AESEngine"),
    )
    assert evidence == ()


def test_jvm_mode_wrapping_an_unknown_cipher_adds_nothing() -> None:
    evidence = _jvm(
        "com/acme/Custom",
        *_new(MODES + "GCMBlockCipher"),
        *_new("com/acme/MyCipher"),
        _init("com/acme/MyCipher"),
        _init(MODES + "GCMBlockCipher", WRAP),
    )
    assert evidence == ()


# ---------------------------------------------------------------- .NET


def _newobj(namespace: str, owner: str, params: int = 0) -> CilInsn:
    return CilInsn(
        offset=0,
        kind=CilKind.CALL,
        opcode=cil.NEWOBJ,
        member=CilMemberRef(
            owner_name=owner,
            name=".ctor",
            signature=MethodSignature(has_this=True, param_count=params, returns_void=True),
            method_rid=None,
            owner_namespace=namespace,
        ),
    )


def _cil(owner_namespace: str, *instructions: CilInsn) -> tuple[EvidenceRecord, ...]:
    method = CilMethod(
        owner_namespace=owner_namespace,
        owner_name="BcUse",
        name="Go",
        signature=MethodSignature(has_this=False, param_count=0, returns_void=True),
        local_count=0,
        instructions=instructions,
    )
    return analyze_cil_methods({1: method}, "app.dll", ()).evidence


def test_dotnet_engine_wrapped_in_gcm_is_aes_gcm() -> None:
    evidence = _cil(
        "Acme",
        _newobj("Org.BouncyCastle.Crypto.Engines", "AesEngine"),
        _newobj("Org.BouncyCastle.Crypto.Modes", "GcmBlockCipher", 1),
    )
    assert [(hypothesis_name(e.hypothesis), e.parameters.mode) for e in evidence] == [
        ("AES", "GCM")
    ]


def test_dotnet_hmac_and_digest() -> None:
    evidence = _cil(
        "Acme",
        _newobj("Org.BouncyCastle.Crypto.Digests", "Sha256Digest"),
        _newobj("Org.BouncyCastle.Crypto.Macs", "HMac", 1),
        _newobj("Org.BouncyCastle.Crypto.Engines", "RsaEngine"),
    )
    assert sorted(hypothesis_name(e.hypothesis) for e in evidence) == ["HmacSHA256", "RSA"]


def test_dotnet_same_name_outside_bouncycastle_is_ignored() -> None:
    assert _cil("Acme", _newobj("Acme.Crypto", "AesEngine")) == ()


def test_dotnet_bouncycastle_internals_are_not_application_use() -> None:
    assert (
        _cil(
            "Org.BouncyCastle.Crypto.Modes", _newobj("Org.BouncyCastle.Crypto.Engines", "AesEngine")
        )
        == ()
    )


def test_a_size_chosen_by_the_constructor_is_never_guessed() -> None:
    """`new SHA3Digest(512)`, `new SHAKEDigest(256)`, `new Blake2bDigest(256)`: the class names a
    family only; `CMac(cipher)` wraps any block cipher."""
    from cbom_binary_scanner._internal.managed.bouncycastle import algorithm_class

    for cls, family in (("SHA3Digest", "SHA3"), ("KeccakDigest", "Keccak"),
                        ("SHAKEDigest", "SHAKE"), ("Blake2bDigest", "BLAKE2b"),
                        ("SHA512tDigest", "SHA-512/t"), ("CMac", "CMAC")):  # fmt: skip
        assert algorithm_class(f"org/bouncycastle/crypto/x/{cls}")[0] == family
