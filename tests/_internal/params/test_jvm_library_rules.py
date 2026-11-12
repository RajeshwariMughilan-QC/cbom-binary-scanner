"""JVM library call-site rules read from the libraries' own sources (dossier 0033 part B).

`jvm_rules_libs.toml` is generated from vendored release sources; these tests pin that it is
current, that the generator refuses what the sources do not say, and that a compiled class and
its Dalvik twin (tests/fixtures/managed/java_src/SpringPasswords.java) report the values its
calls pass.
"""

from __future__ import annotations

import importlib.util
import logging
import sys
import tempfile
from pathlib import Path
from typing import Any, cast

import pytest

from cbom_binary_scanner._internal import pipeline
from cbom_binary_scanner._internal.cbom.parameters import call_sites
from cbom_binary_scanner._internal.params.apply import apply_rules
from cbom_binary_scanner._internal.params.bytecode_report import link_algorithms
from cbom_binary_scanner._internal.params.jvm_decode import jca_hash_static
from cbom_binary_scanner._internal.params.rules import load_rules

REPO = Path(__file__).resolve().parents[3]
CLASS = REPO / "tests" / "fixtures" / "managed" / "java_classes" / "SpringPasswords.class"
DEX = REPO / "tests" / "fixtures" / "native" / "spring_passwords.dex"
PBKDF2_ENUM = (
    "org/springframework/security/crypto/password/Pbkdf2PasswordEncoder$SecretKeyFactoryAlgorithm"
)


def _generator() -> Any:
    spec = importlib.util.spec_from_file_location(
        "generate_jvm_param_rules_libs_under_test",
        REPO / "scripts" / "generate_jvm_param_rules_libs.py",
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_generated_rules_are_current() -> None:
    assert _generator().main(["--check"]) == 0


def test_java_arguments_split_around_shifts_and_generics() -> None:
    split = _generator()._split_args
    assert [a.strip() for a in split("16, 32, 1, 1 << 12, 3")] == ["16", "32", "1", "1 << 12", "3"]
    assert [a.strip() for a in split("Map<String, Integer> m, x >> 2")] == [
        "Map<String, Integer> m",
        "x >> 2",
    ]


def test_preset_literals_resolve_class_constants_or_stay_unread() -> None:
    literal = _generator()._literal
    assert literal("1 << 14") == 16384
    assert literal("DEFAULT_MEMORY", {"DEFAULT_MEMORY": "1 << 14"}) == 16384
    assert literal("someCall()") is None  # never guessed


def test_enum_strings_are_read_from_the_declaration_or_refused() -> None:
    enum_strings = _generator()._enum_strings
    source = """
        private static final String CBC_NAME = "AES/CBC/PKCS5Padding";
        public enum CipherAlgorithm {
            CBC(CBC_NAME, NULL_IV), GCM("AES/GCM/NoPadding", KeyGenerators.secureRandom(16));
        }"""
    assert enum_strings(source, "CipherAlgorithm") == {
        "CBC": "AES/CBC/PKCS5Padding",
        "GCM": "AES/GCM/NoPadding",
    }
    with pytest.raises(ValueError, match="not a string"):
        enum_strings("enum E { A(computeName(), 1); }", "E")


def test_delegation_needs_exactly_one_fitting_constructor() -> None:
    g = _generator()
    cls = "p/Enc"
    members = [
        g.Member(cls, "<init>", (("String", "password"), ("CharSequence", "salt")), False, "",
                 "{ this(password, salt, null, Alg.CBC); }"),
        g.Member(cls, "<init>", (("String", "password"), ("CharSequence", "salt"),
                                 ("Gen", "iv"), ("Alg", "alg")), False, "", "{ init(); }"),
        g.Member(cls, "<init>", (("Key", "key"), ("Gen", "iv"), ("Alg", "alg")), False, "",
                 "{ x(); }"),
    ]  # fmt: skip
    args, passed = g._delegate([("pw.toString()", "String", {}), ("s", "", {})], cls, {}, members)
    assert [a for a, _, _ in args] == ["pw.toString()", "s", "null", "Alg.CBC"]
    assert "password" in passed
    # The only 3-parameter constructor takes a Key, not a String: nothing fits, none followed.
    start: list[tuple[str, str, dict[str, str]]] = [
        ("pw.toString()", "String", {}),
        ("g", "", {}),
        ("Alg.GCM", "Alg", {}),
    ]
    assert g._delegate(start, cls, {}, members) == (start, frozenset())


def test_static_hash_decoder_reads_the_enum_constant_only() -> None:
    assert jca_hash_static([{"sym": f"{PBKDF2_ENUM}.PBKDF2WithHmacSHA256"}], None) == ["SHA-256"]
    assert jca_hash_static([{"sym": f"{PBKDF2_ENUM}.PBKDF2WithHmacSHA1"}], None) == ["SHA-1"]
    assert jca_hash_static([{"str": "PBKDF2WithHmacSHA256"}], None) == []  # not a field
    assert jca_hash_static([{"int": 256}], None) == []


EXPECTED: dict[tuple[str, str], tuple[str, dict[str, list[object]]]] = {
    ("argon2", "Argon2PasswordEncoder.<init>"): (
        "Argon2id",
        # memory is in KiB (`withMemoryAsKB`): 1 << 16 KiB; in DEX a `const/high16`
        {"salt_size": [16], "output_size": [32], "parallelism": [4],
         "memory_cost": [64 * 1024 * 1024], "iterations": [3]},
    ),
    ("argon2Preset", "Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8"): (
        "Argon2id",
        {"salt_size": [16], "output_size": [32], "parallelism": [1],
         "memory_cost": [16 * 1024 * 1024], "iterations": [2]},
    ),
    ("scrypt", "SCryptPasswordEncoder.<init>"): (
        "scrypt",  # memory = 128 * N * r
        {"iterations": [32768], "memory_cost": [128 * 32768 * 8], "parallelism": [2],
         "output_size": [32], "salt_size": [16]},
    ),
    ("scryptPreset", "SCryptPasswordEncoder.defaultsForSpringSecurity_v4_1"): (
        "scrypt",
        {"iterations": [16384], "memory_cost": [128 * 16384 * 8], "parallelism": [1],
         "output_size": [32], "salt_size": [64]},
    ),
    ("bcrypt", "BCryptPasswordEncoder.<init>"): ("bcrypt", {"iterations": [2**12]}),
    ("bcryptVersioned", "BCryptPasswordEncoder.<init>"): ("bcrypt", {"iterations": [2**14]}),
    ("bcryptRandom", "BCryptPasswordEncoder.<init>"): ("bcrypt", {"iterations": [2**11]}),
    ("pbkdf2", "Pbkdf2PasswordEncoder.<init>"): (
        "PBKDF2",
        {"salt_size": [24], "iterations": [600000], "hash_algorithm": ["SHA-512"]},
    ),
    ("pbkdf2Preset", "Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8"): (
        "PBKDF2",
        {"salt_size": [16], "iterations": [310000], "hash_algorithm": ["SHA-256"]},
    ),
    # Encryptors / AesBytesEncryptor: the enum's string is the transformation; a password is
    # stretched to a 256-bit key (`new PBEKeySpec(..., 1024, 256)`), a SecretKey is not.
    ("aesStronger", "Encryptors.stronger"): (
        "AES", {"key_size": [256], "mode": ["GCM"], "padding": ["none"]},
    ),
    ("aesText", "Encryptors.text"): (  # text -> standard -> this(..., CipherAlgorithm.CBC)
        "AES", {"key_size": [256], "mode": ["CBC"], "padding": ["PKCS7"]},
    ),
    ("aesGcm", "AesBytesEncryptor.<init>"): (
        "AES", {"key_size": [256], "mode": ["GCM"], "padding": ["none"]},
    ),
    ("aesWithKey", "AesBytesEncryptor.<init>"): ("AES", {"mode": ["CBC"], "padding": ["PKCS7"]}),
}  # fmt: skip


JASYPT: dict[tuple[str, str], tuple[str, dict[str, list[object]]]] = {
    # util classes: the constructor configures a core object; the core's defaults otherwise
    ("basicText", "BasicTextEncryptor.<init>"): (
        "PBEWithMD5AndDES", {"hash_algorithm": ["MD5"], "iterations": [1000]},
    ),
    ("strongText", "StrongTextEncryptor.<init>"): (
        "PBEWithMD5AndTripleDES", {"hash_algorithm": ["MD5"], "iterations": [1000]},
    ),
    ("aes256Text", "AES256TextEncryptor.<init>"): (
        "PBEWithHMACSHA512AndAES_256", {"hash_algorithm": ["SHA-512"], "iterations": [1000]},
    ),
    ("basicPassword", "BasicPasswordEncryptor.<init>"): (
        "MD5", {"iterations": [1000], "salt_size": [8]},
    ),
    ("strongPassword", "StrongPasswordEncryptor.<init>"): (
        "SHA-256", {"iterations": [100000], "salt_size": [16]},
    ),
    # Digester: iterations / salt fixed by its constants; the algorithm can be set later, so it
    # is the argument's, or the setter's -- passed to the object's other findings
    ("utilDigesterNamed", "Digester.<init>"): ("SHA-384", {"iterations": [1], "salt_size": [0]}),
    ("utilDigesterSet", "Digester.<init>"): ("SHA-256", {"iterations": [1], "salt_size": [0]}),
    ("utilDigesterSet", "Digester.setAlgorithm"): ("SHA-256", {}),
    ("configurablePassword", "ConfigurablePasswordEncryptor.setAlgorithm"): ("SHA-1", {}),
    # core objects configured by setters: setAlgorithm names the object's algorithm
    ("configuredPbe", "StandardPBEStringEncryptor.setAlgorithm"): (
        "PBEWithHMACSHA256AndAES_128", {"hash_algorithm": ["SHA-256"]},
    ),
    ("configuredPbe", "StandardPBEStringEncryptor.setKeyObtentionIterations"): (
        "PBEWithHMACSHA256AndAES_128", {"iterations": [5000]},
    ),
    ("pooledPbe", "PooledPBEStringEncryptor.setAlgorithm"): (
        "PBEWithSHA1AndDESede", {"hash_algorithm": ["SHA-1"]},
    ),
    ("digester", "StandardStringDigester.setAlgorithm"): ("SHA-512", {}),
    ("digester", "StandardStringDigester.setIterations"): ("SHA-512", {"iterations": [50000]}),
    ("digester", "StandardStringDigester.setSaltSizeBytes"): ("SHA-512", {"salt_size": [32]}),
    # `unconfiguredPbe`: no site -- a bare StandardPBEStringEncryptor claims no default
}  # fmt: skip

COMMONS: dict[tuple[str, str], tuple[str, dict[str, list[object]]]] = {
    # the transformation, read as Cipher.getInstance's is
    ("ctr", "CryptoCipherFactory.getCryptoCipher"): ("AES", {"mode": ["CTR"], "padding": ["none"]}),
    ("cbc", "Utils.getCipherInstance"): ("AES", {"mode": ["CBC"], "padding": ["PKCS7"]}),
}

JOSE: dict[tuple[str, str], tuple[str, dict[str, list[object]]]] = {
    # named as Python's JOSE rules name them (jose_alg); a JWE header's `enc` is not read
    ("nimbusRs256", "JWSHeader.<init>"): ("RSA-SHA-256", {}),
    ("nimbusBuilderEs256", "JWSHeader$Builder.<init>"): ("ECDSA-P-256-SHA-256", {}),
    ("nimbusJwe", "JWEHeader.<init>"): ("RSA-OAEP-SHA-256", {}),
    # jose4j: inherited setter, called through the subclass; inlined string constants
    ("jose4jPs256", "JsonWebSignature.setAlgorithmHeaderValue"): ("RSA-PSS-SHA-256", {}),
    ("jose4jJwe", "JsonWebEncryption.setAlgorithmHeaderValue"): ("AES-256-KW", {}),
    ("jose4jJwe", "JsonWebEncryption.setEncryptionMethodHeaderParameter"): (
        "AES-128-CBC-HMAC-SHA-256",
        {},
    ),
}

TINK: dict[tuple[str, str], tuple[str, dict[str, list[object]]]] = {
    # a template name / Predefined constant -> its key manager's parameters builder values
    ("byName", "KeyTemplates.get"): (
        "AES", {"key_size": [256], "mode": ["GCM"], "tag_size": [16], "nonce_size": [12]},
    ),
    ("entryByName", "KeysetHandle.generateEntryFromParametersName"): (
        "ECDSA", {"hash_algorithm": ["SHA-512"], "curve": ["P-384"]},  # Tink's ECDSA_P384
    ),
    ("byConstant", "KeysetHandle.generateNew"): ("ChaCha20-Poly1305", {}),
    ("signatureConstant", "KeysetHandle.generateNew"): (
        "RSA",
        {"key_size": [3072], "padding": ["PSS"], "hash_algorithm": ["SHA-256"], "salt_size": [32]},
    ),
}  # fmt: skip

FIXTURES = REPO / "tests" / "fixtures"
CASES = [
    (CLASS, EXPECTED),
    (DEX, EXPECTED),
    (FIXTURES / "managed" / "java_classes" / "JasyptUsage.class", JASYPT),
    (FIXTURES / "native" / "jasypt_usage.dex", JASYPT),
    (FIXTURES / "managed" / "java_classes" / "CommonsCryptoUsage.class", COMMONS),
    (FIXTURES / "native" / "commons_crypto_usage.dex", COMMONS),
    (FIXTURES / "managed" / "java_classes" / "JoseUsage.class", JOSE),
    (FIXTURES / "native" / "jose_usage.dex", JOSE),
    (FIXTURES / "managed" / "java_classes" / "TinkUsage.class", TINK),
    (FIXTURES / "native" / "tink_usage.dex", TINK),
]


@pytest.mark.parametrize(
    ("path", "expected"),
    CASES,
    ids=[f"{p.stem}-{p.suffix[1:]}" for p, _ in CASES],
)
def test_library_calls_report_the_values_passed(path: Path, expected: dict[Any, Any]) -> None:
    result = pipeline.scan_artifact(
        path, logger=logging.getLogger("test"), temp_dir_factory=tempfile.TemporaryDirectory
    )
    reports = [r for r in result.parameters if r.engine == "bytecode"]
    got = {
        (str(s["caller"]).rsplit(".", 1)[-1], str(s["api"]).rsplit("/", 1)[-1]): (
            s.get("algorithm"),
            {k: v["values"] for k, v in cast(dict[str, Any], s.get("parameters", {})).items()},
        )
        for s in call_sites(reports)
    }
    assert got == expected
    assert [u.symbol for r in reports for u in r.unclassified] == []


def _fact(callee: str, address: str, *args: list[dict[str, object]], **extra: object) -> Any:
    return {"caller": "C.m", "callee": callee, "address": address, "args": list(args), **extra}


def test_a_setter_names_its_object_algorithm_only_when_it_names_one() -> None:
    enc = "org/jasypt/encryption/pbe/StandardPBEStringEncryptor"

    def iterations_algorithm(*names: str) -> str:
        facts = [_fact(f"{enc}.<init>", "1", site=[1])]
        facts += [
            _fact(f"{enc}.setAlgorithm", str(10 + i), [{"str": n}], receiver=[1])
            for i, n in enumerate(names)
        ]
        facts.append(_fact(f"{enc}.setKeyObtentionIterations", "20", [{"int": 4000}], receiver=[1]))
        findings = link_algorithms(facts, apply_rules(facts, load_rules("jvm")))
        (found,) = [f for f in findings if f.field == "iterations"]
        return found.algorithm

    assert iterations_algorithm("PBEWithMD5AndDES") == "PBEWithMD5AndDES"
    assert iterations_algorithm("PBEWithMD5AndDES", "PBEWithSHA1AndDESede") == ""  # two: none
    assert iterations_algorithm() == ""  # no setter: no default claimed


def test_a_configuring_constructor_implies_only_what_cannot_change_later() -> None:
    g = _generator()
    c = g.CONFIGURABLES[1]  # the digester
    core = g.Member(c.core, "setAlgorithm", (("String", "algorithm"),), False, "", "")
    util = "p/Util"
    ctor = g.Member(
        util,
        "<init>",
        (),
        False,
        "",
        "{ this.d = new StandardByteDigester(); this.d.setIterations(7); }",
    )
    setter = g.Member(util, "setIterations", (("int", "n"),), False, "",
                      "{ this.d.setIterations(n); }")  # fmt: skip
    defaults = {"setAlgorithm": {"r": "MD5"}, "setIterations": {"r": 1000},
                "setSaltSizeBytes": {"r": 8}}  # fmt: skip
    made = "StandardByteDigester"
    read = g._constructor_reads(ctor, [core, ctor], "", made, c, defaults, "r")
    assert read["fixed"] == {"setAlgorithm": "MD5", "setIterations": 7, "setSaltSizeBytes": 8}
    read = g._constructor_reads(ctor, [core, ctor, setter], "", made, c, defaults, "r")
    assert "setIterations" not in read["fixed"]  # a public setter can change it


def test_the_reader_names_nested_classes_and_finds_superclasses() -> None:
    g = _generator()
    source = """==== a/b/Outer.java ====
package a.b;
/** The class names below are in a comment: class Fake { */
public class Outer extends Base {
    public Outer(int size) { this.s = "class Nope {"; }
    public static class Builder {
        public Builder(final Alg alg) { }
        public Builder keyID(String id) { return this; }
    }
}
"""
    files, members = g.read_members(source)
    found = {(m.cls, m.name, m.params) for m in members}
    assert ("a/b/Outer", "<init>", (("int", "size"),)) in found
    assert ("a/b/Outer$Builder", "<init>", (("Alg", "alg"),)) in found
    assert ("a/b/Outer$Builder", "keyID", (("String", "id"),)) in found
    assert g.superclasses(files) == {"a/b/Outer": "a/b/Base"}


def test_a_builder_chain_is_read_without_its_nested_calls() -> None:
    chain = _generator()._chain
    expr = (
        "AesCtrHmacAeadParameters.builder().setAesKeySizeBytes(16).setHmacKeySizeBytes(32)"
        ".setTagSizeBytes(16).setIvSizeBytes(16).setHashType(HashType.SHA256)"
        ".setVariant(Variant.TINK).setParameters(Other.builder().setKeySizeBytes(99).build())"
        ".build()"
    )
    cls, calls = chain(expr)
    assert cls == "AesCtrHmacAeadParameters"
    assert [name for name, _ in calls] == [
        "setAesKeySizeBytes", "setHmacKeySizeBytes", "setTagSizeBytes", "setIvSizeBytes",
        "setHashType", "setVariant", "setParameters", "build",
    ]  # fmt: skip
    fields = _generator()._tink_fields(cls, calls)
    assert fields == {
        "algorithm": "AES", "mode": "CTR", "key_size": 128, "tag_size": 16, "nonce_size": 16,
        "hash_algorithm": "SHA-256",
    }  # fmt: skip
    assert chain("Ed25519Parameters.create(Variant.NO_PREFIX)") == ("Ed25519Parameters", [])
    assert chain("someHelper(16)") is None
