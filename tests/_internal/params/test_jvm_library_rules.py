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
from cbom_binary_scanner._internal.params.jvm_decode import jca_hash_static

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


@pytest.mark.parametrize("path", [CLASS, DEX], ids=["class", "dex"])
def test_spring_password_encoders_report_the_values_passed(path: Path) -> None:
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
    assert got == EXPECTED
    assert [u.symbol for r in reports for u in r.unclassified] == []
