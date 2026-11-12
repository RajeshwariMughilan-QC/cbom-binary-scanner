"""The JVM / Android call-site parameter rules and their pass (dossier 0023).

Rules: generated from sonar-cryptography's Java rules and CrySL (`jvm_rules_pqca.toml`), plus
`jvm_rules.toml`. Facts: `managed/jvm_facts.py` (class files) and `managed/dex_facts.py` (Dalvik).
The bench's managed samples measure the whole (the dossier); these tests pin each piece.
"""

from __future__ import annotations

import importlib.util
import logging
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any

import pytest

from cbom_binary_scanner._internal import pipeline
from cbom_binary_scanner._internal.cbom.parameters import call_sites
from cbom_binary_scanner._internal.params.apply import apply_rules
from cbom_binary_scanner._internal.params.bytecode_report import (
    build_bytecode_report,
    link_algorithms,
)
from cbom_binary_scanner._internal.params.decode import decode
from cbom_binary_scanner._internal.params.rules import load_rules

REPO = Path(__file__).resolve().parents[3]
PARAMS = REPO / "src" / "cbom_binary_scanner" / "_internal" / "params"
CLASS = REPO / "tests" / "fixtures" / "managed" / "java_classes" / "ParamUsage.class"
DEX = REPO / "tests" / "fixtures" / "native" / "param_classes.dex"


def _script(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(
        f"{name}_under_test", REPO / "scripts" / f"{name}.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _fact(
    callee: str, address: str, *args: list[dict[str, object]], **extra: object
) -> dict[str, object]:
    return {"caller": "C.m", "callee": callee, "address": address, "args": list(args), **extra}


# --- the knowledge ----------------------------------------------------------------------------


def test_generated_files_are_current() -> None:
    assert _script("generate_jvm_param_rules").main(["--check"]) == 0


def test_an_upstream_rule_the_api_contradicts_is_left_out_and_named() -> None:
    text = (PARAMS / "jvm_rules_pqca.toml").read_text(encoding="utf-8")
    assert "# left out: pqca.jvm.jcamacgetinstance.mac_get_instance_3" in text
    assert "mac_get_instance_3" not in {r.id.rsplit(".", 1)[-1] for r in load_rules("jvm").rules}


def test_hand_written_rules_name_calls_the_knowledge_base_lists() -> None:
    signatures = _script("generate_jvm_param_rules").kb_signatures()
    hand = tomllib.loads((PARAMS / "jvm_rules.toml").read_text(encoding="utf-8"))["rule"]
    problems = []
    for rule in hand:
        for symbol in rule["symbols"]:
            if symbol.startswith(("javax/net/ssl/", "javax/crypto/KEM.")):
                continue  # JSSE and the Java 21 KEM: not in the knowledge base's listing
            counts = signatures.get(symbol)
            if counts is None:
                problems.append(f"{rule['id']}: {symbol} not listed")
            elif "arity" in rule and rule["arity"] not in counts:
                problems.append(f"{rule['id']}: {symbol} has {sorted(counts)}, not {rule['arity']}")
    assert problems == []


# --- decoders ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("decoder", "text", "expected"),
    [
        ("jca_algorithm", "AES/GCM/NoPadding", ["AES"]),
        ("jca_mode", "AES/CFB8/NoPadding", ["CFB"]),
        ("jca_mode", "RSA/ECB/PKCS1Padding", []),  # RSA's "ECB" is not a mode
        ("jca_mode", "AES", []),
        ("jca_padding", "AES/CBC/PKCS5Padding", ["PKCS7"]),
        ("jca_padding", "RSA/ECB/OAEPWithSHA-256AndMGF1Padding", ["OAEP"]),
        ("jca_padding", "SHA256withRSA", ["PKCS1v15"]),
        ("jca_padding", "SHA256withRSA/PSS", ["PSS"]),
        ("jca_hash", "RSA/ECB/OAEPWithSHA-256AndMGF1Padding", ["SHA-256"]),
        ("jca_hash", "HmacSHA256", ["SHA-256"]),
        ("jca_hash", "PBKDF2WithHmacSHA1", ["SHA-1"]),
        ("jca_hash", "PBEWithMD5AndDES", ["MD5"]),
        ("jca_hash", "SHA384withECDSA", ["SHA-384"]),
        ("jca_hash", "SHA-256", []),  # the digest itself is the algorithm, not a separate hash
        ("jca_hash", "SHA1PRNG", []),
        ("jca_curve", "secp256r1", ["P-256"]),
        ("jca_curve", "brainpoolP256r1", ["brainpoolP256r1"]),
        ("jca_tls_protocol", "TLSv1.3", ["TLS 1.3"]),
        ("jca_tls_protocol", "TLS", ["provider default"]),
        ("jca_tls_protocol", "Bogus", []),
        ("jca_cipher_suites", "TLS_AES_128_GCM_SHA256", ["TLS_AES_128_GCM_SHA256"]),
        ("jca_mode_name", "GCM", ["GCM"]),
        ("jca_padding_name", "PKCS7Padding", ["PKCS7"]),
        ("jca_hash_name", "SHA-512", ["SHA-512"]),
    ],
)
def test_each_decoder(decoder: str, text: str, expected: list[object]) -> None:
    assert decode(decoder, [{"str": text}], load_rules("jvm")) == expected


# --- rules on facts ---------------------------------------------------------------------------


def test_an_overload_with_another_arity_is_not_the_rules() -> None:
    rules = load_rules("jvm")
    two = _fact("javax/crypto/Mac.getInstance", "1", [{"str": "HmacSHA256"}], [{"str": "BC"}])
    three = _fact("javax/crypto/Mac.getInstance", "2", [{"str": "HmacSHA1"}], [], [])
    found = {(f.address, f.field): f.values for f in apply_rules([two, three], rules)}
    assert found[("1", "hash_algorithm")] == ("SHA-256",)
    assert not any(address == "2" for address, _ in found)


def test_a_call_takes_the_algorithm_of_the_object_it_acts_on() -> None:
    facts = [
        _fact("java/security/KeyPairGenerator.getInstance", "3", [{"str": "RSA"}], site=[3]),
        _fact(
            "java/security/spec/RSAKeyGenParameterSpec.<init>", "9", [{"int": 4096}], [], site=[7]
        ),
        _fact("java/security/KeyPairGenerator.initialize", "12", [{"site": 7}], receiver=[3]),
        _fact("java/security/KeyPairGenerator.initialize", "15", [{"int": 2048}], receiver=[3]),
    ]
    findings = link_algorithms(facts, apply_rules(facts, load_rules("jvm")))
    by_address = {(f.address, f.field): (f.algorithm, f.values) for f in findings}
    assert by_address[("15", "key_size")] == ("RSA", (2048,))
    assert by_address[("9", "key_size")] == ("RSA", (4096,))  # the spec, through initialize


def test_two_candidate_algorithms_pass_nothing_on() -> None:
    facts = [
        _fact(
            "java/security/KeyPairGenerator.getInstance",
            "3",
            [{"str": "RSA"}, {"str": "DSA"}],
            site=[3],
        ),
        _fact("java/security/KeyPairGenerator.initialize", "8", [{"int": 2048}], receiver=[3]),
    ]
    findings = link_algorithms(facts, apply_rules(facts, load_rules("jvm")))
    (size,) = [f for f in findings if f.field == "key_size"]
    assert size.algorithm == ""


def test_the_report_lists_a_decision_point_no_rule_reads() -> None:
    fact = _fact("java/security/Example.choose", "1", [{"str": "X"}])
    report = build_bytecode_report("u", [fact], lambda name: name == "java/security/Example.choose")
    assert (report.engine, report.language) == ("bytecode", "jvm")
    assert [u.symbol for u in report.unclassified] == ["java/security/Example.choose"]


# --- end to end: a class file and its Dalvik twin ---------------------------------------------


def _sites(path: Path) -> tuple[list[dict[str, Any]], list[Any]]:
    result = pipeline.scan_artifact(
        path, logger=logging.getLogger("test"), temp_dir_factory=tempfile.TemporaryDirectory
    )
    reports = [r for r in result.parameters if r.engine == "bytecode"]
    assert reports and all(r.language == "jvm" for r in reports)
    return call_sites(reports), [u for r in reports for u in r.unclassified]


def _by_method(sites: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
    return {
        (str(s["caller"]).rsplit(".", 1)[-1], str(s["api"]).rsplit("/", 1)[-1]): s for s in sites
    }


@pytest.mark.parametrize("path", [CLASS, DEX], ids=["class", "dex"])
def test_bytecode_call_sites_carry_linked_parameters(path: Path) -> None:
    sites, unclassified = _sites(path)
    by = _by_method(sites)

    def params(method: str, api: str) -> dict[str, list[object]]:
        site = by[(method, api)]
        return {k: v["values"] for k, v in site["parameters"].items()}

    assert by[("rsa4096", "KeyPairGenerator.initialize")]["algorithm"] == "RSA"
    assert params("rsa4096", "KeyPairGenerator.initialize") == {"key_size": [4096]}
    assert params("ternarySize", "KeyPairGenerator.initialize") == {"key_size": [2048, 3072]}
    assert params("rsaViaSpec", "RSAKeyGenParameterSpec.<init>") == {"key_size": [2048]}
    assert by[("ecP256", "ECGenParameterSpec.<init>")]["parameters"]["curve"]["values"] == ["P-256"]
    assert params("pbkdf2", "PBEKeySpec.<init>") == {"key_size": [256], "iterations": [10000]}
    assert params("pbkdf2", "SecretKeyFactory.getInstance") == {"hash_algorithm": ["SHA-256"]}
    assert params("signWithGeneratedPair", "Signature.getInstance") == {
        "padding": ["PKCS1v15"],
        "hash_algorithm": ["SHA-256"],
    }
    assert params("keySpecLength", "Cipher.getInstance") == {"mode": ["CBC"], "padding": ["PKCS7"]}
    # The varargs array of `setBlockModes(KeyProperties.BLOCK_MODE_GCM)` is read from DEX too
    # (`String[]` via filled-new-array / aput-object; a gap until 2026-11-12): nothing unread.
    assert {u.symbol for u in unclassified} == set()
    modes = [
        s["parameters"]["mode"]["values"]
        for (caller, api), s in by.items()
        if caller == "androidKeystoreAes" and "mode" in s.get("parameters", {})
    ]
    assert modes == ([["GCM"]] if path == DEX else [])  # the Android method is in the DEX


def test_android_keystore_builder_size_is_the_generators() -> None:
    by = _by_method(_sites(DEX)[0])
    builder = [s for (m, api), s in by.items() if api.endswith("Builder.setKeySize")]
    assert [(s["algorithm"], s["parameters"]["key_size"]["values"]) for s in builder] == [
        ("AES", [256])
    ]


def test_every_in_scope_java_decision_point_is_read_or_explained() -> None:
    coverage = _script("param_api_coverage").coverage
    for library in ("jdk_crypto_core", "javax_xml_crypto", "android-keystore"):
        assert coverage(library).missing == (), library
    assert len(coverage("jdk_crypto_core").covered) >= 64  # 2026-11-07; 35 before dossier 0023
