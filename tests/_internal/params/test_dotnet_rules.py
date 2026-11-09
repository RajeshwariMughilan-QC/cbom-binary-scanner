""".NET call-site parameter rules and their pass (dossier 0023).

Rules: generated from the knowledge base (`dotnet_rules_kb.toml`: what each call is) plus
`dotnet_rules.toml` (the arguments). Facts: `managed/cil_facts.py`. The bench's .NET samples
measure the whole (the dossier); these tests pin each piece.
"""

from __future__ import annotations

import importlib.util
import logging
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest

from cbom_binary_scanner._internal import pipeline
from cbom_binary_scanner._internal.cbom.parameters import call_sites
from cbom_binary_scanner._internal.params.apply import ParamFinding, apply_rules
from cbom_binary_scanner._internal.params.bytecode_report import (
    build_bytecode_report,
    one_site_per_call,
)
from cbom_binary_scanner._internal.params.decode import decode
from cbom_binary_scanner._internal.params.dotnet_api import is_dotnet_crypto_api, no_parameter
from cbom_binary_scanner._internal.params.rules import load_rules

REPO = Path(__file__).resolve().parents[3]
DLL = REPO / "tests" / "fixtures" / "managed" / "dotnet_dll" / "ParamUsage.dll"
CRYPTO = "System/Security/Cryptography/"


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


def _found(*facts: dict[str, object]) -> dict[tuple[str, str], tuple[object, ...]]:
    return {(f.address, f.field): f.values for f in apply_rules(list(facts), load_rules("dotnet"))}


# --- the knowledge ----------------------------------------------------------------------------


def test_generated_files_are_current() -> None:
    assert _script("generate_dotnet_param_rules").main(["--check"]) == 0


def test_a_call_is_named_as_the_scanners_identification_names_it() -> None:
    by_id = {r.id: r for r in load_rules("dotnet").rules}
    # the scanner's names, so a call site lands on its component; the KB's hint otherwise
    assert by_id["qs.dotnet.tripledes.create"].algorithm == "TripleDES"
    assert by_id["qs.dotnet.aesgcm.ctor"].algorithm == "AES"
    assert by_id["qs.dotnet.hkdf.extract"].algorithm == "HKDF"
    assert by_id["qs.dotnet.rsa.signdata"].operation == "sign"


def test_every_decision_point_is_read_or_explained() -> None:
    c = _script("param_api_coverage").coverage("dotnet")
    assert c.missing == ()
    assert len(c.covered) >= 22  # 2026-11-07


def test_explained_calls_are_not_reported_as_unclassified() -> None:
    assert no_parameter(f"{CRYPTO}RSACng.Create") is not None
    assert not is_dotnet_crypto_api(f"{CRYPTO}RSACng.Create")
    assert is_dotnet_crypto_api(f"{CRYPTO}RSA.Create")


# --- decoders ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("decoder", "value", "expected"),
    [
        ("dotnet_hash_name", {"str": "SHA256"}, ["SHA-256"]),
        ("dotnet_hash_name", {"str": "SHA3_384"}, ["SHA3-384"]),
        ("dotnet_curve", {"str": "nistP256"}, ["P-256"]),
        ("dotnet_curve", {"str": "ECDSA_P384"}, ["P-384"]),
        ("dotnet_curve", {"str": "brainpoolP256r1"}, ["brainpoolP256r1"]),
        ("dotnet_curve", {"str": "ECDsa"}, []),  # Create(string) names the class
        ("dotnet_cipher_mode", {"int": 1}, ["CBC"]),
        ("dotnet_padding_mode", {"int": 2}, ["PKCS7"]),
        ("dotnet_rsa_padding", {"str": "Pss"}, ["PSS"]),
        ("dotnet_rsa_padding", {"str": "OaepSHA256"}, ["OAEP"]),
        ("dotnet_rsa_padding", {"str": "Pkcs1"}, ["PKCS1v15"]),
        ("dotnet_oaep_hash", {"str": "OaepSHA256"}, ["SHA-256"]),
        ("dotnet_oaep_hash", {"str": "Pkcs1"}, []),
        ("dotnet_tls_protocols", {"int": 3072 | 12288}, ["TLS 1.2", "TLS 1.3"]),
        ("dotnet_tls_protocols", {"int": 0}, ["system default"]),
        ("dotnet_length", {"len": 16}, [16]),
        ("dotnet_length", {"int": 32}, [32]),
        ("dotnet_algorithm_name", {"str": "SHA256"}, ["SHA256"]),
        ("dotnet_algorithm_name", {"str": "SHA-256"}, ["SHA256"]),
        ("dotnet_algorithm_name", {"str": "3DES"}, ["TripleDES"]),
        ("dotnet_algorithm_name", {"str": "Bogus"}, []),
    ],
)
def test_each_decoder(decoder: str, value: dict[str, object], expected: list[object]) -> None:
    assert decode(decoder, [value], load_rules("dotnet")) == expected


# --- rules on facts ---------------------------------------------------------------------------


def test_rsa_sign_reads_hash_and_padding_by_overload() -> None:
    found = _found(
        _fact(f"{CRYPTO}RSA.SignData", "1", [], [{"str": "SHA256"}], [{"str": "Pss"}]),
        _fact(f"{CRYPTO}RSA.SignData", "2", [], [], [], [{"str": "SHA384"}], [{"str": "Pkcs1"}]),
        _fact(f"{CRYPTO}RSA.VerifyData", "3", [], [], [{"str": "SHA512"}], [{"str": "Pss"}]),
    )
    assert found[("1", "hash_algorithm")] == ("SHA-256",)
    assert found[("1", "padding")] == ("PSS",)
    assert found[("2", "hash_algorithm")] == ("SHA-384",)
    assert found[("2", "padding")] == ("PKCS1v15",)
    assert found[("3", "padding")] == ("PSS",)


def test_rfc2898_defaults_and_explicit_hash() -> None:
    found = _found(
        _fact(f"{CRYPTO}Rfc2898DeriveBytes.<ctor>", "1", [], [{"len": 16}], [{"int": 10000}]),
        _fact(
            f"{CRYPTO}Rfc2898DeriveBytes.<ctor>",
            "2",
            [],
            [{"int": 32}],
            [{"int": 600000}],
            [{"str": "SHA512"}],
        ),
    )
    assert found[("1", "hash_algorithm")] == ("SHA-1",)  # the class's default
    assert (found[("1", "salt_size")], found[("1", "iterations")]) == ((16,), (10000,))
    assert found[("2", "hash_algorithm")] == ("SHA-512",)
    assert found[("2", "salt_size")] == (32,)


def test_tls_and_name_resolved_algorithms() -> None:
    found = _found(
        _fact(
            "System/Net/Security/SslStream.AuthenticateAsClient",
            "1",
            [{"str": "host"}],
            [],
            [{"int": 3072}],
            [],
        ),
        _fact("System/Net/ServicePointManager.set_SecurityProtocol", "2", [{"int": 12288}]),
        _fact(f"{CRYPTO}CryptoConfig.CreateFromName", "3", [{"str": "SHA256"}]),
        _fact(f"{CRYPTO}RandomNumberGenerator.GetBytes", "4", [{"int": 32}]),
    )
    assert found[("1", "tls_versions")] == ("TLS 1.2",)
    assert found[("2", "tls_versions")] == ("TLS 1.3",)
    assert found[("3", "algorithm")] == ("SHA256",)
    assert found[("4", "output_size")] == (32,)


def test_one_call_read_by_two_rules_is_one_site() -> None:
    facts = [_fact(f"{CRYPTO}RSACng.<ctor>", "7", [{"int": 3072}], site=[2])]
    report = build_bytecode_report("u", facts, is_dotnet_crypto_api, "dotnet")
    (site,) = call_sites([report])
    parameters: dict[str, Any] = site["parameters"]  # type: ignore[assignment]
    assert site["rule"] == "qs.dotnet.rsacng.ctor + qcv.dotnet.asymmetric_ctor.key_size"
    assert (site["algorithm"], site["operation"]) == ("RSA", "keygen")
    assert parameters["key_size"]["values"] == [3072]


def test_one_site_per_call_keeps_distinct_calls_apart() -> None:
    def finding(address: str, rule: str) -> ParamFinding:
        return ParamFinding(
            rule_id=rule,
            origin="t",
            symbol="S.m",
            caller="C.m",
            address=address,
            algorithm="",
            operation="",
            field="key_size",
            values=(1,),
            unit="bits",
            source="argument",
            raw="",
        )

    merged = one_site_per_call([finding("1", "a"), finding("1", "b"), finding("2", "a")])
    assert [(f.address, f.rule_id) for f in merged] == [("1", "a + b"), ("2", "a")]


# --- end to end: a compiled assembly ----------------------------------------------------------


def test_assembly_call_sites_carry_linked_parameters() -> None:
    result = pipeline.scan_artifact(
        DLL, logger=logging.getLogger("test"), temp_dir_factory=tempfile.TemporaryDirectory
    )
    reports = [r for r in result.parameters if r.language == "dotnet"]
    assert len(reports) == 1 and reports[0].engine == "bytecode"
    assert reports[0].unclassified == ()
    sites: dict[tuple[str, str], dict[str, Any]] = {
        (str(s["caller"]).rsplit(".", 1)[-1], str(s["api"]).rsplit("/", 1)[-1]): s
        for s in call_sites(reports)
    }

    def params(method: str, api: str) -> dict[str, list[object]]:
        return {k: v["values"] for k, v in sites[(method, api)]["parameters"].items()}

    assert params("Rsa4096", "RSA.Create") == {"key_size": [4096]}
    assert params("RsaFromLocal", "RSA.Create") == {"key_size": [3072]}
    assert sorted(params("TernarySize", "RSA.Create")["key_size"]) == [2048, 4096]  # type: ignore[type-var]
    assert params("RsaCngKey", "RSACng.<ctor>") == {"key_size": [3072]}
    assert params("EcNamed", "ECDsa.Create") == {"curve": ["P-256"]}
    assert params("EcFriendly", "ECDsa.Create") == {"curve": ["P-384"]}
    assert params("EcdhP521", "ECDiffieHellman.Create") == {"curve": ["P-521"]}
    # the properties set on Aes.Create()'s object take its algorithm
    for api, expected in (
        ("SymmetricAlgorithm.set_KeySize", {"key_size": [256]}),
        ("SymmetricAlgorithm.set_Mode", {"mode": ["CBC"]}),
        ("SymmetricAlgorithm.set_Padding", {"padding": ["PKCS7"]}),
    ):
        assert sites[("Aes256Cbc", api)]["algorithm"] == "AES"
        assert params("Aes256Cbc", api) == expected
    assert params("Gcm", "AesGcm.<ctor>") == {"mode": ["GCM"], "key_size": [32], "tag_size": [16]}
    assert params("Pbkdf2", "Rfc2898DeriveBytes.<ctor>") == {
        "iterations": [100000],
        "hash_algorithm": ["SHA-256"],
    }
    assert sites[("Sha256", "SHA256.Create")]["algorithm"] == "SHA256"
