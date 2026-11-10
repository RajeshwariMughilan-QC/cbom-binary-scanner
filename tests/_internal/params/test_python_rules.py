"""Python call-site parameter rules (dossier 0024): the generated and hand-written files load,
the keyword-first reading, store facts, and the Python decoders."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

from cbom_binary_scanner._internal.params import python_decode as pd
from cbom_binary_scanner._internal.params.apply import apply_rules
from cbom_binary_scanner._internal.params.decode import decode
from cbom_binary_scanner._internal.params.python_api_generated import (
    PYTHON_CONSTANTS,
    PYTHON_DECISIONS,
)
from cbom_binary_scanner._internal.params.rules import RuleError, load_rules, parse_rule

ROOT = Path(__file__).resolve().parents[3]
RULES = load_rules("python")


def test_rules_load_and_cover_the_kb() -> None:
    assert len(RULES.rules) > 300
    assert len(PYTHON_DECISIONS) >= 290
    assert not any(d.startswith(("paramiko", "jwcrypto")) for d in PYTHON_DECISIONS)
    assert PYTHON_CONSTANTS["AES.MODE_GCM"] == "GCM"
    assert RULES.for_symbol("hashlib.pbkdf2_hmac")


def _call(
    callee: str, args: list[list[dict[str, object]]], **kwargs: list[dict[str, object]]
) -> dict[str, object]:
    return {"lang": "python", "caller": "m:f", "callee": callee, "address": "2", "args": args,
            "kwargs": kwargs}  # fmt: skip


def _fields(fact: dict[str, object]) -> dict[str, tuple[object, ...]]:
    return {f.field: f.values for f in apply_rules([fact], RULES)}


def test_keyword_first_and_positional() -> None:
    by_keyword = _call(
        "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key",
        [],
        public_exponent=[{"int": 65537}],
        key_size=[{"int": 3072}],
    )
    assert _fields(by_keyword)["key_size"] == (3072,)
    by_position = _call(
        "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key",
        [[{"int": 65537}], [{"int": 4096}]],
    )
    assert _fields(by_position)["key_size"] == (4096,)
    keyword_only = _call("Crypto.PublicKey.ECC.generate", [], curve=[{"str": "P-384"}])
    assert _fields(keyword_only)["curve"] == ("P-384",)


def test_store_facts_and_methods_with_dots() -> None:
    store = _call("ssl.SSLContext.minimum_version=", [[{"name": "ssl.TLSVersion.TLSv1_2"}]])
    store["kind"] = "store"
    assert _fields(store)["tls_versions"] == ("TLS 1.2",)
    method = _call(
        "Crypto.Cipher.AES.new", [[{"len": 32}], [{"name": "Crypto.Cipher.AES.MODE_GCM"}]]
    )
    assert _fields(method)["mode"] == ("GCM",) and _fields(method)["key_size"] == (32,)


@pytest.mark.parametrize(
    ("decoder", "values", "expected"),
    [
        ("py_int", [{"int": 5}, {"str": "x"}], [5]),
        ("py_len", [{"len": 16}], [16]),
        ("py_symbol", [{"name": "OpenSSL.crypto.TYPE_RSA"}, {"name": "x.Unknown"}], ["RSA"]),
        (
            "py_hash",
            [{"str": "SHA-256"}, {"str": "openssl_sha1"}, {"str": "nothing"}],
            ["SHA-256", "SHA-1"],
        ),
        ("py_hash", [{"name": "hashlib.sha512"}], ["SHA-512"]),
        ("py_hash", [{"name": "Crypto.Hash.SHA384"}], ["SHA-384"]),
        ("py_hash", [{"call": "cryptography.hazmat.primitives.hashes.SHA224"}], ["SHA-224"]),
        ("py_hash", [{"name": "x.not_a_hash"}], []),
        ("py_hash", [{"str": "sha3-256"}], ["SHA3-256"]),
        ("py_curve", [{"str": "secp256r1"}, {"str": "bogus"}], ["P-256"]),
        ("py_curve", [{"name": "ecdsa.NIST384p"}], ["P-384"]),
        ("py_curve", [{"name": "ecdsa.curves.SECP256k1"}], ["secp256k1"]),
        (
            "py_curve",
            [{"call": "cryptography.hazmat.primitives.asymmetric.ec.SECP521R1"}],
            ["P-521"],
        ),
        ("py_mode", [{"name": "Crypto.Cipher.ARC2.MODE_CFB"}], ["CFB"]),
        ("py_mode", [{"call": "cryptography.hazmat.primitives.ciphers.modes.CTR"}], ["CTR"]),
        (
            "py_object",
            [{"call": "cryptography.hazmat.primitives.ciphers.algorithms.Camellia"}],
            ["Camellia"],
        ),
        (
            "py_tls",
            [{"name": "ssl.PROTOCOL_TLSv1_2"}, {"name": "x.TLS1_3_VERSION"}],
            ["TLS 1.2", "TLS 1.3"],
        ),
        ("py_tls", [{"name": "ssl.PROTOCOL_TLS_CLIENT"}, {"str": "TLSv1.1"}], ["TLS 1.1"]),
        (
            "jose_alg",
            [{"str": "PS256"}, {"tuple": [[{"str": "EdDSA"}]]}, {"str": "XX1"}],
            ["RSA-PSS-SHA-256", "EdDSA"],
        ),
        ("oqs_mechanism", [{"str": "ML-KEM-768"}, {"str": "bad name!"}], ["ML-KEM-768"]),
    ],
)
def test_decoders(decoder: str, values: list[dict[str, object]], expected: list[object]) -> None:
    assert decode(decoder, values, RULES) == expected


def test_constant_suffix_lookup() -> None:
    assert pd.constant("Crypto.Cipher.AES.MODE_GCM") == "GCM"
    assert pd.constant("MODE_GCM") is None


def test_keyword_only_needs_a_keyword() -> None:
    param = [{"arg": -1, "field": "curve", "decode": "py_curve"}]
    raw: dict[str, object] = {"id": "x", "origin": "t", "symbols": ["a.b"], "param": param}
    with pytest.raises(RuleError, match="keyword-only"):
        parse_rule(raw, "test")
    raw["param"] = [{"arg": -1, "keyword": "curve", "field": "curve", "decode": "py_curve"}]
    assert parse_rule(raw, "test").params[0].keyword == "curve"


def test_generator_is_current() -> None:
    spec = importlib.util.spec_from_file_location(
        "generate_python_param_rules", ROOT / "scripts" / "generate_python_param_rules.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    assert module.main(["--check"]) == 0
    assert module.signature("x.py:1 class C(self, a, *, b=1, **kw)") == [("a", False), ("b", True)]
    assert module.signature("re-export of _blake2.blake2b") is None
    assert module.signature("x.py:2 class ECB") == []


def test_api_coverage_has_no_missing_decision_points() -> None:
    """Dossier 0024, measurement 1: every permitted KB decision point is read or explained."""
    spec = importlib.util.spec_from_file_location(
        "param_api_coverage", ROOT / "scripts" / "param_api_coverage.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    libraries = [name for name in module.LIBRARIES if name.startswith("python:")]
    results = [module.coverage(name) for name in libraries]
    assert all(c.missing == () for c in results), [(c.library, c.missing) for c in results]
    assert sum(len(c.decision_points) for c in results) == 300
    # 198: cmac.CMAC's argument is the cipher, not a hash, so it is explained, not read.
    assert sum(len(c.covered) for c in results) >= 198  # 2026-11-09


def test_pyca_hash_context_is_its_hash() -> None:
    """`hashes.Hash(hashes.SHA256())` names SHA-256 (mitmproxy / aioquic): read as a parameter it
    named no algorithm and attached to no asset."""
    from cbom_binary_scanner._internal.params.bytecode_report import build_bytecode_report
    from cbom_binary_scanner._internal.python.resolver import is_python_crypto_api

    sha = "cryptography.hazmat.primitives.hashes.SHA256"
    facts: list[dict[str, object]] = [
        {"caller": "m:f", "address": "1", "callee": sha, "args": [], "site": [1], "lang": "python"},
        {
            "caller": "m:f",
            "address": "2",
            "callee": "cryptography.hazmat.primitives.hashes.Hash",
            "args": [[{"site": 1}, {"call": sha}]],
            "site": [2],
            "lang": "python",
        },
    ]
    report = build_bytecode_report("t", facts, is_python_crypto_api, "python")
    hash_site = [f for f in report.findings if f.symbol.endswith("hashes.Hash")]
    assert {f.algorithm for f in hash_site} == {"SHA-256"}
    assert report.unclassified == ()
