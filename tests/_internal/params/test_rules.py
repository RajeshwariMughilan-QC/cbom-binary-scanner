"""The Go parameter rules: schema, merge, validation against Go's API, decoding and application.

No Ghidra here: facts are written by hand in the shape CryptoFacts.java emits. The corpus run
(crypto-bench/studies/goparams) measures the engine; these tests pin the knowledge.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

from cbom_binary_scanner._internal.params.apply import apply_rules, has_receiver, plain_symbol
from cbom_binary_scanner._internal.params.go_api import load_go_api
from cbom_binary_scanner._internal.params.rules import RuleError, load_rules, merge, parse_rule
from cbom_binary_scanner._internal.params.validate import validate_rules

REPO = Path(__file__).resolve().parents[3]


def _go_api() -> Any:
    return load_go_api(sorted((REPO / "vendor" / "go-crypto-api").iterdir())[-1] / "api")


def _script(name: str) -> Any:
    path = REPO / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


# --- the knowledge itself ---------------------------------------------------------------------


def test_every_rule_in_force_matches_gos_api() -> None:
    report = validate_rules(load_rules("go").rules, _go_api())
    assert report.problems == []
    # Only golang.org/x/crypto is outside the standard library's listing.
    assert all(
        "golang.org/x/crypto/" in u or u.endswith("(unexported)") for u in report.unverifiable
    )


@pytest.mark.parametrize("generator", ["generate_go_param_rules", "generate_go_param_constants"])
def test_generated_files_are_current(generator: str) -> None:
    assert _script(generator).main(["--check"]) == 0


def test_the_validator_rejects_a_wrong_argument() -> None:
    bad = parse_rule(
        {"id": "t.bad", "origin": "test", "symbols": ["crypto/rsa.GenerateKey"],
         "param": [{"arg": 3, "field": "key_size", "unit": "bits"}]},
        "test",
    )  # fmt: skip
    wrong_type = parse_rule(
        {"id": "t.type", "origin": "test", "symbols": ["crypto/rsa.GenerateKey"],
         "param": [{"arg": 1, "field": "key_size", "unit": "bits"}]},
        "test",
    )  # fmt: skip
    missing = parse_rule(
        {"id": "t.gone", "origin": "test", "symbols": ["crypto/rsa.GenerateKeyy"]}, "test"
    )
    problems = validate_rules((bad, wrong_type, missing), _go_api()).problems
    assert any("has 2 arguments, rule reads 3" in p for p in problems)
    assert any("'io.Reader', not readable as int" in p for p in problems)
    assert any("GenerateKeyy is not in Go's API" in p for p in problems)


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (
            {
                "id": "x",
                "origin": "o",
                "symbols": ["a.b"],
                "param": [{"arg": 1, "field": "keysize"}],
            },
            "unknown field",
        ),
        (
            {
                "id": "x",
                "origin": "o",
                "symbols": ["a.b"],
                "param": [{"arg": 1, "field": "key_size"}],
            },
            "needs a unit",
        ),
        ({"id": "x", "origin": "o", "symbols": ["a.b"], "operation": "sing"}, "unknown operation"),
        ({"id": "x", "origin": "o", "symbol": ["a.b"]}, "unknown keys"),
        ({"id": "x", "origin": "o"}, "needs symbols"),
    ],
)
def test_a_malformed_rule_is_refused(raw: dict[str, object], message: str) -> None:
    with pytest.raises(RuleError, match=message):
        parse_rule(raw, "test")


def test_extends_adds_and_replaces_withdraws() -> None:
    base = parse_rule({"id": "b", "origin": "pqca", "symbols": ["p.F"], "algorithm": "RSA"}, "t")
    ext = parse_rule(
        {"id": "e", "origin": "qcv", "extends": "b", "implies": {"padding": "PSS"},
         "param": [{"arg": 3, "field": "hash_algorithm", "decode": "crypto_hash"}]},
        "t",
    )  # fmt: skip
    gone = parse_rule({"id": "g", "origin": "qcv", "replaces": "b", "disabled": True}, "t")
    merged = merge([base, ext])
    assert len(merged) == 1 and merged[0].id == "b"
    assert merged[0].implies == (("padding", "PSS"),) and merged[0].params[0].arg == 3
    assert "qcv:e" in merged[0].origin
    assert merge([base, gone]) == []
    with pytest.raises(RuleError, match="extends unknown rule"):
        merge([ext])


# --- applying the rules to facts --------------------------------------------------------------


def test_symbols_are_normalised_for_matching() -> None:
    assert (
        plain_symbol("crypto/pbkdf2.Key[go.shape.interface_{_Sum([]uint8)_[]uint8}]")
        == "crypto/pbkdf2.Key"
    )
    assert has_receiver("crypto/ecdh.(*PrivateKey).ECDH") and has_receiver("crypto.Hash.New")
    assert not has_receiver("crypto/rsa.GenerateKey")


def _apply(
    *facts: dict[str, object], release: str = "go1.24"
) -> dict[tuple[str, str], tuple[object, ...]]:
    return {(f.rule_id, f.field): f.values for f in apply_rules(facts, load_rules("go"), release)}


def test_each_value_shape_decodes() -> None:
    got = _apply(
        {"callee": "crypto/rsa.GenerateKey", "args": [[], [{"int": 3072}]]},
        {"callee": "crypto/rsa.SignPSS", "args": [[], [], [{"int": 5}], [], []]},
        {"callee": "crypto/aes.NewCipher", "args": [[{"len": 32}, {"int": 7}]]},
        {"callee": "crypto/ecdsa.GenerateKey", "args": [[{"sym": "crypto/elliptic.p384"}], []]},
        {"callee": "crypto/ecdh.(*x25519Curve).GenerateKey", "args": [[], []]},
        # generic: dictionary first, then h, password, salt, iter, keyLength
        {"callee": "crypto/pbkdf2.Key[go.shape.x]",
         "args": [[], [{"sym": "crypto/sha256.New·f"}], [], [{"len": 4}], [{"int": 600000}],
                  [{"int": 32}]]},
        {"callee": "crypto.Hash.New", "args": [[{"int": 6}]]},
        {"callee": "crypto/rsa.EncryptOAEP",
         "args": [[{"fn": "crypto/sha256.New"}], [], [], [], []]},
    )  # fmt: skip
    assert got[("pqca.go.rsa.generate_key", "key_size")] == (3072,)
    assert got[("pqca.go.rsa.sign_pss", "hash_algorithm")] == ("SHA-256",)
    assert got[("pqca.go.rsa.sign_pss", "padding")] == ("PSS",)
    assert got[("pqca.go.aes.new_cipher", "key_size")] == (32,)  # the length, not other ints
    assert got[("pqca.go.ecdsa.generate_key", "curve")] == ("P-384",)
    assert got[("pqca.go.ecdh.generate_key", "curve")] == ("X25519",)
    assert got[("pqca.go.pbkdf2.key_stdlib", "hash_algorithm")] == ("SHA-256",)
    assert got[("pqca.go.pbkdf2.key_stdlib", "salt_size")] == (4,)
    assert got[("pqca.go.pbkdf2.key_stdlib", "iterations")] == (600000,)
    assert got[("qcv.go.crypto.hash.new", "hash_algorithm")] == ("SHA-384",)
    assert got[("pqca.go.rsa.encrypt_oaep", "hash_algorithm")] == ("SHA-256",)


def test_tls_config_fields_and_the_release_default() -> None:
    set_ = _apply(
        {"struct": "crypto/tls.Config",
         "fields": {"MinVersion": [{"int": 0x304}],
                    "CurvePreferences": [{"int": 4588}, {"int": 23}],
                    "CipherSuites": [{"int": 0xC030}]}},
    )  # fmt: skip
    assert set_[("pqca.go.tls.config", "tls_versions")] == ("TLS 1.3",)
    assert set_[("pqca.go.tls.config", "tls_groups")] == ("X25519MLKEM768", "P-256")
    assert set_[("pqca.go.tls.config", "cipher_suites")] == (
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    )
    unset = _apply({"struct": "crypto/tls.Config", "fields": {"MinVersion": [{"int": 0x303}]}})
    assert unset[("pqca.go.tls.config", "tls_groups")][0] == "X25519MLKEM768"
    assert ("pqca.go.tls.config", "tls_groups") not in _apply(
        {"struct": "crypto/tls.Config", "fields": {}}, release=""
    )  # unknown release: no default is claimed


def test_an_unread_argument_reports_nothing() -> None:
    got = _apply({"callee": "crypto/rsa.GenerateKey", "args": [[], []]})
    assert ("pqca.go.rsa.generate_key", "key_size") not in got
    assert got[("pqca.go.rsa.generate_key", "algorithm")] == ("RSA",)


def test_a_crypto_call_without_a_rule_is_reported_not_dropped() -> None:
    from cbom_binary_scanner._internal.params.apply import unclassified_calls

    facts: list[dict[str, object]] = [
        {"callee": c, "caller": "main.main", "args": [[{"int": 1}]]}
        for c in (
            "golang.org/x/crypto/chacha20poly1305.New",  # no rule: a gap, reported
            "crypto/x509.(*Certificate).Verify",
            "crypto/internal/fips140/sha256.New",  # the library's own internals: not API
            "crypto/rsa.GenerateKey",  # has a rule
            "encoding/pem.Decode",  # not crypto
        )
    ]
    gaps = unclassified_calls(facts, load_rules("go"))
    assert [g.symbol for g in gaps] == [
        "golang.org/x/crypto/chacha20poly1305.New",
        "crypto/x509.(*Certificate).Verify",
    ]
    assert gaps[0].raw == '[[{"int": 1}]]'


def test_every_finding_keeps_the_raw_arguments() -> None:
    (finding,) = [
        f
        for f in apply_rules(
            [{"callee": "crypto/rsa.GenerateKey", "args": [[], [{"int": 3072}]]}], load_rules("go")
        )
        if f.field == "key_size"
    ]
    assert finding.raw == '[[], [{"int": 3072}]]'


def test_a_key_made_by_another_call_carries_its_size() -> None:
    got = apply_rules(
        [
            {"callee": "crypto/rsa.GenerateKey", "caller": "main.op", "address": "a1",
             "args": [[], [{"int": 4096}]]},
            {"callee": "crypto/rsa.DecryptOAEP", "caller": "main.op", "address": "a2",
             "args": [[], [], [{"fn": "crypto/rsa.GenerateKey"}], [], []]},
            # a key from a call in another function is not this one's
            {"callee": "crypto/rsa.DecryptOAEP", "caller": "main.other", "address": "a3",
             "args": [[], [], [{"fn": "crypto/rsa.GenerateKey"}], [], []]},
        ],
        load_rules("go"),
    )  # fmt: skip
    linked = [f for f in got if f.source.startswith("linked:")]
    assert [(f.symbol, f.caller, f.values, f.source) for f in linked] == [
        ("crypto/rsa.DecryptOAEP", "main.op", (4096,), "linked:crypto/rsa.GenerateKey@a1")
    ]
