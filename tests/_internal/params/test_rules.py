"""The Go parameter rules: schema, merge, validation against Go's API, decoding and application.

No Ghidra here: facts are written by hand in the shape CryptoFacts.java emits. The corpus run
(crypto-bench/studies/goparams) measures the engine; these tests pin the knowledge.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from cbom_binary_scanner._internal.params.apply import apply_rules, has_receiver, plain_symbol
from cbom_binary_scanner._internal.params.go_api import load_go_api
from cbom_binary_scanner._internal.params.go_source_api import add_go_source, parameter_types
from cbom_binary_scanner._internal.params.rules import RuleError, load_rules, merge, parse_rule
from cbom_binary_scanner._internal.params.validate import validate_rules

REPO = Path(__file__).resolve().parents[3]


def _newest(name: str) -> Path:
    return sorted((REPO / "vendor" / name).iterdir())[-1]


def _go_api() -> Any:
    """Go's own listing plus the vendored x/crypto and JWT source."""
    api = load_go_api(_newest("go-crypto-api") / "api")
    return add_go_source(api, _newest("go-thirdparty-crypto"))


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
    # x/crypto and the JWT libraries are checked against their vendored source, so only
    # unexported aliases (no listing names them) are left unchecked.
    assert all(u.endswith("(unexported)") for u in report.unverifiable)


@pytest.mark.parametrize(
    ("params", "types"),
    [
        (
            "password, salt []byte, time, memory uint32, threads uint8, keyLen uint32",
            ("[]uint8", "[]uint8", "uint32", "uint32", "uint8", "uint32"),
        ),
        ("hash func() hash.Hash, secret, salt []byte", ("func() hash.Hash", "[]uint8", "[]uint8")),
        ("method SigningMethod, opts ...TokenOption", ("SigningMethod", "...TokenOption")),
        ("[]byte, int", ("[]uint8", "int")),  # unnamed: kept, spelled as the listing does
        ("", ()),
    ],
)
def test_go_source_parameters_read_as_the_listing_writes_them(
    params: str, types: tuple[str, ...]
) -> None:
    assert parameter_types(params) == types


def test_a_rule_reading_past_an_x_crypto_signature_is_caught() -> None:
    too_far = parse_rule(
        {"id": "t.far", "origin": "test", "symbols": ["golang.org/x/crypto/hkdf.Expand"],
         "param": [{"arg": 4, "field": "key_size", "unit": "bytes"}]},
        "test",
    )  # fmt: skip
    assert validate_rules((too_far,), _go_api()).problems == [
        "t.far: golang.org/x/crypto/hkdf.Expand has 3 arguments, rule reads 4"
    ]


def test_go_api_coverage_of_the_knowledge_bases_decision_points() -> None:
    script = _script("param_api_coverage")
    found = {lib: script.coverage(f"go:{lib}") for lib in ("go_std", "go_x_crypto", "golang-jwt")}
    # Named by the knowledge base but not in Go: the listing and vendored source decide.
    assert found["go_std"].kb_errors == ("crypto/hkdf.New",)
    assert found["go_x_crypto"].kb_errors == ("golang.org/x/crypto/hkdf.Key",)
    # The known gaps (2026-11-09): arguments the schema records that no rule reads yet.
    assert set(found["go_std"].missing) == {
        "crypto/cipher.NewGCMWithNonceSize",
        "crypto/cipher.NewGCMWithTagSize",
        "crypto/dsa.GenerateParameters",
    }
    assert found["go_x_crypto"].missing == ("golang.org/x/crypto/xts.NewCipher",)
    assert found["golang-jwt"].missing == ()
    assert sum(len(c.covered) for c in found.values()) >= 30  # 2026-11-09


@pytest.mark.parametrize(
    "generator",
    ["generate_go_param_rules", "generate_go_param_constants", "generate_go_param_layouts"],
)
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


def test_x_crypto_password_hashes_and_ciphers() -> None:
    """golang.org/x/crypto decision points the KB lists (Go catch-up): Argon2 memory arrives in
    KiB and is kept in bytes, bcrypt's cost is log2 of the rounds."""
    got = _apply(
        {"callee": "golang.org/x/crypto/argon2.IDKey",
         "args": [[], [{"len": 16}], [{"int": 3}], [{"int": 65536}], [{"int": 4}], [{"int": 32}]]},
        {"callee": "golang.org/x/crypto/bcrypt.GenerateFromPassword", "args": [[], [{"int": 12}]]},
        {"callee": "golang.org/x/crypto/scrypt.Key",
         "args": [[], [{"len": 16}], [{"int": 32768}], [{"int": 8}], [{"int": 1}], [{"int": 32}]]},
        {"callee": "golang.org/x/crypto/chacha20poly1305.NewX", "args": [[{"len": 32}]]},
        {"callee": "golang.org/x/crypto/blowfish.NewCipher", "args": [[{"len": 16}]]},
    )  # fmt: skip
    assert got[("qcv.go.x.argon2.idkey", "algorithm")] == ("Argon2id",)
    assert got[("qcv.go.x.argon2.idkey", "iterations")] == (3,)
    assert got[("qcv.go.x.argon2.idkey", "memory_cost")] == (64 * 1024 * 1024,)
    assert got[("qcv.go.x.argon2.idkey", "parallelism")] == (4,)
    assert got[("qcv.go.x.argon2.idkey", "output_size")] == (32,)
    assert got[("qcv.go.x.bcrypt.generate", "iterations")] == (4096,)
    assert got[("qcv.go.x.scrypt.key", "parallelism")] == (1,)
    assert got[("qcv.go.x.scrypt.key", "iterations")] == (32768,)  # N
    assert got[("qcv.go.x.scrypt.key", "memory_cost")] == (128 * 32768 * 8,)  # 128 * N * r
    assert got[("qcv.go.x.chacha20poly1305.newx", "nonce_size")] == (24,)
    assert got[("qcv.go.x.blowfish", "key_size")] == (16,)


def test_jwt_signing_methods() -> None:
    """golang-jwt: the method is a package variable; its name gives the algorithm, hash,
    padding and curve. The library's own Parse has no algorithm argument."""
    v5 = "github.com/golang-jwt/jwt/v5"
    got = _apply(
        # v5's signature ends in a variadic `opts ...TokenOption`: a third argument, nil here
        {"callee": f"{v5}.NewWithClaims", "args": [[{"sym": f"{v5}.SigningMethodES384"}], [], []]},
        {"callee": f"{v5}.Parse", "args": [[], [], []]},
    )  # fmt: skip
    rule = "qcv.go.jwt.new_with_claims"
    assert got[(rule, "algorithm")] == ("ECDSA",)
    assert got[(rule, "curve")] == ("P-384",)
    assert got[(rule, "hash_algorithm")] == ("SHA-384",)
    padding = {f.values for f in apply_rules(
        [{"callee": "github.com/dgrijalva/jwt-go.New",
          "args": [[{"sym": "github.com/dgrijalva/jwt-go.SigningMethodPS512"}]]}],
        load_rules("go"), "go1.24") if f.field == "padding"}  # fmt: skip
    assert padding == {("PSS",)}
    assert ("qcv.go.jwt.parse", "algorithm") not in got


def test_jwt_token_struct_when_new_with_claims_is_inlined() -> None:
    """NewWithClaims is small enough to inline: what is left is the Token it fills, whose
    Method field holds the signing method's package variable (and its itab)."""
    v5 = "github.com/golang-jwt/jwt/v5"
    itab = f"*{v5}.SigningMethodRSAPSS__implements__{v5}.SigningMethod__itab"
    got = _apply(
        {"struct": f"{v5}.Token",
         "fields": {"Method": [{"sym": itab}, {"sym": f"{v5}.SigningMethodPS512"}]}},
    )  # fmt: skip
    assert got[("qcv.go.jwt.token", "algorithm")] == ("RSA",)
    assert got[("qcv.go.jwt.token", "padding")] == ("PSS",)
    assert got[("qcv.go.jwt.token", "hash_algorithm")] == ("SHA-512",)


# Facts as Ghidra lists them for a callee it has no Go signature for (go1.25.3, linux-amd64,
# dossier 0019): every slice is three words, pointer, length, capacity.
_WORDS_SCRYPT = [[{"fn": "runtime.newobject"}], [{"int": 2}], [{"int": 2}],
                 [{"fn": "runtime.newobject"}], [{"int": 16}], [{"int": 16}],
                 [{"int": 32768}], [{"int": 8}], [{"int": 1}], [{"int": 32}]]  # fmt: skip


def test_machine_words_are_regrouped_into_go_parameters() -> None:
    got = _apply(
        {"callee": "golang.org/x/crypto/scrypt.Key", "args": _WORDS_SCRYPT},
        {"callee": "golang.org/x/crypto/bcrypt.GenerateFromPassword",
         "args": [[{"ptr": 8}], [{"int": 2}], [{"int": 2}], [{"int": 12}]]},
        {"callee": "golang.org/x/crypto/blowfish.NewCipher",
         "args": [[], [{"int": 16}], [{"int": 16}]]},
    )  # fmt: skip
    assert got[("qcv.go.x.scrypt.key", "salt_size")] == (16,)
    assert got[("qcv.go.x.scrypt.key", "parallelism")] == (1,)  # not salt's capacity
    assert got[("qcv.go.x.scrypt.key", "output_size")] == (32,)
    assert got[("qcv.go.x.bcrypt.generate", "iterations")] == (4096,)  # cost 12, not 2
    assert got[("qcv.go.x.blowfish", "key_size")] == (16,)
    (finding,) = [
        f
        for f in apply_rules(
            [{"callee": "golang.org/x/crypto/scrypt.Key", "args": _WORDS_SCRYPT}], load_rules("go")
        )
        if f.field == "parallelism"
    ]
    assert finding.raw == json.dumps(_WORDS_SCRYPT)  # the engine's own list is kept


def test_words_out_of_source_order_are_not_read() -> None:
    """argon2.deriveKey takes 17 words: on amd64 two slices and the small integers go to the
    stack while `time` and `memory` still take registers, so word order is not source order.
    Nothing is read (the call is still listed), rather than a word read as the wrong parameter."""
    from cbom_binary_scanner._internal.params.apply import unclassified_calls

    words = [[{"int": 2}], [{"fn": "runtime.newobject"}], [{"int": 2}], [{"int": 2}],
             [{"fn": "runtime.newobject"}], [{"int": 16}], [{"int": 16}], [{"int": 3}],
             [{"int": 65536}], [], [], [], [], [], [], [{"int": 4}]]  # fmt: skip
    fact = {"callee": "golang.org/x/crypto/argon2.deriveKey", "args": words}
    assert not [k for k in _apply(fact) if k[0].startswith("qcv.go.x.argon2")]
    assert [g.symbol for g in unclassified_calls([fact], load_rules("go"))] == [
        "golang.org/x/crypto/argon2.deriveKey"
    ]
    # The same call where Ghidra knew the signature: argon2id, read as IDKey would be.
    typed = _apply(
        {"callee": "golang.org/x/crypto/argon2.deriveKey",
         "args": [[{"int": 2}], [{"len": 2}], [{"len": 16}], [{"len": 0}], [{"len": 0}],
                  [{"int": 3}], [{"int": 65536}], [{"int": 4}], [{"int": 32}]]},
    )  # fmt: skip
    assert typed[("qcv.go.x.argon2.derive_id", "algorithm")] == ("Argon2id",)
    assert typed[("qcv.go.x.argon2.derive_id", "memory_cost")] == (64 * 1024 * 1024,)
    assert typed[("qcv.go.x.argon2.derive_id", "output_size")] == (32,)
    assert ("qcv.go.x.argon2.derive_i", "algorithm") not in typed


def test_a_word_count_matching_neither_layout_reads_nothing() -> None:
    got = _apply({"callee": "golang.org/x/crypto/scrypt.Key", "args": _WORDS_SCRYPT[:8]})
    assert ("qcv.go.x.scrypt.key", "parallelism") not in got
    assert got[("qcv.go.x.scrypt.key", "algorithm")] == ("scrypt",)


def test_a_crypto_call_without_a_rule_is_reported_not_dropped() -> None:
    from cbom_binary_scanner._internal.params.apply import unclassified_calls

    facts: list[dict[str, object]] = [
        {"callee": c, "caller": "main.main", "args": [[{"int": 1}]]}
        for c in (
            "golang.org/x/crypto/salsa20.XORKeyStream",  # no rule: a gap, reported
            "crypto/x509.(*Certificate).Verify",
            "crypto/internal/fips140/sha256.New",  # the library's own internals: not API
            "crypto/rsa.GenerateKey",  # has a rule
            "encoding/pem.Decode",  # not crypto
        )
    ]
    gaps = unclassified_calls(facts, load_rules("go"))
    assert [g.symbol for g in gaps] == [
        "golang.org/x/crypto/salsa20.XORKeyStream",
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
