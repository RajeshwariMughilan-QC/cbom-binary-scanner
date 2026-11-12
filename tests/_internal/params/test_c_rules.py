"""The C (OpenSSL) parameter rules: generation from headers, `when` conditions, decoders, coverage.

No Ghidra here: facts are written by hand in the shape CryptoFacts.java emits. The corpus run
(crypto-bench/studies/cparams) measures the engine on real binaries; these tests pin the
knowledge and the engine's handling of it (dossier 0020).
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from cbom_binary_scanner._internal.cbom.parameters import call_sites
from cbom_binary_scanner._internal.params.apply import (
    apply_rules,
    matching_rules,
    plain_symbol,
    unclassified_calls,
)
from cbom_binary_scanner._internal.params.c_api import (
    api_names,
    c_crypto_imports,
    is_c_crypto_api,
    normalise,
)
from cbom_binary_scanner._internal.params.c_constants_generated import HEADER_CONSTANTS
from cbom_binary_scanner._internal.params.decode import decode
from cbom_binary_scanner._internal.params.ghidra_runner import GhidraOptions, GhidraRun, callers_of
from cbom_binary_scanner._internal.params.report import build_report
from cbom_binary_scanner._internal.params.rules import RuleError, load_rules, parse_rule

REPO = Path(__file__).resolve().parents[3]
FIXTURE = REPO / "tests" / "fixtures" / "native" / "openssl_tls_x86_64"


def _script(name: str) -> Any:
    path = REPO / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _call(callee: str, *args: list[dict[str, object]], address: str = "1") -> dict[str, object]:
    return {"caller": "f", "callee": callee, "address": address, "args": list(args)}


def _found(facts: list[dict[str, object]]) -> dict[tuple[str, str], tuple[object, ...]]:
    return {(f.rule_id, f.field): f.values for f in apply_rules(facts, load_rules("c"))}


# --- the knowledge itself ---------------------------------------------------------------------


def test_generated_files_are_current() -> None:
    assert _script("generate_c_param_rules").main(["--check"]) == 0


def test_every_rule_reads_arguments_its_function_has() -> None:
    """The C counterpart of Go's validation: each rule's function is declared in OpenSSL
    1.1.1w or 3.5.0, and every argument a parameter or condition reads exists there."""
    generator = _script("generate_c_param_rules")
    base = generator._latest("openssl-api-headers")
    headers = [generator.read_headers(base / r, r) for r in generator.RELEASES]
    problems = []
    openssl = [
        r
        for r in load_rules("c").rules
        if not r.id.startswith(
            ("win.", "mbedtls.", "liboqs.", "sodium.", "argon2.", "s2n.", "nss.", "botan.", "qt.")
        )
    ]
    for (
        rule
    ) in openssl:  # Windows / mbedTLS / liboqs rules: checked against their headers elsewhere
        for symbol in rule.symbols:
            counts = [h.functions[symbol] for h in headers if symbol in h.functions]
            if not counts:
                problems.append(f"{rule.id}: {symbol} is not declared")
                continue
            reads = [p.arg for p in rule.params] + [c.arg for c in rule.when]
            if reads and max(reads) > max(counts):
                problems.append(f"{rule.id}: {symbol} has {max(counts)} args, reads {max(reads)}")
    assert problems == []


def test_api_coverage_of_the_knowledge_base_does_not_drop() -> None:
    coverage = _script("param_api_coverage").coverage("openssl")
    assert coverage.missing == ()
    assert coverage.percent >= 93.0  # 89/95 on 2026-10-29; the 6 others are explained


def test_a_1_1_macro_becomes_a_rule_on_its_expansion() -> None:
    rules = load_rules("c")
    rule = rules.by_id("openssl.EVP_PKEY_CTX_set_rsa_keygen_bits.via.RSA_pkey_ctx_ctrl")
    assert rule is not None and rule.symbols == ("RSA_pkey_ctx_ctrl",)
    assert {(c.arg, c.value) for c in rule.when} == {
        (3, HEADER_CONSTANTS["EVP_PKEY_CTRL_RSA_KEYGEN_BITS"]),
        (2, 4),  # EVP_PKEY_OP_KEYGEN in 1.1.1w (its value differs in 3.x)
    }
    assert [(p.arg, p.field) for p in rule.params] == [(4, "key_size")]
    # ... and the 3.x function keeps a rule on its own name.
    assert rules.by_id("openssl.EVP_PKEY_CTX_set_rsa_keygen_bits") is not None


def test_getters_name_the_algorithm_and_mode() -> None:
    rules = load_rules("c")
    (gcm,) = rules.for_symbol("EVP_aes_256_gcm")
    assert gcm.algorithm == "AES-256-GCM" and ("mode", "GCM") in gcm.implies
    (sha,) = rules.for_symbol("EVP_sha512_256")
    assert (sha.algorithm, sha.operation) == ("SHA-512/256", "digest")


# --- when conditions --------------------------------------------------------------------------


def test_a_condition_needs_exactly_its_one_value() -> None:
    ctrl = HEADER_CONSTANTS["SSL_CTRL_SET_MIN_PROTO_VERSION"]
    exact = _call("SSL_CTX_ctrl", [], [{"int": ctrl}], [{"int": 0x0303}], [{"int": 0}])
    several = _call("SSL_CTX_ctrl", [], [{"int": ctrl}, {"int": 1}], [{"int": 0x0303}], [])
    rule_id = "openssl.SSL_CTX_set_min_proto_version.via.SSL_CTX_ctrl"
    assert _found([exact])[(rule_id, "tls_versions")] == ("TLS 1.2",)
    assert not any(k[0] == rule_id for k in _found([several]))


def test_a_negative_int_condition_matches_its_32_bit_form() -> None:
    """1.1.1w's set_rsa_padding passes -1; with no prototype, Ghidra reads 0xffffffff."""
    pad = HEADER_CONSTANTS["EVP_PKEY_CTRL_RSA_PADDING"]
    call = _call("RSA_pkey_ctx_ctrl", [], [{"int": 0xFFFFFFFF}], [{"int": pad}], [{"int": 4}], [])
    found = _found([call])
    assert found[("openssl.EVP_PKEY_CTX_set_rsa_padding.via.RSA_pkey_ctx_ctrl", "padding")] == (
        "OAEP",
    )


def test_a_string_condition_selects_the_macro() -> None:
    rsa = _call("EVP_PKEY_Q_keygen", [], [], [{"str": "RSA"}], [{"int": 2048}])
    ec = _call("EVP_PKEY_Q_keygen", [], [], [{"str": "EC"}], [{"str": "P-384"}])
    found = _found([rsa, ec])
    assert found[("openssl.EVP_RSA_gen.via.EVP_PKEY_Q_keygen", "key_size")] == (2048,)
    assert found[("openssl.EVP_EC_gen.via.EVP_PKEY_Q_keygen", "curve")] == ("P-384",)
    # The specific reading replaces the generic one for the same call: one site, not two.
    assert not any(k[0] == "openssl.EVP_PKEY_Q_keygen" for k in found)


def test_a_condition_names_a_header_constant_and_a_typo_is_refused() -> None:
    raw: dict[str, object] = {
        "id": "x", "origin": "t", "symbols": ["EVP_CIPHER_CTX_ctrl"],
        "when": [{"arg": 2, "const": "EVP_CTRL_AEAD_SET_IVLEN"}],
    }  # fmt: skip
    rule = parse_rule(raw, "test", HEADER_CONSTANTS)
    assert rule.when[0].value == HEADER_CONSTANTS["EVP_CTRL_AEAD_SET_IVLEN"]
    with pytest.raises(RuleError, match="unknown header constant"):
        parse_rule(raw | {"when": [{"arg": 2, "const": "EVP_CTRL_NOPE"}]}, "test", HEADER_CONSTANTS)
    with pytest.raises(RuleError, match="exactly one of"):
        parse_rule(raw | {"when": [{"arg": 2, "int": 1, "str": "a"}]}, "test", HEADER_CONSTANTS)


def test_only_a_decision_point_no_rule_reads_is_unclassified() -> None:
    """A gap is a call that chooses something and that no rule reads: here a property no rule
    knows. Not a gap: a ctrl dispatcher with an unknown code (session cache, SNI), a call that
    uses a context, or a decision point that carries no parameter (SSL_CTX_set_verify)."""
    tag = _call("BCryptSetProperty", [], [{"str": "AuthTagLength"}], [], [], [])
    verify = _call("SSL_CTX_set_verify", [], [{"int": 1}], [])
    unknown = _call("EVP_PKEY_CTX_ctrl", [], [{"int": 6}], [{"int": 4}], [{"int": 99999}], [], [])
    update = _call("EVP_DigestUpdate", [], [], [{"int": 8}])
    known = _call("EC_KEY_new_by_curve_name", [{"int": 415}])
    other = _call("printf", [{"str": "%d"}])
    facts = [tag, verify, unknown, update, known, other]
    calls = unclassified_calls(facts, load_rules("c"), is_c_crypto_api)
    assert [c.symbol for c in calls] == ["BCryptSetProperty"]


# --- decoders ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("decoder", "values", "expected"),
    [
        # 0 is "not given here", -1 an error: neither is a size
        ("c_size", [{"int": 0}, {"int": 16}, {"int": 0xFFFFFFFF}], [16]),
        ("openssl_nid_curve", [{"int": 415}], ["P-256"]),
        ("openssl_nid_curve", [{"int": 1034}], ["X25519"]),
        ("openssl_nid", [{"int": 64}], ["SHA-1"]),  # SN "SHA1" spelled as EVP_sha1's rule
        ("openssl_pkey_id", [{"int": 6}], ["RSA"]),
        ("openssl_pkey_id", [{"int": 1087}], ["Ed25519"]),
        ("openssl_rsa_padding", [{"int": 4}], ["OAEP"]),
        ("openssl_pss_saltlen", [{"int": 32}, {"int": -1}], [32, "digest length"]),
        # -1 read from a 64-bit register as 0xffffffff: still -1, never a 4 GB salt
        ("openssl_pss_saltlen", [{"int": 0xFFFFFFFF}], ["digest length"]),
        ("openssl_tls_version", [{"int": 0x0304}, {"int": 0}], ["TLS 1.3", "library default"]),
        ("openssl_tls_version", [{"int": 0xFEFD}], ["DTLS 1.2"]),
        ("openssl_name", [{"str": "aes-256-gcm"}], ["AES-256-GCM"]),
        ("openssl_name", [{"str": "SHA2-256"}], ["SHA2-256"]),  # no getter: as written
        ("openssl_name", [{"str": "not a name!"}], []),
        ("openssl_curve_name", [{"str": "prime256v1"}], ["P-256"]),
        ("openssl_groups_list", [{"str": "x25519:secp384r1:Foo"}], ["X25519:P-384:Foo"]),
        (
            "openssl_cipher_list",
            [{"str": "ECDHE-RSA-AES128-GCM-SHA256"}],
            ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
        ),
        ("openssl_cipher_list", [{"str": "HIGH:!aNULL"}], ["HIGH:!aNULL"]),  # never expanded
        ("algorithm_func", [{"fn": "EVP_chacha20_poly1305"}], ["CHACHA20-POLY1305"]),
        ("algorithm_func", [{"fn": "EVP_get_cipherbyname"}], []),  # named at its own call
        ("hash_func", [{"fn": "EVP_sha3_256"}], ["SHA3-256"]),
    ],
)
def test_each_decoder(
    decoder: str, values: list[dict[str, object]], expected: list[object]
) -> None:
    assert decode(decoder, values, load_rules("c")) == expected


# --- the algorithm an argument names ----------------------------------------------------------


def test_an_argument_that_names_the_algorithm_is_the_sites_algorithm() -> None:
    one = _call("EVP_EncryptInit_ex", [], [{"fn": "EVP_aes_128_cbc"}], [], [], [], address="a")
    two = _call("EVP_EncryptInit_ex", [], [{"fn": "EVP_aes_128_cbc"}, {"fn": "EVP_des_ede3_cbc"}],
                [], [], [], address="b")  # fmt: skip
    run = GhidraRun("ok", 1.0, facts=(one, two))
    sites: dict[object, Any] = {
        s["address"]: s for s in call_sites([build_report("x", run, None, "c")])
    }
    assert sites["a"]["algorithm"] == "AES-128-CBC" and sites["a"]["parameters"] == {}
    assert sites["b"]["algorithm"] == ""
    assert sites["b"]["parameters"]["algorithm"]["values"] == ["AES-128-CBC", "DES-EDE3-CBC"]
    assert sites["b"]["parameters"]["algorithm"]["exact"] is False


def test_a_c_report_spells_names_as_c_whatever_the_format() -> None:
    facts = (
        _call("_EVP_DigestInit_ex", [], [{"fn": "_EVP_sha256"}], []),  # Mach-O
        _call("EVP_DigestInit_ex@OPENSSL_3.0.0", [], [{"fn": "EVP_sha384@OPENSSL_3.0.0"}], []),
    )
    report = build_report("x", GhidraRun("ok", 1.0, facts=facts), None, "c")
    assert report.language == "c" and report.to_dict()["language"] == "c"
    assert sorted(f.algorithm for f in report.findings) == ["SHA-256", "SHA-384"]


# --- which binaries, which callers ------------------------------------------------------------


def test_names_are_normalised_to_their_c_spelling() -> None:
    assert normalise("_EVP_sha256") == "EVP_sha256"
    assert normalise("__imp_SSL_CTX_new") == "SSL_CTX_new"
    assert normalise("EVP_sha256@OPENSSL_3.0.0") == "EVP_sha256"
    assert normalise("_start") == "_start"  # not an API name: left alone
    assert plain_symbol("EVP_sha256@@OPENSSL_3.0.0") == "EVP_sha256"


def test_an_elf_that_imports_openssl_is_recognised() -> None:
    imports = c_crypto_imports(FIXTURE.read_bytes())
    assert imports is not None
    assert {"SSL_CTX_new", "SSL_CTX_ctrl", "SSL_CTX_set_cipher_list"} <= imports.imported
    assert imports.defined == frozenset()
    assert c_crypto_imports(b"not a binary") is None


def test_the_caller_list_is_a_file_named_by_its_content(tmp_path: Path) -> None:
    options = callers_of(["SSL_CTX_new", "EVP_sha256"], GhidraOptions(cache_dir=tmp_path))
    assert options.callers.startswith("@callers-of-file:")
    listed = Path(options.callers.split(":", 1)[1])
    assert listed.read_text(encoding="utf-8") == "EVP_sha256\nSSL_CTX_new\n"
    again = callers_of(["EVP_sha256", "SSL_CTX_new"], GhidraOptions(cache_dir=tmp_path))
    assert again.callers == options.callers
    chosen = GhidraOptions(cache_dir=tmp_path, callers="main.*")
    assert callers_of(["X"], chosen) is chosen
    assert {"EVP_sha256", "SSL_CTX_ctrl", "RSA_pkey_ctx_ctrl"} <= api_names()


def test_matching_rules_is_what_apply_uses() -> None:
    fact = _call("EC_KEY_new_by_curve_name", [{"int": 715}])
    (rule,) = matching_rules(fact, load_rules("c"))
    assert rule.id == "openssl.EC_KEY_new_by_curve_name"
    assert json.loads(apply_rules([fact], load_rules("c"))[0].raw) == [[{"int": 715}]]
