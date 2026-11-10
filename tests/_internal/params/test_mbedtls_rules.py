"""The mbedTLS / PSA Crypto parameter rules (dossier 0022): generation, release families,
decoders, the agreed-values fallback, and the pipeline path from a binary's sonames to the
release-specific rules.

No Ghidra here: facts are written in the shape CryptoFacts.java emits. The corpus run
(crypto-bench/studies/cparams, m* programs) measures the engine on real binaries.
"""

from __future__ import annotations

import importlib.util
import logging
import re
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from cbom_binary_scanner._internal import pipeline
from cbom_binary_scanner._internal.params import mbedtls_tables
from cbom_binary_scanner._internal.params.apply import apply_rules, unclassified_calls
from cbom_binary_scanner._internal.params.c_api import CImports, api_names, is_c_crypto_api
from cbom_binary_scanner._internal.params.decode import decode
from cbom_binary_scanner._internal.params.ghidra_runner import GhidraOptions, GhidraRun
from cbom_binary_scanner._internal.params.report import build_report
from cbom_binary_scanner._internal.params.rules import RuleError, load_rules, parse_rule

REPO = Path(__file__).resolve().parents[3]
_ELF = REPO / "tests" / "fixtures" / "native" / "openssl_tls_x86_64"
_36 = "mbedtls-3.6"
_228 = "mbedtls-2.28"


def _script(name: str) -> Any:
    path = REPO / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _call(
    callee: str, *args: list[dict[str, object]], abi: tuple[str, ...] = ()
) -> dict[str, object]:
    return {"caller": "f", "callee": callee, "address": "1", "args": list(args), "abi": list(abi)}


def _found(*facts: dict[str, object]) -> dict[tuple[str, str], tuple[object, ...]]:
    return {(f.rule_id, f.field): f.values for f in apply_rules(facts, load_rules("c"))}


def _values(*facts: dict[str, object]) -> dict[str, list[object]]:
    out: dict[str, list[object]] = {}
    for f in apply_rules(facts, load_rules("c")):
        out.setdefault(f.field, []).extend(f.values)
    return out


# --- the knowledge itself ---------------------------------------------------------------------


@pytest.fixture(scope="module")
def generator() -> Any:
    return _script("generate_c_param_rules_mbedtls")


@pytest.fixture(scope="module")
def releases(generator: Any) -> list[Any]:
    root = generator.base._latest("mbedtls-api-headers")
    return [generator.read_release(d) for d in sorted(p for p in root.iterdir() if p.is_dir())]


def test_generated_files_are_current(generator: Any) -> None:
    assert generator.main(["--check"]) == 0


def test_every_rule_reads_arguments_its_function_has(generator: Any, releases: list[Any]) -> None:
    """Each mbedTLS rule's function is declared (or defined inline) in a release of its family
    -- every vendored release for an unscoped rule -- and each argument it reads is there."""
    families = generator.families(releases)
    problems = []
    for rule in (r for r in load_rules("c").rules if r.id.startswith("mbedtls.")):
        scope = [r for f in rule.library_abi for r in families[f]] or releases
        for symbol in rule.symbols:
            counts = [
                len(generator.parameter_names(p))
                for r in scope
                if (p := r.params(symbol)) is not None
            ]
            if not counts:
                problems.append(f"{rule.id}: {symbol} declared in none of its releases")
                continue
            reads = [p.arg for p in rule.params] + [c.arg for c in rule.when]
            if reads and max(reads) > min(counts):
                problems.append(f"{rule.id}: {symbol} has {min(counts)} args, reads {max(reads)}")
    assert problems == []


def test_families_follow_the_sonames(releases: list[Any]) -> None:
    """Each release line with its own sonames is a family; lines that share every soname (4.1,
    4.2) are one, with the values both agree on."""
    assert mbedtls_tables.families() == {
        "mbedtls-2.16",
        _228,
        "mbedtls-3.0",
        "mbedtls-3.1",
        "mbedtls-3.2",
        "mbedtls-3.3",
        "mbedtls-3.4",
        "mbedtls-3.5",
        _36,
        "mbedtls-4.0",
        "mbedtls-4.1+4.2",
    }
    assert len(releases) == 12


@pytest.mark.parametrize(
    ("libraries", "family"),
    [
        (["libmbedtls.so.21", "libmbedx509.so.7", "libmbedcrypto.so.16", "libc.so.6"], _36),
        (["/usr/lib/x86_64-linux-gnu/libmbedcrypto.so.7"], _228),
        # libmbedtls.so.19 is 3.3's and 3.4's: the crypto library's soname settles it
        (["libmbedtls.so.19", "libmbedcrypto.so.13"], "mbedtls-3.3"),
        (["libmbedtls.so.19", "libmbedcrypto.so.14"], "mbedtls-3.4"),
        (["libtfpsacrypto.so.1", "libmbedtls.so.22"], "mbedtls-4.0"),
        (["libtfpsacrypto.so.2"], "mbedtls-4.1+4.2"),
    ],
)
def test_a_binarys_imports_name_its_family(libraries: list[str], family: str) -> None:
    assert mbedtls_tables.family_tags(libraries) == {family}
    assert CImports(frozenset(), frozenset(), tuple(libraries)).abi == {family}


@pytest.mark.parametrize(
    "libraries",
    [
        [],
        ["libssl.so.3", "libcrypto.so.3"],
        ["libmbedtls.so.19"],
        ["libmbedcrypto.so.16", "libmbedcrypto.so.7"],
        ["mbedcrypto.dll"],
    ],
)
def test_no_family_when_the_imports_do_not_settle_one(libraries: list[str]) -> None:
    """None, ambiguous (3.3 or 3.4), contradictory, or an unversioned DLL: the `any` tables."""
    assert mbedtls_tables.family_tags(libraries) == frozenset()


def test_the_any_tables_never_contradict_a_family() -> None:
    """A value the fallback decodes means the same in every family that defines it -- so an
    unknown release loses values, never gets a wrong one."""
    document = mbedtls_tables._document()
    problems = []
    for name, by_family in document["tables"].items():
        fallback = by_family.get("any", {})
        for family, table in by_family.items():
            for key, value in fallback.items():
                if key in table and table[key] != value:
                    problems.append(f"{name}[{key}]: any={value}, {family}={table[key]}")
    assert problems == []


def test_enum_values_really_change_between_releases() -> None:
    """The reason for families, pinned: `MBEDTLS_MD_SHA1` is 4 in 2.28 and 5 in 3.6, where 4
    is RIPEMD-160; 4 is therefore not in the fallback."""
    assert mbedtls_tables.table("mbedtls_md", _228)["4"] == "SHA-1"
    assert mbedtls_tables.table("mbedtls_md", _36)["4"] == "RIPEMD-160"
    assert mbedtls_tables.table("mbedtls_md", _36)["5"] == "SHA-1"
    assert "4" not in mbedtls_tables.table("mbedtls_md", "any")


def test_struct_layouts_come_from_the_headers() -> None:
    """The PSA key attributes' policy algorithm moved (2.28-3.5: 16, 3.6+: 12); the fallback
    keeps only what every release agrees on. The TLS versions open mbedtls_ssl_config from 3.2."""
    attributes = "psa_key_attributes"
    assert mbedtls_tables.table(attributes, _228) == {"type": 0, "bits": 2, "alg": 16}
    assert mbedtls_tables.table(attributes, _36) == {"type": 0, "bits": 2, "alg": 12}
    assert mbedtls_tables.table(attributes, "any") == {"type": 0, "bits": 2}
    assert mbedtls_tables.table("mbedtls_ssl_config", _36) == {"max": 0, "min": 4}
    assert mbedtls_tables.table("mbedtls_ssl_config", _228) == {}


_KINDS: dict[str, Callable[[Any], bool]] = {
    "hash_algorithm": lambda e: e.get("algorithm", "").startswith(("SHA", "MD5", "RIPEMD", "SM3")),
    "hmac_algorithm": lambda e: e.get("algorithm") == "HMAC",
    "mac_algorithm": lambda e: e.get("algorithm") in ("HMAC", "CMAC", "CBC-MAC"),
    "cipher_algorithm": lambda e: "mode" in e,
    "aead_algorithm": lambda e: (
        e.get("mode") in ("CCM", "GCM") or e.get("algorithm") == "CHACHA20-POLY1305"
    ),
    "asymmetric_signature_algorithm": lambda e: (
        e.get("algorithm") in ("RSA", "ECDSA", "EdDSA", "Ed25519ph", "Ed448ph")
    ),
    "asymmetric_encryption_algorithm": lambda e: e.get("algorithm") == "RSA" and "padding" in e,
    "key_derivation_algorithm": lambda e: (
        e.get("algorithm")
        in (
            "HKDF",
            "TLS1.2-PRF",
            "TLS1.2-PSK-to-MS",
            "PBKDF2",
            "PBKDF2-AES-CMAC-PRF-128",
            "TLS1.2-ECJPAKE-to-PMS",
        )
    ),
    "key_agreement_algorithm": lambda e: e.get("algorithm") in ("ECDH", "FFDH"),
}


@pytest.mark.parametrize(
    ("release", "metadata"),
    [
        ("3.6.2", "3.6.2/test_suite_psa_crypto_metadata.data"),
        ("4.2.0", "4.2.0/tf-psa-crypto/test_suite_psa_crypto_metadata.data"),
    ],
)
def test_psa_algorithms_agree_with_mbedtls_own_metadata_tests(
    generator: Any, release: str, metadata: str
) -> None:
    """An independent check of the PSA table: every algorithm mbedTLS's metadata test suite
    classifies (`aead_algorithm:PSA_ALG_GCM:...`) is in the table, read as that kind --
    except the wildcards and truncated forms the table does not decode."""
    root = generator.base._latest("mbedtls-api-headers")
    r = generator.read_release(root / release)
    table = generator.psa_algorithms(r)
    checked, problems = 0, []
    for line in (root / metadata).read_text(encoding="utf-8").splitlines():
        kind, _, rest = line.partition(":")
        expression = rest.split(":")[0]
        if kind not in _KINDS or re.search(r"TRUNCATED|SHORTENED|AT_LEAST|ANY_HASH", expression):
            continue
        entry = table.get(generator.value_of(expression, r))
        checked += 1
        if entry is None or not _KINDS[kind](entry):
            problems.append(f"{kind} {expression}: {entry}")
    assert problems == []
    assert checked >= 80  # 82 (3.6.2) and 80 (4.2.0) on 2026-11-05


def test_api_coverage_of_the_knowledge_base_does_not_drop() -> None:
    coverage = _script("param_api_coverage").coverage
    assert coverage("mbedtls").missing == ()
    assert coverage("mbedtls").percent >= 87.0  # 56/64 on 2026-11-05; the 8 others explained
    assert coverage("mbedtls_psa").percent == 100.0


def test_the_api_list_and_decision_points_include_mbedtls() -> None:
    assert {"mbedtls_ssl_conf_ciphersuites", "psa_generate_key"} <= api_names()
    assert is_c_crypto_api("mbedtls_rsa_gen_key")
    assert not is_c_crypto_api("mbedtls_pk_setup")  # explained: no parameter
    assert not is_c_crypto_api("mbedtls_sha256_update")  # an event, not a decision point


# --- reading calls ----------------------------------------------------------------------------


def test_the_release_family_picks_the_numbers() -> None:
    md = "mbedtls_md_info_from_type"
    assert _values(_call(md, [{"int": 4}], abi=(_228,)))["algorithm"] == ["SHA-1"]
    assert _values(_call(md, [{"int": 4}], abi=(_36,)))["algorithm"] == ["RIPEMD-160"]
    assert "algorithm" not in _values(_call(md, [{"int": 4}]))  # unknown release: not guessed
    assert _values(_call(md, [{"int": 10}]))["algorithm"] == ["SHA-384"]  # agreed everywhere


def test_a_scoped_rule_steps_the_fallback_aside() -> None:
    found = _found(_call("mbedtls_md_info_from_type", [{"int": 9}], abi=(_36,)))
    assert found == {("mbedtls.mbedtls_md_info_from_type@mbedtls-3.6", "algorithm"): ("SHA-256",)}


def test_a_parameter_that_moved_is_read_where_the_release_has_it() -> None:
    """`md_alg` is the 5th argument of 2.28's `mbedtls_rsa_pkcs1_sign` (after `mode`) and the
    4th of 3.6's: each family's rule reads its own position."""
    sign = "mbedtls_rsa_pkcs1_sign"
    old = _call(sign, [], [], [], [{"int": 1}], [{"int": 6}], abi=(_228,))
    new = _call(sign, [], [], [], [{"int": 9}], abi=(_36,))
    assert _values(old)["hash_algorithm"] == ["SHA-256"]
    assert _values(new)["hash_algorithm"] == ["SHA-256"]


def test_legacy_ciphers_digests_and_keys() -> None:
    values = _values(
        _call("mbedtls_gcm_setkey", [], [{"int": 2}], [], [{"int": 256}], abi=(_36,)),
        _call("mbedtls_cipher_info_from_type", [{"int": 6}], abi=(_36,)),
        _call("mbedtls_cipher_info_from_string", [{"str": "CHACHA20-POLY1305"}]),
        _call("mbedtls_rsa_gen_key", [], [], [], [{"int": 3072}], [{"int": 65537}]),
        _call("mbedtls_ecp_group_load", [], [{"int": 4}], abi=(_36,)),
        _call(
            "mbedtls_pkcs5_pbkdf2_hmac_ext",
            [{"int": 9}],
            [],
            [],
            [],
            [{"int": 16}],
            [{"int": 600000}],
            [{"int": 32}],
            [],
            abi=(_36,),
        ),
    )
    assert values["algorithm"] == ["AES", "AES-192-CBC", "CHACHA20-POLY1305", "RSA", "EC", "PBKDF2"]
    assert values["mode"] == ["GCM", "CBC"]
    assert values["key_size"] == [256, 192, 3072]
    assert values["curve"] == ["P-384"]
    assert values["iterations"] == [600000]
    assert values["hash_algorithm"] == ["SHA-256"]


def test_flags_choose_the_reading() -> None:
    assert _values(_call("mbedtls_sha256_starts", [], [{"int": 1}]))["algorithm"] == ["SHA-224"]
    assert _values(_call("mbedtls_sha256_starts", [], [{"int": 0}]))["algorithm"] == ["SHA-256"]
    hmac = _values(
        _call("mbedtls_md_setup", [], [{"fn": "mbedtls_md_info_from_type"}], [{"int": 1}])
    )
    assert hmac["algorithm"] == ["HMAC"]
    plain = _values(_call("mbedtls_md_setup", [], [], [{"int": 0}]))
    assert "algorithm" not in plain


def test_tls_versions_suites_and_groups() -> None:
    values = _values(
        _call("mbedtls_ssl_conf_min_version", [], [{"int": 3}], [{"int": 3}], abi=(_228,)),
        _call("mbedtls_ssl_conf_max_tls_version", [], [{"int": 0x0304}], abi=(_36,)),
        _call(
            "mbedtls_ssl_setup",
            [],
            [{"mem": [[0, 4, 0x0304], [4, 4, 0x0303]], "ptr": 8}],
            abi=(_36,),
        ),
        _call("mbedtls_ssl_conf_ciphersuites", [], [{"data": "2bc000002cc0000000000000", "be": 0}]),
        _call("mbedtls_ssl_conf_groups", [], [{"data": "1d00170018000000", "be": 0}]),
        _call(
            "mbedtls_ssl_conf_curves",
            [],
            [{"data": "0300000004000000" + "00" * 4, "be": 0}],
            abi=(_36,),
        ),
    )
    # 2.28 min; 3.6 max (a call); 3.6 min and max stored into the config (inline setters)
    assert values["tls_versions"] == ["TLS 1.2", "TLS 1.3", "TLS 1.2", "TLS 1.3"]
    assert values["cipher_suites"] == [
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
    ]
    assert values["tls_groups"] == ["X25519:P-256:P-384", "P-256:P-384"]


def test_lists_are_read_only_to_a_terminator_and_only_when_known() -> None:
    no_end = _call("mbedtls_ssl_conf_ciphersuites", [], [{"data": "2bc00000", "be": 0}])
    unknown_curve = _call("mbedtls_ssl_conf_curves", [], [{"data": "6300000000000000"}], abi=(_36,))
    big_endian = _call("mbedtls_ssl_conf_groups", [], [{"data": "001d00000000", "be": 1}])
    values = _values(no_end, unknown_curve, big_endian)
    assert "cipher_suites" not in values
    assert values["tls_groups"] == ["X25519"]


def test_lists_built_on_the_stack() -> None:
    """`int suites[] = {..., 0}` as a local: the constants the caller wrote (`mem`), up to the
    terminator; a byte written twice ends what can be read."""
    rules = load_rules("c")
    built = {"mem": [[0, 4, 0xC02B], [4, 4, 0xC02C], [8, 4, 0]], "ptr": 8}
    torn = {"mem": [[0, 4, 0xC02B], [0, 4, 0xC02C], [4, 4, 0]], "ptr": 8}
    names = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
    assert decode("tls_suite_id_list", [built], rules) == [names]
    assert decode("tls_suite_id_list", [torn, {"int": 5}], rules) == []
    curves = {"mem": [[0, 4, 4], [4, 4, 0]], "ptr": 8}
    assert decode(f"mbedtls_ecp_list:{_36}", [curves], rules) == ["P-384"]


def test_structs_are_not_read_without_a_layout() -> None:
    """2.28 sets TLS versions by function, not into the config's first fields; 2.16 has no PSA:
    their families have no layout, so memory is not read as one."""
    rules = load_rules("c")
    config = [{"mem": [[0, 4, 0x0304], [4, 4, 0x0303]], "ptr": 8}]
    attributes = [{"mem": [[0, 2, 0x2400], [2, 2, 128]], "ptr": 8}]
    assert decode(f"mbedtls_ssl_config_min:{_228}", config, rules) == []
    assert decode("psa_attr_algorithm:mbedtls-2.16", attributes, rules) == []
    assert decode("psa_attr_algorithm:any", attributes, rules) == ["AES"]
    assert decode("psa_attr_hash:any", attributes, rules) == []  # no policy offset agreed


def test_psa_algorithms_keys_and_derivation() -> None:
    pss_sha256 = 0x06000309
    values = _values(
        _call("psa_hash_compute", [{"int": 0x02000009}]),
        _call("psa_sign_hash", [], [{"int": pss_sha256}]),
        _call("psa_aead_encrypt", [], [{"int": 0x05500200}], [], [{"int": 12}]),
        _call("psa_key_derivation_input_integer", [], [{"int": 0x0205}], [{"int": 210000}]),
        _call("psa_set_key_type", [], [{"int": 0x7112}]),
    )
    assert values["algorithm"] == ["SHA-256", "RSA", "EC"]
    assert values["hash_algorithm"] == ["SHA-256"]
    assert values["padding"] == ["PSS"]
    assert values["mode"] == ["GCM"]
    assert values["nonce_size"] == [12]
    assert values["iterations"] == [210000]


def test_psa_key_attributes_built_on_the_stack() -> None:
    aes_gcm = {"mem": [[0, 2, 0x2400], [2, 2, 256], [12, 4, 0x05500200]], "ptr": 8}
    p256_ecdsa = {"mem": [[0, 2, 0x7112], [2, 2, 256], [16, 4, 0x06000609]], "ptr": 8}
    values = _values(
        _call("psa_generate_key", [aes_gcm], [], abi=(_36,)),
        _call("psa_generate_key", [p256_ecdsa], [], abi=(_228,)),
    )
    assert values["algorithm"] == ["AES", "EC"]
    assert values["key_size"] == [256, 256]
    assert values["mode"] == ["GCM"]
    assert values["curve"] == ["P-256"]
    assert values["hash_algorithm"] == ["SHA-256"]


def test_psa_key_attributes_from_one_vector_store() -> None:
    """GCC at -O2 zeroes the policy with one 16-byte store at offset 4 holding the usage and
    algorithm from .rodata; CryptoFacts splits it into 8-byte cells that straddle the fields."""
    p384_ecdsa = {
        "mem": [[20, 4, 0], [4, 8, 0x1000 << 32], [12, 8, 0x0600060A], [0, 4, 0x01807112]],
        "ptr": 8,
    }
    values = _values(_call("psa_generate_key", [p384_ecdsa], [], abi=(_36,)))
    assert values["algorithm"] == ["EC"]
    assert values["key_size"] == [384]
    assert values["curve"] == ["P-384"]
    assert values["hash_algorithm"] == ["SHA-384"]


def test_psa_attributes_are_not_read_from_memory_that_is_not_them() -> None:
    """A layout this build does not have (a slot number first) or nothing written: no type
    PSA defines at offset 0, so nothing is read -- not a misread key."""
    slot_first = {"mem": [[0, 8, 3], [8, 4, 1]], "ptr": 8}
    torn = {"mem": [[0, 2, 0x2400], [0, 2, 0], [2, 2, 128]], "ptr": 8}  # two writes: unknown
    assert _values(_call("psa_import_key", [slot_first]), _call("psa_import_key", [torn])) == {}


def test_lms_parameter_sets() -> None:
    values = _values(
        _call("mbedtls_lms_generate_private_key", [], [{"int": 6}], [{"int": 4}], abi=(_36,))
    )
    assert values["algorithm"] == ["LMS"]
    assert values["parameter_set"] == ["LMS_SHA256_M32_H10", "LMOTS_SHA256_N32_W8"]


def test_sizes_of_zero_and_unknown_decoders() -> None:
    assert _values(_call("mbedtls_cipher_set_iv", [], [], [{"int": 0}])) == {}
    # a family the tables lack reads nothing (rule files are checked for families at load)
    assert decode("mbedtls_md:mbedtls-9.9", [{"int": 9}], load_rules("c")) == []
    with pytest.raises(KeyError):
        decode("nonsense:any", [], load_rules("c"))
    with pytest.raises(KeyError):
        decode("no_such_decoder", [], load_rules("c"))


def test_unclassified_decision_points() -> None:
    facts = [
        _call("mbedtls_rsa_gen_key", [], [], [], [{"int": 2048}]),
        _call("mbedtls_ssl_conf_authmode", [], [{"int": 2}]),
    ]
    assert unclassified_calls(facts, load_rules("c"), is_c_crypto_api) == []


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ({"library_abi": ["mbedtls-9.9"]}, "unknown library_abi"),
        (
            {"param": [{"arg": 1, "field": "algorithm", "decode": "mbedtls_md:mbedtls-9.9"}]},
            "unknown decoder",
        ),
        (
            {"param": [{"arg": 1, "field": "algorithm", "decode": "nonsense:any"}]},
            "unknown decoder",
        ),
    ],
)
def test_rules_name_known_families_and_decoders(raw: dict[str, object], message: str) -> None:
    with pytest.raises(RuleError, match=message):
        parse_rule({"id": "x", "origin": "t", "symbols": ["f"], **raw}, "test")


# --- end to end without Ghidra ----------------------------------------------------------------


def test_build_report_stamps_the_family_on_c_facts() -> None:
    run = GhidraRun("ok", 1.0, facts=(_call("mbedtls_md_info_from_type", [{"int": 4}]),))
    old = build_report("a", run, None, "c", frozenset({_228}))
    new = build_report("a", run, None, "c", frozenset({_36}))
    unknown = build_report("a", run, None, "c")
    assert [f.values for f in old.findings if f.field == "algorithm"] == [("SHA-1",)]
    assert [f.values for f in new.findings if f.field == "algorithm"] == [("RIPEMD-160",)]
    assert [f for f in unknown.findings if f.field == "algorithm"] == []


def test_the_pipeline_reads_the_family_from_the_binarys_imports(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The scan's own path: imports -> family -> the release's rules, in the CBOM report."""
    imports = CImports(
        frozenset({"mbedtls_md_info_from_type"}),
        frozenset(),
        ("libmbedtls.so.21", "libmbedx509.so.7", "libmbedcrypto.so.16"),
    )
    facts: tuple[dict[str, object], ...] = (
        {
            "caller": "main",
            "callee": "mbedtls_md_info_from_type",
            "address": "10",
            "args": [[{"int": 4}]],
        },
    )
    monkeypatch.setattr(pipeline, "c_crypto_imports", lambda data: imports)
    monkeypatch.setattr(
        pipeline, "run_ghidra", lambda binary, options: GhidraRun("ok", 1.0, facts=facts)
    )
    result = pipeline.scan_artifact(
        _ELF,
        logger=logging.getLogger("test"),
        temp_dir_factory=tempfile.TemporaryDirectory,
        ghidra=GhidraOptions(cache_dir=tmp_path),
    )
    (report,) = [r for r in result.parameters if r.language == "c"]
    found = {(f.rule_id, f.values) for f in report.findings if f.field == "algorithm"}
    assert found == {("mbedtls.mbedtls_md_info_from_type@mbedtls-3.6", ("RIPEMD-160",))}
