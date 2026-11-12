"""The s2n-tls parameter rules (dossier 0029): the security-policy table generated from s2n's own
sources, alias handling, and the rules on the policy-setting calls.

No Ghidra here: facts are written in the shape CryptoFacts.java emits. The corpus run
(crypto-bench/studies/cparams, t* programs) measures the engine on real binaries.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

from cbom_binary_scanner._internal.params.apply import apply_rules
from cbom_binary_scanner._internal.params.c_api import NO_PARAMETER, is_c_crypto_api
from cbom_binary_scanner._internal.params.rules import load_rules
from cbom_binary_scanner._internal.params.s2n_decode import document

REPO = Path(__file__).resolve().parents[3]


def _script(name: str) -> Any:
    path = REPO / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def generator() -> Any:
    return _script("generate_c_param_rules_s2n")


def _fields(callee: str, *args: list[dict[str, object]]) -> dict[str, set[object]]:
    fact = {"caller": "f", "callee": callee, "address": "1", "args": list(args)}
    out: dict[str, set[object]] = {}
    for f in apply_rules([fact], load_rules("c")):
        out.setdefault(f.field, set()).update(f.values)
    return out


def test_generated_files_are_current(generator: Any) -> None:
    assert generator.main(["--check"]) == 0


def test_a_dated_policy_and_its_contents() -> None:
    fields = _fields("s2n_config_set_cipher_preferences", [], [{"str": "20240503"}])
    assert fields["algorithm"] == {"TLS"}
    assert fields["parameter_set"] == {"20240503"}
    assert fields["tls_versions"] == {"TLS 1.2, TLS 1.3"}
    (suites,) = fields["cipher_suites"]
    assert str(suites).startswith("TLS_AES_128_GCM_SHA256:")  # TLS 1.3 suites, from a macro
    assert "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" in str(suites)
    assert fields["tls_groups"] == {"P-256:X25519:P-384:P-521"}


def test_old_policies_keep_old_versions_and_suites() -> None:
    fields = _fields("s2n_connection_set_cipher_preferences", [], [{"str": "20190214"}])
    assert fields["tls_versions"] == {"TLS 1.0, TLS 1.1, TLS 1.2"}
    assert "TLS_RSA_WITH_3DES_EDE_CBC_SHA" in str(next(iter(fields["cipher_suites"])))


def test_a_moving_alias_keeps_only_its_name() -> None:
    """ "default" points at different policies across releases and libs2n.so.1 never names the
    release: the name is reported, the contents are not guessed."""
    fields = _fields("s2n_config_set_cipher_preferences", [], [{"str": "default"}])
    assert fields["parameter_set"] == {"default"}
    assert not {"tls_versions", "cipher_suites", "tls_groups"} & set(fields)


def test_a_new_config_uses_the_default_policy() -> None:
    fields = _fields("s2n_config_new")
    assert fields["parameter_set"] == {"default"}
    assert "cipher_suites" not in fields


def test_a_policy_chosen_at_run_time_gives_only_the_call() -> None:
    fields = _fields("s2n_config_set_cipher_preferences", [], [{"fn": "getenv"}])
    assert fields == {"algorithm": {"TLS"}}


def test_an_unknown_name_is_reported_as_written() -> None:
    fields = _fields("s2n_config_set_cipher_preferences", [], [{"str": "my_custom_policy"}])
    assert fields["parameter_set"] == {"my_custom_policy"}
    assert "cipher_suites" not in fields


def test_every_kb_decision_point_has_a_rule_or_a_reason() -> None:
    rules = load_rules("c")
    for name in document()["s2n_decisions"]:
        assert rules.for_symbol(name) or name in NO_PARAMETER, name
    assert is_c_crypto_api("s2n_config_set_cipher_preferences")
    assert not is_c_crypto_api("s2n_config_wipe_trust_store")  # explained: no parameter


def test_list_macros_are_expanded_and_stray_entries_stop_the_generator(generator: Any) -> None:
    text = generator._clean(
        "#define S2N_X \\\n    &s2n_a, \\\n    &s2n_b\n"
        "struct s2n_cipher_suite *list[] = { S2N_X, &s2n_c };"
    )
    assert generator.arrays(text) == {"list": ["s2n_a", "s2n_b", "s2n_c"]}
    with pytest.raises(ValueError):
        generator.arrays("struct s *list[] = { &s2n_a, S2N_UNDEFINED };")


def test_a_reordered_list_still_agrees(generator: Any) -> None:
    old = {"cipher_suites": "A:B", "tls_versions": "TLS 1.2"}
    new = {"cipher_suites": "B:A", "tls_versions": "TLS 1.2"}
    assert generator._agreed([old, new]) == new
    assert generator._agreed([old, {"cipher_suites": "A:C", "tls_versions": "TLS 1.2"}]) == {
        "tls_versions": "TLS 1.2"
    }
