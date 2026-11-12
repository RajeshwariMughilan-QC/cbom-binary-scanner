"""The libsodium and libargon2 parameter rules (dossier 0026): generation from the vendored
headers and sources, soname families, the cost decoders (limit functions, scrypt's parameter
choice, a stack `argon2_context`) and the name-fixed export rules.

No Ghidra here: facts are written in the shape CryptoFacts.java emits. The corpus run
(crypto-bench/studies/cparams, s* / a* programs) measures the engine on real binaries.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

from cbom_binary_scanner._internal.params import sodium_tables
from cbom_binary_scanner._internal.params.apply import apply_rules
from cbom_binary_scanner._internal.params.c_api import CImports, is_c_crypto_api
from cbom_binary_scanner._internal.params.rules import RuleError, load_rules, parse_rule
from cbom_binary_scanner._internal.params.sodium_decode import _pickparams

REPO = Path(__file__).resolve().parents[3]
MIB = 1024 * 1024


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


def _fields(*facts: dict[str, object]) -> dict[str, set[object]]:
    out: dict[str, set[object]] = {}
    for f in apply_rules(facts, load_rules("c")):
        out.setdefault(f.field, set()).update(f.values)
    return out


def _units(*facts: dict[str, object]) -> dict[str, str]:
    return {f.field: f.unit for f in apply_rules(facts, load_rules("c"))}


def _int(n: int) -> list[dict[str, object]]:
    return [{"int": n}]


def _fn(name: str) -> list[dict[str, object]]:
    return [{"fn": name}]


_ = [{"sym": "buffer"}]  # an argument whose value is not read


@pytest.fixture(scope="module")
def generator() -> Any:
    return _script("generate_c_param_rules_sodium")


def test_generated_files_are_current(generator: Any) -> None:
    assert generator.main(["--check"]) == 0


def test_releases_read_from_the_vendored_sources(generator: Any) -> None:
    """Sonames from libtool's current - age; crypto_pwhash_str's variant from crypto_pwhash.c:
    Argon2i until 1.0.14, Argon2id from 1.0.15 (dossier 0026 3.2)."""
    root = generator.base._latest("libsodium-api-headers")
    old, new = generator.read_release(root / "1.0.14"), generator.read_release(root / "1.0.15")
    assert (old.soname, old.str_variant) == ("libsodium.so.18", "Argon2i")
    assert (new.soname, new.str_variant) == ("libsodium.so.23", "Argon2id")
    assert generator.read_release(root / "1.0.22").soname == "libsodium.so.26"
    assert generator.read_release(root / "1.0.0").str_variant == ""  # no crypto_pwhash yet


def test_families_and_their_limit_functions() -> None:
    assert sodium_tables.family_tags(["libsodium.so.23", "libc.so.6"]) == {"libsodium-so23"}
    assert sodium_tables.family_tags(["libc.so.6"]) == frozenset()
    assert CImports(frozenset(), frozenset(), ("libsodium.so.18",)).abi == {"libsodium-so18"}
    so18 = sodium_tables.table("libsodium-so18")["limits"]
    so23 = sodium_tables.table("libsodium-so23")["limits"]
    anywhere = sodium_tables.table("any")["limits"]
    # The generic aliases changed at 1.0.15 (the soname change); the variant ones never did.
    assert so18["crypto_pwhash_opslimit_interactive"] == 4
    assert so23["crypto_pwhash_opslimit_interactive"] == 2
    assert "crypto_pwhash_opslimit_interactive" not in anywhere
    assert anywhere["crypto_pwhash_argon2id_memlimit_moderate"] == 256 * MIB
    assert anywhere["crypto_pwhash_scryptsalsa208sha256_opslimit_sensitive"] == 33554432


def test_crypto_pwhash_with_macro_values() -> None:
    """crypto_pwhash(out, 32, pw, n, salt, crypto_pwhash_OPSLIMIT_MODERATE,
    crypto_pwhash_MEMLIMIT_MODERATE, crypto_pwhash_ALG_ARGON2ID13): macros arrive as numbers."""
    call = _call("crypto_pwhash", _, _int(32), _, _, _, _int(3), _int(256 * MIB), _int(2))
    fields = _fields(call)
    assert fields["algorithm"] == {"Argon2id"}
    assert fields["iterations"] == {3}
    assert fields["memory_cost"] == {256 * MIB}
    assert fields["parallelism"] == {1}  # libsodium's Argon2 is one lane
    assert fields["salt_size"] == {16}
    assert fields["output_size"] == {32}
    assert fields["parameter_set"] == {"v1.3"}
    assert _units(call)["memory_cost"] == "bytes"


def test_crypto_pwhash_str_by_family() -> None:
    """crypto_pwhash_str(out, pw, n, crypto_pwhash_opslimit_interactive(), ...): the variant and
    the limit functions' values are the running library's."""
    args = (_, _, _, _fn("crypto_pwhash_opslimit_interactive"),
            _fn("crypto_pwhash_memlimit_interactive"))  # fmt: skip
    old = _fields(_call("crypto_pwhash_str", *args, abi=("libsodium-so18",)))
    new = _fields(_call("crypto_pwhash_str", *args, abi=("libsodium-so23",)))
    unknown = _fields(_call("crypto_pwhash_str", *args))
    assert (old["algorithm"], old["iterations"], old["memory_cost"]) == (
        {"Argon2i"}, {4}, {32 * MIB})  # fmt: skip
    assert (new["algorithm"], new["iterations"], new["memory_cost"]) == (
        {"Argon2id"}, {2}, {64 * MIB})  # fmt: skip
    # Without a soname: the family only, and no generic limit value (the families disagree).
    assert unknown["algorithm"] == {"Argon2"}
    assert "iterations" not in unknown and "memory_cost" not in unknown


def test_variant_limit_functions_need_no_family() -> None:
    call = _call("crypto_pwhash_argon2id_str", _, _, _,
                 _fn("crypto_pwhash_argon2id_opslimit_sensitive@LIBSODIUM_1.0"),
                 _fn("_crypto_pwhash_argon2id_memlimit_sensitive"))  # fmt: skip
    fields = _fields(call)
    assert (fields["algorithm"], fields["iterations"], fields["memory_cost"]) == (
        {"Argon2id"}, {4}, {1024 * MIB})  # fmt: skip


def test_alg_default_function_by_family() -> None:
    args = (_, _int(32), _, _, _, _int(2), _int(64 * MIB), _fn("crypto_pwhash_alg_default"))
    assert _fields(_call("crypto_pwhash", *args, abi=("libsodium-so18",)))["algorithm"] == {
        "Argon2i"
    }
    assert _fields(_call("crypto_pwhash", *args, abi=("libsodium-so26",)))["algorithm"] == {
        "Argon2id"
    }
    assert "algorithm" not in _fields(_call("crypto_pwhash", *args))


def test_needs_rehash_is_a_policy_not_a_hash() -> None:
    call = _call("crypto_pwhash_argon2id_str_needs_rehash", _, _int(3), _int(256 * MIB))
    found = list(apply_rules([call], load_rules("c")))
    assert {f.operation for f in found} == {"config"}
    assert _fields(call)["iterations"] == {3}


def test_pickparams_follows_libsodium() -> None:
    """libsodium's documented pairs (dossier 0026 3.3) and the other branch."""
    assert _pickparams(524288, 16 * MIB) == (1 << 14, 8, 1)  # interactive
    assert _pickparams(33554432, 1024 * MIB) == (1 << 20, 8, 1)  # sensitive
    assert _pickparams(32768, 1024 * MIB) == (1 << 10, 8, 1)  # opslimit-bound
    assert _pickparams(1, 16 * MIB) == _pickparams(32768, 16 * MIB)  # raised to 32768


def test_scrypt_through_libsodium() -> None:
    call = _call("crypto_pwhash_scryptsalsa208sha256", _, _int(64), _, _, _,
                 _fn("crypto_pwhash_scryptsalsa208sha256_opslimit_interactive"),
                 _int(16 * MIB))  # fmt: skip
    fields = _fields(call)
    assert fields["algorithm"] == {"scrypt"}
    assert fields["iterations"] == {1 << 14}  # N
    assert fields["parallelism"] == {1}
    assert fields["memory_cost"] == {128 * (1 << 14) * 8}  # 128 * N * r = 16 MiB
    assert fields["salt_size"] == {32}
    assert fields["output_size"] == {64}


def test_scrypt_with_one_unknown_cost_gives_nothing() -> None:
    call = _call("crypto_pwhash_scryptsalsa208sha256_str", _, _, _, _int(524288), _)
    fields = _fields(call)
    assert "iterations" not in fields and "memory_cost" not in fields


def test_scrypt_ll_takes_n_r_p() -> None:
    call = _call("crypto_pwhash_scryptsalsa208sha256_ll", _, _, _, _int(32),
                 _int(1 << 15), _int(8), _int(2), _, _int(64))  # fmt: skip
    fields = _fields(call)
    assert (fields["iterations"], fields["parallelism"]) == ({1 << 15}, {2})
    assert fields["memory_cost"] == {128 * (1 << 15) * 8}
    assert (fields["salt_size"], fields["output_size"]) == ({32}, {64})


def test_generichash_lengths() -> None:
    fields = _fields(_call("crypto_generichash", _, _int(32), _, _, _, _int(0)))
    assert fields["algorithm"] == {"BLAKE2b"}
    assert fields["output_size"] == {32}
    assert "key_size" not in fields  # keylen 0: unkeyed
    keyed = _fields(_call("crypto_generichash_init", _, _, _int(32), _int(64)))
    assert (keyed["key_size"], keyed["output_size"]) == ({32}, {64})


def test_name_fixed_exports_imply_their_sizes() -> None:
    call = _call("crypto_aead_xchacha20poly1305_ietf_encrypt")
    found = list(apply_rules([call], load_rules("c")))
    assert {f.operation for f in found} == {"encrypt"}
    fields, units = _fields(call), _units(call)
    assert fields["algorithm"] == {"XChaCha20-Poly1305"}
    assert (fields["key_size"], units["key_size"]) == ({256}, "bits")
    assert (fields["nonce_size"], units["nonce_size"]) == ({24}, "bytes")
    assert fields["tag_size"] == {16}


def test_generic_exports_take_the_header_primitive() -> None:
    box = _fields(_call("crypto_box_easy"))
    assert (box["algorithm"], box["curve"]) == ({"XSalsa20-Poly1305"}, {"X25519"})
    assert _fields(_call("crypto_sign_detached"))["algorithm"] == {"Ed25519"}
    # The multi-part signing API is Ed25519ph (crypto_sign_state is its state).
    assert _fields(_call("crypto_sign_final_create"))["algorithm"] == {"Ed25519ph"}
    assert _fields(_call("crypto_kem_enc"))["algorithm"] == {"X-Wing"}


def test_building_blocks_and_accessors_get_no_rule() -> None:
    rules = load_rules("c")
    for symbol in ("crypto_scalarmult_ed25519", "crypto_core_ristretto255_add",
                   "crypto_box_noncebytes", "crypto_secretstream_xchacha20poly1305_tag_final",
                   "crypto_pwhash_opslimit_interactive", "randombytes_buf"):  # fmt: skip
        assert rules.for_symbol(symbol) == [], symbol


def test_key_schedule_precomputation_is_not_key_agreement() -> None:
    found = list(apply_rules([_call("crypto_aead_aes256gcm_beforenm")], load_rules("c")))
    assert {f.operation for f in found} == {""}
    box = list(apply_rules([_call("crypto_box_beforenm")], load_rules("c")))
    assert {f.operation for f in box} == {"key-agreement"}


def test_argon2_one_shots() -> None:
    raw = _call("argon2id_hash_raw", _int(2), _int(65536), _int(4), _, _, _, _int(16), _, _int(32))
    fields = _fields(raw)
    assert fields["algorithm"] == {"Argon2id"}
    assert (fields["iterations"], fields["parallelism"]) == ({2}, {4})
    assert fields["memory_cost"] == {64 * MIB}  # m_cost is KiB
    assert (fields["salt_size"], fields["output_size"], fields["parameter_set"]) == (
        {16}, {32}, {"v1.3"})  # fmt: skip
    # `_encoded` has no hash buffer: hashlen is argument 8.
    encoded = _call("argon2i_hash_encoded", _int(3), _int(4096), _int(1), _, _, _, _int(16),
                    _int(32), _, _int(108))  # fmt: skip
    assert _fields(encoded)["output_size"] == {32}


def test_argon2_hash_type_and_version() -> None:
    call = _call("argon2_hash", _int(3), _int(4096), _int(1), _, _, _, _int(16), _, _int(32),
                 _, _int(0), _int(2), _int(0x10))  # fmt: skip
    fields = _fields(call)
    assert (fields["algorithm"], fields["parameter_set"]) == ({"Argon2id"}, {"v1.0"})


def _context(ptr: int, **values: int) -> list[dict[str, object]]:
    layout = sodium_tables.shared("argon2_context")[str(ptr)]
    return [{"mem": [[layout[k][0], 4, v] for k, v in values.items()], "ptr": ptr}]


def test_argon2_ctx_reads_a_stack_context() -> None:
    for ptr in (8, 4):
        ctx = _context(ptr, outlen=32, saltlen=16, t_cost=3, m_cost=65536, lanes=4, version=0x13)
        fields = _fields(_call("argon2_ctx", ctx, _int(2)))
        assert fields["algorithm"] == {"Argon2id"}
        assert (fields["iterations"], fields["memory_cost"], fields["parallelism"]) == (
            {3}, {64 * MIB}, {4})  # fmt: skip
        assert (fields["output_size"], fields["salt_size"]) == ({32}, {16})
        assert fields["parameter_set"] == {"v1.3"}


def test_argon2_ctx_rejects_what_argon2_would() -> None:
    """m_cost below 8 x lanes is not an Argon2 context: nothing read, nothing guessed."""
    bad = _context(8, t_cost=3, m_cost=16, lanes=4, version=0x13)
    fields = _fields(_call("argon2id_ctx", bad))
    assert fields["algorithm"] == {"Argon2id"}
    assert "iterations" not in fields and "memory_cost" not in fields


def test_decision_points_are_watched() -> None:
    assert is_c_crypto_api("crypto_pwhash")
    assert is_c_crypto_api("argon2_hash")


def test_implies_units_are_checked() -> None:
    raw = {"id": "x", "origin": "t", "symbols": ["f"], "implies": {"key_size": "large"},
           "implies_units": {"key_size": "bits"}}  # fmt: skip
    with pytest.raises(RuleError):
        parse_rule(raw, "test")
    raw["implies"] = {"key_size": "256"}
    raw["implies_units"] = {"key_size": "furlongs"}
    with pytest.raises(RuleError):
        parse_rule(raw, "test")
