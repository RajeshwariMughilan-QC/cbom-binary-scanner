"""Hook table tests (Phase F0): complete, coherent and verified against upstream.

Key test: `test_a_symbol_upstream_does_not_export_fails_generation`. It
checks the verification step still rejects bad entries; otherwise the table
could silently drift from upstream.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

from cbom_binary_scanner._internal.x1.hooks_generated import (
    CNG_ALGORITHM_IDENTIFIERS,
    CNG_ALGORITHM_NAME_BY_CONSTANT,
    COMMONCRYPTO_ENUMS,
    COMMONCRYPTO_NAME_BY_VALUE,
    HOOKS,
    HOOKS_BY_LIBRARY,
    IDENTITY_PROBES,
)
from cbom_binary_scanner._internal.x1.schema import (
    HookLibrary,
    HookOperation,
    IdentitySource,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


def _load_generator() -> Any:
    """Import `scripts/generate_hooks.py` by path (it is not part of the package)."""
    path = REPO_ROOT / "scripts" / "generate_hooks.py"
    spec = importlib.util.spec_from_file_location("generate_hooks_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _verify_only(generator: Any, spec: Any) -> list[str]:
    """Run the real `verify` on one hook spec against a stub upstream.

    The stub exports only `EVP_EncryptInit_ex`.

    The probe table is emptied so real probes do not fail against the stub.
    """
    original_hooks = generator.HOOK_SPECS
    original_probes = generator.PROBE_SPECS
    try:
        generator.HOOK_SPECS = (spec,)
        generator.PROBE_SPECS = ()
        return list(
            generator.verify(
                openssl={"EVP_EncryptInit_ex": ()},
                cng=set(),
                commoncrypto=set(),
                jca_engines=set(),
            )
        )
    finally:
        generator.HOOK_SPECS = original_hooks
        generator.PROBE_SPECS = original_probes


def test_every_library_in_the_collector_matrix_has_hooks() -> None:
    """Every library in the collector matrix has hooks."""
    for library in HookLibrary:
        assert HOOKS_BY_LIBRARY[library], f"no hooks for {library.value}"


def test_the_table_covers_the_pqc_critical_operations() -> None:
    """Key generation and key agreement are hooked (§12)."""
    operations = {hook.operation for hook in HOOKS}
    assert HookOperation.KEY_GENERATION in operations
    assert HookOperation.KEY_AGREEMENT in operations
    assert HookOperation.SIGN in operations
    assert HookOperation.TLS_HANDSHAKE in operations


@pytest.mark.parametrize(
    "symbol",
    [
        "EVP_PKEY_keygen",
        "EC_KEY_new_by_curve_name",
        "RSA_generate_key_ex",
        "ECDH_compute_key",
        "SSL_do_handshake",
        "BCryptGenerateKeyPair",
    ],
)
def test_the_named_probes_from_the_architecture_doc_are_present(symbol: str) -> None:
    """The probes named in the architecture doc are present."""
    assert any(hook.symbol == symbol for hook in HOOKS), f"{symbol} is not hooked"


def test_no_hook_resolves_identity_by_inference() -> None:
    """No hook infers its identity; each asks the library or is `UNRESOLVED`."""
    for hook in HOOKS:
        assert isinstance(hook.identity.source, IdentitySource)
        if hook.identity.source is IdentitySource.UNRESOLVED:
            assert hook.identity.resolver_symbols == ()


def test_a_hook_that_needs_a_resolver_names_one() -> None:
    """Every `nid-lookup` hook names a resolver."""
    for hook in HOOKS:
        if hook.identity.source in (IdentitySource.NID_LOOKUP, IdentitySource.CURVE_NID_ARGUMENT):
            assert hook.identity.resolver_symbols, f"{hook.qualified_name} resolves nothing"


def test_an_argument_indexed_identity_names_the_argument() -> None:
    for hook in HOOKS:
        if hook.identity.source is IdentitySource.ARGUMENT_STRING:
            assert hook.identity.argument_index is not None, hook.qualified_name


def test_a_runtime_selected_operation_maps_the_values_it_selects_on() -> None:
    """`operation_argument_index` always comes with a value mapping."""
    for hook in HOOKS:
        if hook.operation_argument_index is not None:
            assert hook.operation_by_argument_value, hook.qualified_name
        if hook.operation_by_argument_value:
            assert hook.operation_argument_index is not None, hook.qualified_name


def test_managed_hooks_name_a_declaring_type_and_native_hooks_do_not() -> None:
    """Managed hooks have an `owner`; native hooks do not."""
    for hook in HOOKS:
        if hook.library is HookLibrary.JCA:
            assert hook.owner is not None, hook.symbol
            assert "." in hook.owner, hook.owner
        else:
            assert hook.owner is None, hook.qualified_name


def test_every_hook_and_probe_explains_itself() -> None:
    """Every hook and probe has a reason."""
    for hook in HOOKS:
        assert hook.note.strip(), hook.qualified_name
    for probe in IDENTITY_PROBES:
        assert probe.note.strip(), probe.qualified_name


def test_hooks_are_unique() -> None:
    qualified = [hook.qualified_name for hook in HOOKS]
    assert len(qualified) == len(set(qualified))


def test_cng_operational_hooks_depend_on_the_identity_probe() -> None:
    """Each CNG operation hook names the probe that captures its algorithm."""
    probe_symbols = {probe.symbol for probe in IDENTITY_PROBES}
    assert "BCryptOpenAlgorithmProvider" in probe_symbols
    for hook in HOOKS_BY_LIBRARY[HookLibrary.CNG]:
        assert "BCryptOpenAlgorithmProvider" in hook.identity.resolver_symbols


def test_the_cng_algorithm_identifier_table_resolves_real_names() -> None:
    assert len(CNG_ALGORITHM_IDENTIFIERS) > 30
    assert CNG_ALGORITHM_NAME_BY_CONSTANT["BCRYPT_RSA_ALGORITHM"] == "RSA"
    assert CNG_ALGORITHM_NAME_BY_CONSTANT["BCRYPT_AES_ALGORITHM"] == "AES"
    assert CNG_ALGORITHM_NAME_BY_CONSTANT["BCRYPT_ECDSA_P256_ALGORITHM"] == "ECDSA_P256"


def test_deprecation_is_recorded_from_upstream_not_assumed() -> None:
    """OpenSSL `DEPRECATEDIN_3_0` is recorded, and those hooks are kept."""
    deprecated = {hook.symbol for hook in HOOKS if hook.deprecated_upstream}
    assert "RSA_generate_key_ex" in deprecated
    assert "ECDH_compute_key" in deprecated
    assert "EVP_PKEY_keygen" not in deprecated


def test_the_checked_in_table_is_not_stale() -> None:
    """The checked-in table matches the generator (as CI's `generated` job checks)."""
    generator = _load_generator()
    assert generator.main(["--check"]) == 0


def test_a_symbol_upstream_does_not_export_fails_generation() -> None:
    """A hook symbol upstream does not export fails generation."""
    generator = _load_generator()
    bogus = generator._HookSpec(
        symbol="EVP_ThisWasRenamedUpstream",
        library="openssl",
        operation="encrypt",
        identity_source="symbol-name",
        why="a symbol upstream has never exported",
    )
    problems = _verify_only(generator, bogus)

    assert len(problems) == 1
    assert "EVP_ThisWasRenamedUpstream" in problems[0]
    assert "not exported" in problems[0]


def test_a_resolver_upstream_does_not_export_also_fails_generation() -> None:
    """A resolver upstream does not export also fails generation."""
    generator = _load_generator()
    spec = generator._HookSpec(
        symbol="EVP_EncryptInit_ex",
        library="openssl",
        operation="encrypt",
        identity_source="nid-lookup",
        argument_index=1,
        resolver_symbols=("OBJ_nid2sn_removed_upstream",),
        why="resolver no longer exported",
    )
    problems = _verify_only(generator, spec)

    assert len(problems) == 1
    assert "resolver" in problems[0]


def test_qualified_name_distinguishes_native_symbols_from_managed_members() -> None:
    """Native symbols and managed members render to different qualified names."""
    native = [probe for probe in IDENTITY_PROBES if probe.owner is None]
    managed = [probe for probe in IDENTITY_PROBES if probe.owner is not None]
    assert native and managed
    assert native[0].qualified_name == native[0].symbol
    assert managed[0].qualified_name == f"{managed[0].owner}.{managed[0].symbol}"


# -- CommonCrypto enumerations ------------------------------------------------


def test_the_commoncrypto_enumerations_were_parsed_not_transcribed() -> None:
    """CommonCrypto enums are parsed: `kCCHmacAlgSHA224` is 5 (last, after SHA512).

    The PRF enum does put SHA224 at 2, so each hook names its own table.
    """
    hmac = COMMONCRYPTO_NAME_BY_VALUE["hmac"]
    assert hmac[0] == "SHA1"
    assert hmac[2] == "SHA256"
    assert hmac[5] == "SHA224"

    prf = COMMONCRYPTO_NAME_BY_VALUE["prf"]
    assert prf[2] == "SHA224"
    assert prf[5] == "SHA512"

    # The same name, different numbers in different tables.
    assert hmac[5] == prf[2] == "SHA224"


def test_implicit_enum_values_are_resolved_by_counting() -> None:
    """Implicit enum values are counted from `kCCAlgorithmAES128 = 0`."""
    cipher = COMMONCRYPTO_NAME_BY_VALUE["cipher"]
    assert cipher[0] == "AES128"
    assert cipher[1] == "DES"
    assert cipher[2] == "3DES"
    assert cipher[6] == "Blowfish"


def test_every_enum_argument_hook_names_a_table_that_exists() -> None:
    """Every enum-argument hook names an existing table."""
    for hook in HOOKS:
        if hook.identity.source is IdentitySource.ENUM_ARGUMENT:
            assert hook.enum_table in COMMONCRYPTO_ENUMS, hook.qualified_name
            assert hook.identity.argument_index is not None, hook.qualified_name


def test_a_symbol_named_hook_carries_the_algorithm_it_names() -> None:
    for hook in HOOKS:
        if hook.identity.source is IdentitySource.SYMBOL_NAME:
            assert hook.algorithm_from_symbol, hook.qualified_name


def test_the_enum_tables_are_not_empty() -> None:
    """The enum tables are not empty."""
    for table, entries in COMMONCRYPTO_ENUMS.items():
        assert entries, table
