"""Tests for the bridge between the knowledge base and the Frida agent (Phase F1).

- `OPERATION_BY_HOOK` is complete in both directions (the enums are separate on purpose).
- The rendered agent matches its table: every hook installed, every resolver
  reachable, no path that can return secrets.
"""

from __future__ import annotations

import json
import re

import pytest

from cbom_binary_scanner._internal.dynamic import hooks as hooks_module
from cbom_binary_scanner._internal.dynamic.hooks import (
    OPERATION_BY_HOOK,
    SUPPORTED_LIBRARIES,
    UnsupportedHookLibrary,
    hooks_for,
    identity_sources_handled,
    is_supported,
    libraries_for_platform,
    message_kinds,
    probes_for,
    render_agent,
    render_agent_for,
)
from cbom_binary_scanner._internal.dynamic.schema import Operation
from cbom_binary_scanner._internal.x1.hooks_generated import HOOKS
from cbom_binary_scanner._internal.x1.schema import HookLibrary, HookOperation, IdentitySource


def test_the_operation_mapping_is_total_in_both_directions() -> None:
    """Every `HookOperation` maps to an `Operation` and vice versa."""
    assert set(OPERATION_BY_HOOK) == set(HookOperation)
    assert set(OPERATION_BY_HOOK.values()) == set(Operation)


def test_the_mapping_preserves_meaning_rather_than_merely_being_total() -> None:
    """Mapped values have the same string value."""
    for hook_operation, operation in OPERATION_BY_HOOK.items():
        assert hook_operation.value == operation.value


def test_only_libraries_the_agent_implements_are_selected() -> None:
    for hook in hooks_for():
        assert hook.library in SUPPORTED_LIBRARIES


def test_asking_for_an_unimplemented_library_is_refused_by_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unsupported library is refused by name (tested by narrowing the supported set)."""
    monkeypatch.setattr(hooks_module, "SUPPORTED_LIBRARIES", frozenset({HookLibrary.OPENSSL}))

    with pytest.raises(UnsupportedHookLibrary, match="jca"):
        hooks_for(frozenset({HookLibrary.JCA}))


def test_the_supported_set_is_a_subset_of_the_knowledge_base() -> None:
    assert {hook.library for hook in HOOKS} >= SUPPORTED_LIBRARIES
    # Every library the table carries, the agent can serve. A library it
    # cannot serve does not belong in the table — which is why the
    # CommonCrypto entries were removed rather than shipped refused.
    assert set(HookLibrary) == SUPPORTED_LIBRARIES
    assert is_supported(HookLibrary.OPENSSL)
    assert is_supported(HookLibrary.CNG)
    assert is_supported(HookLibrary.JCA)


def test_every_selected_hook_uses_an_identity_source_the_agent_implements() -> None:
    """Every hook's identity source has an agent branch."""
    handled = identity_sources_handled()
    for hook in hooks_for():
        assert hook.identity.source in handled, hook.qualified_name


def test_the_agent_embeds_every_selected_hook() -> None:
    source = render_agent()
    for hook in hooks_for():
        assert f'"symbol": "{hook.symbol}"' in source, hook.symbol


def test_the_embedded_table_is_valid_json_and_matches_the_hook_count() -> None:
    """The embedded hook table is valid JSON with the right count."""
    source = render_agent()
    match = re.search(r"const HOOKS = (\[.*?\n\]);", source, re.DOTALL)
    assert match is not None
    table = json.loads(match.group(1))
    assert len(table) == len(hooks_for())
    assert {entry["operation"] for entry in table} <= {operation.value for operation in Operation}


def test_the_agent_resolves_identity_by_calling_the_library() -> None:
    """The agent names algorithms by calling the library (§7.1)."""
    source = render_agent()
    for resolver in ("OBJ_nid2sn", "EVP_MD_get0_name", "SSL_CIPHER_get_name", "SSL_get_version"):
        assert resolver in source


def test_the_agent_has_no_path_that_reads_target_memory_as_bytes() -> None:
    """The agent cannot read target memory as bytes.

    Allowed: `readUtf8String` on library-returned strings and `readPointer` on
    an `EVP_PKEY**` (a handle passed back to the library).
    """
    source = render_agent()
    for forbidden in ("readByteArray", "Memory.read", "Memory.scan", "ArrayBuffer", "hexdump"):
        assert forbidden not in source, forbidden


def test_the_agent_reports_a_symbol_it_cannot_find() -> None:
    """A symbol not found is reported."""
    source = render_agent()
    assert "hook-missing" in source
    assert "findExportByName" in source


def test_rendering_a_pinned_hook_does_not_depend_on_the_whole_table() -> None:
    hook = next(hook for hook in hooks_for() if hook.symbol == "EVP_PKEY_keygen")
    source = render_agent([hook])
    assert '"symbol": "EVP_PKEY_keygen"' in source
    assert '"symbol": "SSL_do_handshake"' not in source


def test_the_message_protocol_is_stated_once() -> None:
    """Agent and collector use the same set of message kinds."""
    source = render_agent()
    for kind in message_kinds():
        assert f"'{kind}'" in source or f'"{kind}"' in source


def test_a_runtime_selected_operation_reaches_the_agent_as_a_lookup_table() -> None:
    """Argument-dependent operations reach the agent as a lookup table."""
    source = render_agent()
    assert "operationByArgumentValue" in source
    assert "operationArgumentIndex" in source


# -- CNG (phase F2) ----------------------------------------------------------


def test_the_windows_agent_carries_cng_and_openssl_and_the_linux_one_does_not() -> None:
    """Windows gets CNG and OpenSSL hooks; Linux gets no CNG hooks."""
    assert libraries_for_platform("win32") == frozenset({HookLibrary.OPENSSL, HookLibrary.CNG})
    assert libraries_for_platform("linux") == frozenset({HookLibrary.OPENSSL})
    # macOS carries CommonCrypto alongside OpenSSL: most macOS software
    # reaches for the system framework first, and plenty bundles OpenSSL too.
    assert libraries_for_platform("darwin") == frozenset(
        {HookLibrary.OPENSSL, HookLibrary.COMMONCRYPTO}
    )


def test_the_windows_agent_installs_the_whole_cng_binding_chain() -> None:
    """The Windows agent installs every probe in the CNG handle chain."""
    source = render_agent_for(libraries_for_platform("win32"))
    for probe in ("BCryptOpenAlgorithmProvider", "BCryptGenerateSymmetricKey", "BCryptCreateHash"):
        assert f'"symbol": "{probe}"' in source, probe
    assert "handleNames" in source
    assert "readUtf16String" in source


def test_probes_are_selected_alongside_their_hooks_never_independently() -> None:
    """Probes are selected together with their hooks."""
    assert probes_for(frozenset({HookLibrary.OPENSSL})) == ()
    cng_probes = probes_for(frozenset({HookLibrary.CNG}))
    assert {probe.symbol for probe in cng_probes} == {
        "BCryptOpenAlgorithmProvider",
        "BCryptGenerateSymmetricKey",
        "BCryptGenerateKeyPair",
        "BCryptCreateHash",
    }


def test_every_cng_hook_reads_its_identity_from_a_handle() -> None:
    """Every CNG hook reads identity from its handle in argument 0."""
    for hook in hooks_for(frozenset({HookLibrary.CNG})):
        assert hook.identity.source is IdentitySource.HANDLE_LOOKUP, hook.symbol
        assert hook.identity.argument_index == 0, hook.symbol


def test_each_cng_probe_names_both_where_the_name_comes_from_and_what_it_binds() -> None:
    """A probe missing either half cannot carry a link of the chain."""
    for probe in probes_for(frozenset({HookLibrary.CNG})):
        assert probe.source in (IdentitySource.ARGUMENT_STRING, IdentitySource.HANDLE_LOOKUP)
        assert probe.handle_argument_index >= 0
        assert probe.binds


# -- the Java bridge (phase F3) ----------------------------------------------


def test_the_java_bridge_is_an_operator_supplied_component() -> None:
    """The Java bridge must be supplied (frida 17 removed it); without it the agent says so."""
    without = render_agent_for(frozenset({HookLibrary.JCA}))
    assert "no frida-java-bridge bundle was supplied" in without

    with_bridge = render_agent_for(
        frozenset({HookLibrary.JCA}), java_bridge_source="globalThis.Java = null;"
    )
    assert "globalThis.Java = null;" in with_bridge
    assert "no frida-java-bridge bundle was supplied" not in with_bridge


def test_the_bridge_is_initialised_inside_a_function_not_at_the_top_level() -> None:
    """The bridge initialises inside a function, so it works when loaded before the VM."""
    source = render_agent_for(frozenset({HookLibrary.JCA}), java_bridge_source="/* BRIDGE BODY */")
    body = source.index("/* BRIDGE BODY */")
    initialiser = source.index("function __initJavaBridge()")
    assert initialiser < body, "the bridge must sit inside the deferred initialiser"


def test_java_availability_is_read_defensively() -> None:
    """`Java.available` (which can throw) is read inside a guard."""
    source = render_agent()
    assert "function javaIsAvailable()" in source
    assert "Java.available === true" in source


def test_the_bridge_is_polled_rather_than_tried_once() -> None:
    """The bridge is polled; the VM is ready only after `libjvm` loads."""
    source = render_agent()
    assert "scheduleJavaInstall" in source
    assert "setInterval" in source


def test_java_instances_are_keyed_by_hash_code_not_by_reference() -> None:
    """Java objects are keyed by hash code, not by JNI local reference `$h`."""
    source = render_agent()
    assert "instance.hashCode()" in source


def test_a_java_hook_with_a_resolver_reads_the_instance_not_its_arguments() -> None:
    """Java hooks with a resolver read the instance, not its arguments."""
    source = render_agent()
    assert "hook.resolvers.length > 0" in source


def test_hooks_are_never_installed_inline_in_the_module_load_callback() -> None:
    """Hooks are installed outside `onAdded`, which holds the loader lock.

    Installing inline killed a spawn-gated Python process on Linux.
    """
    source = render_agent()
    observer = source.index("attachModuleObserver")
    callback = source.index("onAdded", observer)
    deferred = source.index("setTimeout", callback)
    install = source.index("installAll()", callback)
    assert deferred < install, "installation must be deferred out of the loader callback"


# -- the context binding -----------------------------------------------------


def test_the_reuse_accepting_openssl_init_hooks_carry_a_context_argument() -> None:
    """`EVP_DigestInit_ex` and `HMAC_Init_ex` hooks declare a context argument.

    Both accept NULL to reuse the ctx's algorithm; without the context, 10,448 of
    12,407 MAC observations in one `openssl speed` run had no name."""
    by_symbol = {hook.symbol: hook for hook in HOOKS}
    for symbol in ("EVP_DigestInit_ex", "HMAC_Init_ex"):
        assert by_symbol[symbol].context_argument_index == 0, symbol


def test_a_context_argument_is_never_also_the_algorithm_argument() -> None:
    """The context and algorithm arguments are always different indices."""
    for hook in HOOKS:
        if hook.context_argument_index is not None:
            assert hook.context_argument_index != hook.identity.argument_index, hook.symbol


def test_only_resolver_backed_hooks_declare_a_context() -> None:
    """Only hooks that resolve an identity declare a context."""
    for hook in HOOKS:
        if hook.context_argument_index is not None:
            assert hook.identity.source is IdentitySource.NID_LOOKUP, hook.symbol
            assert hook.identity.resolver_symbols, hook.symbol


def test_the_agent_binds_on_resolution_and_recovers_on_the_null_path() -> None:
    """The agent binds a name on resolution and recovers it on the NULL path."""
    source = render_agent()
    assert "function withContextBinding" in source
    body = source[source.index("function withContextBinding") :]
    body = body[: body.index("\n}")]
    assert "bindHandle(key, result.algorithm)" in body
    assert "result.algorithm = handleNames[key] || null" in body


def test_the_binding_map_is_bounded_and_counts_what_it_discards() -> None:
    """The binding map is bounded and counts evictions."""
    source = render_agent()
    assert "HANDLE_BINDING_CAPACITY" in source
    assert "handleBindingsEvicted" in source
    assert "handle-bindings-evicted" in source


def test_every_binding_write_goes_through_the_bounded_path() -> None:
    """Every binding write goes through the bounded helper."""
    source = render_agent()
    assignments = [
        line
        for line in source.splitlines()
        if "handleNames[" in line and "=" in line and "===" not in line and "||" not in line
    ]
    assert assignments == ["    handleNames[key] = name;"], assignments
