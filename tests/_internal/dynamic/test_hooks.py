"""Phase F1 gate: the seam between the knowledge base and the live agent.

Two things are checked here that nothing else can check. First, that
`OPERATION_BY_HOOK` is *total* — the deliberate cost of keeping
`x1.HookOperation` and `dynamic.Operation` as separate enums (so the
knowledge base does not import one of its consumers) is that they can drift,
and this is the only thing standing between that design choice and a
`KeyError` at attach time.

Second, that the rendered agent stays consistent with the table it is
rendered from: every hook installed, every resolver reachable, and nothing in
the script that could carry secret material back.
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
    """The load-bearing test of this module.

    A `HookOperation` with no mapping raises `KeyError` inside
    `_hook_payload` — during `attach`, in the middle of a run. A `Operation`
    no hook can produce is the subtler half: it means the event schema grew a
    concept the hook table cannot express, which would show up as a
    capability quietly missing rather than as a failure.
    """
    assert set(OPERATION_BY_HOOK) == set(HookOperation)
    assert set(OPERATION_BY_HOOK.values()) == set(Operation)


def test_the_mapping_preserves_meaning_rather_than_merely_being_total() -> None:
    """Totality alone would be satisfied by an arbitrary bijection. These
    enums share their string values precisely so the mapping is checkable."""
    for hook_operation, operation in OPERATION_BY_HOOK.items():
        assert hook_operation.value == operation.value


def test_only_libraries_the_agent_implements_are_selected() -> None:
    for hook in hooks_for():
        assert hook.library in SUPPORTED_LIBRARIES


def test_asking_for_an_unimplemented_library_is_refused_by_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A collector that attached and instrumented nothing would report clean
    coverage for a platform it never touched.

    Every library in the table is supported today — the CommonCrypto entries
    were removed rather than left permanently refused — so the guard is
    exercised by narrowing the supported set. It is there for the *next*
    library added to the knowledge base, before its agent branch exists.
    """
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
    """A hook whose identity source the agent has no branch for would
    install, fire, and report no algorithm — coverage that looks clean and
    says nothing. This keeps the table and the agent in step."""
    handled = identity_sources_handled()
    for hook in hooks_for():
        assert hook.identity.source in handled, hook.qualified_name


def test_the_agent_embeds_every_selected_hook() -> None:
    source = render_agent()
    for hook in hooks_for():
        assert f'"symbol": "{hook.symbol}"' in source, hook.symbol


def test_the_embedded_table_is_valid_json_and_matches_the_hook_count() -> None:
    """The table is spliced into JavaScript as a literal. If it ever stopped
    being valid JSON the agent would fail to compile inside the target, where
    the error is far harder to see than here."""
    source = render_agent()
    match = re.search(r"const HOOKS = (\[.*?\n\]);", source, re.DOTALL)
    assert match is not None
    table = json.loads(match.group(1))
    assert len(table) == len(hooks_for())
    assert {entry["operation"] for entry in table} <= {operation.value for operation in Operation}


def test_the_agent_resolves_identity_by_calling_the_library() -> None:
    """The §7.1 rule made checkable: these are the calls that turn a NID or a
    cipher handle into a name. Their absence would mean the agent had started
    deriving names some other way."""
    source = render_agent()
    for resolver in ("OBJ_nid2sn", "EVP_MD_get0_name", "SSL_CIPHER_get_name", "SSL_get_version"):
        assert resolver in source


def test_the_agent_has_no_path_that_reads_target_memory_as_bytes() -> None:
    """A structural check on the one thing the redaction boundary cannot
    catch by itself: `validate_raw_agent_event` rejects blob-shaped *values*,
    but the cheaper guarantee is an agent with no API call able to produce
    one.

    Two reads are permitted and neither can yield a buffer: `readUtf8String`
    on a `const char*` the library itself returned, and `readPointer` on an
    `EVP_PKEY**` out-parameter — which yields a handle that is then only ever
    passed back *into* the library, never dereferenced for content.
    """
    source = render_agent()
    for forbidden in ("readByteArray", "Memory.read", "Memory.scan", "ArrayBuffer", "hexdump"):
        assert forbidden not in source, forbidden


def test_the_agent_reports_a_symbol_it_cannot_find() -> None:
    """ "Not exported" and "never called" must not collapse into the same
    silence."""
    source = render_agent()
    assert "hook-missing" in source
    assert "findExportByName" in source


def test_rendering_a_pinned_hook_does_not_depend_on_the_whole_table() -> None:
    hook = next(hook for hook in hooks_for() if hook.symbol == "EVP_PKEY_keygen")
    source = render_agent([hook])
    assert '"symbol": "EVP_PKEY_keygen"' in source
    assert '"symbol": "SSL_do_handshake"' not in source


def test_the_message_protocol_is_stated_once() -> None:
    """The collector dispatches on these strings; the agent emits them. A
    kind in one and not the other is a message silently discarded."""
    source = render_agent()
    for kind in message_kinds():
        assert f"'{kind}'" in source or f'"{kind}"' in source


def test_a_runtime_selected_operation_reaches_the_agent_as_a_lookup_table() -> None:
    """Where an operation depends on an argument, the agent must carry the
    mapping — otherwise it falls back to the declared operation and reports
    decryption as encryption."""
    source = render_agent()
    assert "operationByArgumentValue" in source
    assert "operationArgumentIndex" in source


# -- CNG (phase F2) ----------------------------------------------------------


def test_the_windows_agent_carries_cng_and_openssl_and_the_linux_one_does_not() -> None:
    """CNG symbols do not exist on Linux and installing hooks that can never
    resolve would fill every run's coverage with "missing" entries that say
    nothing about the target. Windows gets both because both are common
    there, often in one process."""
    assert libraries_for_platform("win32") == frozenset({HookLibrary.OPENSSL, HookLibrary.CNG})
    assert libraries_for_platform("linux") == frozenset({HookLibrary.OPENSSL})
    # macOS carries CommonCrypto alongside OpenSSL: most macOS software
    # reaches for the system framework first, and plenty bundles OpenSSL too.
    assert libraries_for_platform("darwin") == frozenset(
        {HookLibrary.OPENSSL, HookLibrary.COMMONCRYPTO}
    )


def test_the_windows_agent_installs_the_whole_cng_binding_chain() -> None:
    """`BCryptEncrypt` receives a key handle and nothing else. Without every
    link of the chain the operation is still observed but can never be
    named, so a missing probe here is a silent loss of algorithm identity."""
    source = render_agent_for(libraries_for_platform("win32"))
    for probe in ("BCryptOpenAlgorithmProvider", "BCryptGenerateSymmetricKey", "BCryptCreateHash"):
        assert f'"symbol": "{probe}"' in source, probe
    assert "handleNames" in source
    assert "readUtf16String" in source


def test_probes_are_selected_alongside_their_hooks_never_independently() -> None:
    """A probe without its hooks binds names nothing reads; hooks without
    their probes report operations with no algorithm."""
    assert probes_for(frozenset({HookLibrary.OPENSSL})) == ()
    cng_probes = probes_for(frozenset({HookLibrary.CNG}))
    assert {probe.symbol for probe in cng_probes} == {
        "BCryptOpenAlgorithmProvider",
        "BCryptGenerateSymmetricKey",
        "BCryptGenerateKeyPair",
        "BCryptCreateHash",
    }


def test_every_cng_hook_reads_its_identity_from_a_handle() -> None:
    """The uniformity is the point: every CNG entry point takes the handle it
    is about to act on as argument 0, so one agent branch serves all of
    them."""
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
    """Frida 17 removed the Java bridge from its core runtime — `Java` is
    simply `undefined` in an agent, measured on Windows and Linux alike. So
    a bundle has to be compiled in, and an agent without one must say so
    rather than installing nothing quietly."""
    without = render_agent_for(frozenset({HookLibrary.JCA}))
    assert "no frida-java-bridge bundle was supplied" in without

    with_bridge = render_agent_for(
        frozenset({HookLibrary.JCA}), java_bridge_source="globalThis.Java = null;"
    )
    assert "globalThis.Java = null;" in with_bridge
    assert "no frida-java-bridge bundle was supplied" not in with_bridge


def test_the_bridge_is_initialised_inside_a_function_not_at_the_top_level() -> None:
    """Under spawn-gating the agent loads before the VM exists, and the
    bundle caches its verdict at *its own* load time. Evaluating it inline
    would permanently conclude there is no VM."""
    source = render_agent_for(frozenset({HookLibrary.JCA}), java_bridge_source="/* BRIDGE BODY */")
    body = source.index("/* BRIDGE BODY */")
    initialiser = source.index("function __initJavaBridge()")
    assert initialiser < body, "the bridge must sit inside the deferred initialiser"


def test_java_availability_is_read_defensively() -> None:
    """`Java.available` is a getter that *throws* when the runtime is not
    ready. Reading it unguarded aborted the whole agent at load, taking the
    module observer and the retry scheduler with it — and the native hooks
    had already installed, so it looked like "the Java half does nothing"
    rather than like a crash."""
    source = render_agent()
    assert "function javaIsAvailable()" in source
    assert "Java.available === true" in source


def test_the_bridge_is_polled_rather_than_tried_once() -> None:
    """The VM becomes usable *after* `libjvm` appears as a module, so
    retrying only on module-load checks one instant too early."""
    source = render_agent()
    assert "scheduleJavaInstall" in source
    assert "setInterval" in source


def test_java_instances_are_keyed_by_hash_code_not_by_reference() -> None:
    """`$h` is a JNI *local* reference and differs between the call that
    created an object and the call that later uses it, so keying on it never
    matches — measured: every `Cipher.init` reported no algorithm although
    the binding had been recorded microseconds earlier."""
    source = render_agent()
    assert "instance.hashCode()" in source


def test_a_java_hook_with_a_resolver_reads_the_instance_not_its_arguments() -> None:
    """`Cipher.init`'s argument 0 is an opmode integer and
    `Signature.initSign`'s is a key object. Both stringify into something
    that looks like an algorithm and is not one — they were reported as
    `1` and `[object Object]` before this."""
    source = render_agent()
    assert "hook.resolvers.length > 0" in source


def test_hooks_are_never_installed_inline_in_the_module_load_callback() -> None:
    """`onAdded` runs inside the dynamic loader's own notification with the
    loader lock held, and calling `Interceptor.attach` there kills the
    target — measured on Linux, where a spawn-gated Python process died
    within a second of `resume` as soon as `import hashlib` pulled in
    libcrypto. The install must be deferred off that callback.
    """
    source = render_agent()
    observer = source.index("attachModuleObserver")
    callback = source.index("onAdded", observer)
    deferred = source.index("setTimeout", callback)
    install = source.index("installAll()", callback)
    assert deferred < install, "installation must be deferred out of the loader callback"


# -- the context binding -----------------------------------------------------


def test_the_reuse_accepting_openssl_init_hooks_carry_a_context_argument() -> None:
    """`EVP_DigestInit_ex(ctx, NULL, impl)` and `HMAC_Init_ex(ctx, key, len,
    NULL, impl)` are both documented to mean "reuse the algorithm already
    bound to ctx", and OpenSSL's own re-initialisation path takes that route
    on every call after the first. Without a context argument the hook fires,
    reports the operation, and can name nothing — measured at 10,448 of
    12,407 MAC observations in one `openssl speed` run."""
    by_symbol = {hook.symbol: hook for hook in HOOKS}
    for symbol in ("EVP_DigestInit_ex", "HMAC_Init_ex"):
        assert by_symbol[symbol].context_argument_index == 0, symbol


def test_a_context_argument_is_never_also_the_algorithm_argument() -> None:
    """They are different parameters by construction: one carries the
    algorithm, the other the state it is bound to. Equal indices would mean
    binding a context to itself."""
    for hook in HOOKS:
        if hook.context_argument_index is not None:
            assert hook.context_argument_index != hook.identity.argument_index, hook.symbol


def test_only_resolver_backed_hooks_declare_a_context() -> None:
    """Recovering a bound name is only sound where the name was read from the
    library in the first place. A hook that never resolves an identity has
    nothing truthful to bind, so declaring a context on one would invent an
    algorithm rather than remember one."""
    for hook in HOOKS:
        if hook.context_argument_index is not None:
            assert hook.identity.source is IdentitySource.NID_LOOKUP, hook.symbol
            assert hook.identity.resolver_symbols, hook.symbol


def test_the_agent_binds_on_resolution_and_recovers_on_the_null_path() -> None:
    """Both directions must exist. Binding alone would never help the NULL
    call; recovering alone would never have anything to recover."""
    source = render_agent()
    assert "function withContextBinding" in source
    body = source[source.index("function withContextBinding") :]
    body = body[: body.index("\n}")]
    assert "bindHandle(key, result.algorithm)" in body
    assert "result.algorithm = handleNames[key] || null" in body


def test_the_binding_map_is_bounded_and_counts_what_it_discards() -> None:
    """An unbounded map grows inside the process under analysis — a target
    allocating a fresh HMAC_CTX per message would make the agent the leak.
    Same rule the event channel already follows: drop rather than grow, and
    count the drops."""
    source = render_agent()
    assert "HANDLE_BINDING_CAPACITY" in source
    assert "handleBindingsEvicted" in source
    assert "handle-bindings-evicted" in source


def test_every_binding_write_goes_through_the_bounded_path() -> None:
    """A direct `handleNames[...] = ...` would bypass the cap and the
    eviction counter, reintroducing the unbounded growth on whichever path
    forgot."""
    source = render_agent()
    assignments = [
        line
        for line in source.splitlines()
        if "handleNames[" in line and "=" in line and "===" not in line and "||" not in line
    ]
    assert assignments == ["    handleNames[key] = name;"], assignments
