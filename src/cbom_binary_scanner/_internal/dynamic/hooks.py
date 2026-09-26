"""The seam between the knowledge base's hook table and a live collector.

Two jobs, both of which exist so that `collectors/frida_native.py` contains
no crypto knowledge of its own:

1. **Translate.** `x1.schema.HookOperation` and `schema.Operation` are
   deliberately separate enums — the knowledge base must not import one of
   its consumers (see `HookOperation`'s docstring). `OPERATION_BY_HOOK` is
   the one explicit mapping between them, and `test_hooks.py` asserts it is
   total in both directions, so the two cannot drift apart silently.

2. **Render.** `render_agent` turns a set of `HookDef`s into the JavaScript a
   Frida script runs. The agent is *generic*: it embeds the hook table as
   data and interprets it, rather than emitting one hand-written stanza per
   hook. That is what keeps "which functions are instrumented" a property of
   the generated knowledge base (`scripts/generate_hooks.py`) instead of a
   property of a JavaScript file someone has to remember to update.

The rendered agent obeys the same rules the Python side does, because it is
the side that actually touches the target:

- It resolves an algorithm identity by *calling the library* —
  `EVP_CIPHER_get_nid` then `OBJ_nid2sn`, `SSL_CIPHER_get_name` — never by
  inferring one. An identity it cannot resolve is reported as absent.
- It sends metadata only: names, sizes, NIDs already resolved to strings. It
  has no path that reads a key, a plaintext, an IV or a buffer, and
  `redact.validate_raw_agent_event` re-checks that on arrival anyway, because
  an agent is untrusted input regardless of who wrote it.
- A hook whose symbol is not present in the target is reported as a missing
  hook, not skipped silently: a target that never loaded libssl and a target
  that loaded it and did nothing must not look the same.
"""

from __future__ import annotations

import json
from collections.abc import Sequence

from cbom_binary_scanner._internal.dynamic.schema import Operation, RuntimeKind
from cbom_binary_scanner._internal.x1.hooks_generated import (
    COMMONCRYPTO_NAME_BY_VALUE,
    HOOKS,
    IDENTITY_PROBES,
)
from cbom_binary_scanner._internal.x1.schema import (
    HookDef,
    HookLibrary,
    HookOperation,
    IdentityProbe,
    IdentitySource,
)

# The one place the knowledge base's vocabulary meets the event schema's.
# Exhaustive by test, not by convention.
OPERATION_BY_HOOK: dict[HookOperation, Operation] = {
    HookOperation.ENCRYPT: Operation.ENCRYPT,
    HookOperation.DECRYPT: Operation.DECRYPT,
    HookOperation.SIGN: Operation.SIGN,
    HookOperation.VERIFY: Operation.VERIFY,
    HookOperation.KEY_AGREEMENT: Operation.KEY_AGREEMENT,
    HookOperation.KEY_GENERATION: Operation.KEY_GENERATION,
    HookOperation.HASH: Operation.HASH,
    HookOperation.MAC: Operation.MAC,
    HookOperation.KDF: Operation.KDF,
    HookOperation.TLS_HANDSHAKE: Operation.TLS_HANDSHAKE,
    HookOperation.CERTIFICATE_KEY_LOADING: Operation.CERTIFICATE_KEY_LOADING,
}

# Which libraries the rendered agent knows how to instrument. Every library
# the knowledge base carries is currently here — a library the agent could
# not actually serve has no business being in the table at all, which is why
# the CommonCrypto entries were removed rather than left refused.
#
# The refusal path below still matters: it is what a *future* library gets
# before its agent branch exists, so one can never be added to the table and
# silently attach while observing nothing.
SUPPORTED_LIBRARIES: frozenset[HookLibrary] = frozenset(
    {HookLibrary.OPENSSL, HookLibrary.CNG, HookLibrary.JCA, HookLibrary.COMMONCRYPTO}
)

# Which libraries are worth instrumenting on a given host. Selected rather
# than always rendered: CNG symbols do not exist on Linux and OpenSSL's
# frequently do not on Windows, and installing a hook that can never resolve
# would fill every run's coverage record with "missing" entries that mean
# nothing. What is *absent from the host* and what is *absent from the
# target* are different findings, and this is where the first is decided.
_LIBRARIES_BY_PLATFORM: dict[str, frozenset[HookLibrary]] = {
    "win32": frozenset({HookLibrary.OPENSSL, HookLibrary.CNG}),
    "darwin": frozenset({HookLibrary.OPENSSL, HookLibrary.COMMONCRYPTO}),
}
_DEFAULT_LIBRARIES: frozenset[HookLibrary] = frozenset({HookLibrary.OPENSSL})


def libraries_for_platform(platform: str) -> frozenset[HookLibrary]:
    """The libraries to instrument on `platform` (a `sys.platform` value).

    Windows gets OpenSSL *and* CNG because both are common there, often in
    the same process — a .NET application calling into a bundled native TLS
    stack is the ordinary case, not the exotic one.
    """
    return _LIBRARIES_BY_PLATFORM.get(platform, _DEFAULT_LIBRARIES)


def libraries_for(runtime: RuntimeKind, platform: str) -> frozenset[HookLibrary]:
    """What to instrument, given both what the target *is* and where it runs.

    The runtime decides first: an Android or JVM target is reached through
    the Java bridge, and its native libraries are the platform's business
    only secondarily. Android keeps OpenSSL alongside JCA deliberately —
    Conscrypt is a JCA provider implemented over BoringSSL, so one app
    produces findings at both levels and dropping either would report half
    of what happened.
    """
    if runtime in (RuntimeKind.ANDROID, RuntimeKind.JVM):
        return frozenset({HookLibrary.JCA, HookLibrary.OPENSSL})
    return libraries_for_platform(platform)


class UnsupportedHookLibrary(Exception):
    """Raised by `render_agent` for a library this agent cannot instrument
    yet. Its own exception type so the collector can turn it into a coverage
    record naming the library, rather than a generic attach failure that
    would read as "the target was uncooperative"."""


def hooks_for(libraries: frozenset[HookLibrary] | None = None) -> tuple[HookDef, ...]:
    """The hooks to install, in table order so two runs of the same target
    install the same probes in the same sequence."""
    selected = SUPPORTED_LIBRARIES if libraries is None else libraries
    unsupported = selected - SUPPORTED_LIBRARIES
    if unsupported:
        names = ", ".join(sorted(library.value for library in unsupported))
        msg = f"the Frida agent cannot instrument {names} yet"
        raise UnsupportedHookLibrary(msg)
    return tuple(hook for hook in HOOKS if hook.library in selected)


def probes_for(libraries: frozenset[HookLibrary] | None = None) -> tuple[IdentityProbe, ...]:
    """The identity probes matching a hook selection. Probes are chosen by
    library alongside their hooks, never independently: a probe without its
    hooks binds names nothing will ever read, and hooks without their probes
    report operations with no algorithm."""
    selected = SUPPORTED_LIBRARIES if libraries is None else libraries
    return tuple(probe for probe in IDENTITY_PROBES if probe.library in selected)


def _probe_payload(probe: IdentityProbe) -> dict[str, object]:
    return {
        "symbol": probe.symbol,
        "owner": probe.owner,
        "library": probe.library.value,
        "source": probe.source.value,
        "argumentIndex": probe.argument_index,
        "handleArgumentIndex": probe.handle_argument_index,
        "binds": probe.binds,
    }


def _hook_payload(hook: HookDef) -> dict[str, object]:
    """One hook as the agent sees it. Plain JSON — the agent is a different
    language and cannot be handed a dataclass, but the *shape* is still fixed
    here rather than assembled ad hoc in JavaScript."""
    return {
        "symbol": hook.symbol,
        "owner": hook.owner,
        "library": hook.library.value,
        "operation": OPERATION_BY_HOOK[hook.operation].value,
        "identity": hook.identity.source.value,
        "argumentIndex": hook.identity.argument_index,
        "resolvers": list(hook.identity.resolver_symbols),
        "algorithmFromSymbol": hook.algorithm_from_symbol,
        "enumTable": hook.enum_table,
        "contextArgumentIndex": hook.context_argument_index,
        "operationArgumentIndex": hook.operation_argument_index,
        "operationByArgumentValue": {
            str(value): OPERATION_BY_HOOK[operation].value
            for value, operation in hook.operation_by_argument_value
        },
        "deprecated": hook.deprecated_upstream,
    }


# The agent. Written against Frida's own API only — no npm modules, nothing
# fetched — so what runs in the target is exactly what is in this file plus
# the table above.
#
# Everything is wrapped so that a failure to install one hook cannot prevent
# the rest from installing: a target may export `EVP_EncryptInit_ex` and not
# `SSL_do_handshake`, and losing every probe because one was absent would
# turn a partial observation into no observation at all.
_AGENT_TEMPLATE = """
'use strict';

const HOOKS = __HOOKS__;
const PROBES = __PROBES__;

// CommonCrypto's own enumerations, generated from its headers. A hook's
// `enumTable` says which one its argument belongs to — the same name means
// different numbers in different tables (SHA-224 is 5 in the HMAC
// enumeration and 2 in the PRF one), so picking the wrong table would
// report a confidently wrong algorithm rather than none.
const CC_ENUMS = __CC_ENUMS__;

// Handle -> algorithm name, the binding CNG makes necessary. `BCryptEncrypt`
// receives a key handle and nothing else; the name was a string two calls
// back, at `BCryptOpenAlgorithmProvider`, and was carried onto the key
// handle by `BCryptGenerateSymmetricKey` in between. Each probe records one
// link of that chain. The map holds short algorithm names, never anything
// derived from key material.
// Handle -> algorithm name. Bounded, for the same reason
// `BoundedEventChannel` is: a long run against a target that allocates a
// fresh HMAC_CTX per message would otherwise grow this map without limit
// inside the process being analysed. Evictions are counted and reported
// rather than silently losing a binding — an evicted binding shows up as an
// operation with no algorithm, and the coverage record says why.
const HANDLE_BINDING_CAPACITY = 4096;
const handleNames = {};
const handleOrder = [];
let handleBindingsEvicted = 0;

function bindHandle(key, name) {
    if (key === null || name === null || name === undefined) {
        return;
    }
    if (handleNames[key] === undefined) {
        handleOrder.push(key);
        if (handleOrder.length > HANDLE_BINDING_CAPACITY) {
            delete handleNames[handleOrder.shift()];
            handleBindingsEvicted++;
            // Every 256th, not every one: the fact and the order of
            // magnitude are the coverage signal, and a message per eviction
            // would itself become the load it is reporting.
            if (handleBindingsEvicted % 256 === 1) {
                send({ kind: 'handle-bindings-evicted', count: handleBindingsEvicted });
            }
        }
    }
    handleNames[key] = name;
}

// Symbol resolution, and the one piece of this agent that had to be learned
// by running it rather than reading the docs.
//
// Two facts, both measured against frida 17.18 on Linux with a CPython
// target, and both of which silently produce *zero hooks* if ignored:
//
//  1. `Module.findExportByName` was removed in Frida 17 — it is `undefined`,
//     so the classic `Module.findExportByName(null, name)` throws rather
//     than returning null. The 16.x form is still tried, so one agent works
//     on both.
//  2. `Module.findGlobalExportByName` searches the *global* symbol scope,
//     and libssl is frequently `dlopen`ed without `RTLD_GLOBAL` (CPython's
//     `_ssl` extension does exactly this). Its exports are therefore real,
//     loaded and invisible to a global lookup. Resolution has to walk the
//     module list and ask each module directly.
function resolveExport(name) {
    if (typeof Module.findGlobalExportByName === 'function') {
        const found = Module.findGlobalExportByName(name);
        if (found !== null) {
            return found;
        }
    } else if (typeof Module.findExportByName === 'function') {
        const legacy = Module.findExportByName(null, name);
        if (legacy !== null) {
            return legacy;
        }
    }
    const modules = Process.enumerateModules();
    for (let i = 0; i < modules.length; i++) {
        const module = modules[i];
        let address = null;
        if (typeof module.findExportByName === 'function') {
            address = module.findExportByName(name);
        } else if (typeof Module.findExportByName === 'function') {
            address = Module.findExportByName(module.name, name);
        }
        if (address !== null) {
            return address;
        }
    }
    return null;
}

// Resolver cache: `NativeFunction` construction is not free, and these are
// called on every hooked invocation.
const resolvers = {};

function resolver(name, returnType, argumentTypes) {
    if (resolvers[name] === undefined) {
        const address = resolveExport(name);
        resolvers[name] = address === null
            ? null
            : new NativeFunction(address, returnType, argumentTypes);
    }
    return resolvers[name];
}

function readCString(pointerValue) {
    if (pointerValue === null || pointerValue.isNull()) {
        return null;
    }
    try {
        return pointerValue.readUtf8String();
    } catch (error) {
        // An unreadable pointer is a fact about the target, not a reason to
        // report a guess.
        return null;
    }
}

function nidToName(nid) {
    const objNid2sn = resolver('OBJ_nid2sn', 'pointer', ['int']);
    if (objNid2sn === null || nid === 0) {
        return null;
    }
    return readCString(objNid2sn(nid));
}

function emptyIdentity() {
    return { algorithm: null, keySizeBits: null, curve: null };
}

function readWideString(pointerValue) {
    if (pointerValue === null || pointerValue.isNull()) {
        return null;
    }
    try {
        return pointerValue.readUtf16String();
    } catch (error) {
        return null;
    }
}

function handleKey(pointerValue) {
    return pointerValue === null || pointerValue.isNull() ? null : pointerValue.toString();
}

const installedProbes = {};

// A probe reports nothing. It reads a name — either from a string argument
// or from a handle already bound — and attaches it to the handle the call is
// about to issue through its out-parameter.
function installProbe(probe) {
    if (probe.library === 'jca') {
        return;  // installed through the Java bridge, not by symbol lookup
    }
    if (installedProbes[probe.symbol] === true) {
        return;
    }
    const address = resolveExport(probe.symbol);
    if (address === null) {
        if (reportedMissing[probe.symbol] !== true) {
            reportedMissing[probe.symbol] = true;
            send({ kind: 'probe-missing', symbol: probe.symbol });
        }
        return;
    }
    installedProbes[probe.symbol] = true;
    Interceptor.attach(address, {
        onEnter(args) {
            this.name = probe.source === 'argument-string'
                ? readWideString(args[probe.argumentIndex])
                : handleNames[handleKey(args[probe.argumentIndex])] || null;
            this.out = args[probe.handleArgumentIndex];
        },
        onLeave(retval) {
            if (this.name === null || this.out === null || this.out === undefined) {
                return;
            }
            try {
                bindHandle(handleKey(this.out.readPointer()), this.name);
            } catch (error) {
                // An out-parameter the call never wrote to. Nothing to bind,
                // and nothing worth reporting on its own: the operation hook
                // will say it could not resolve an identity if it matters.
            }
        },
    });
    send({ kind: 'probe-installed', symbol: probe.symbol });
}

// Reads the EVP_PKEY out of an EVP_PKEY_CTX. The two types are not
// interchangeable: passing a CTX where a PKEY is expected dereferences a
// wild pointer, which faults rather than returning something wrong.
function pkeyFromContext(contextPointer) {
    const getPkey = resolver('EVP_PKEY_CTX_get0_pkey', 'pointer', ['pointer']);
    if (getPkey === null || contextPointer === null || contextPointer.isNull()) {
        return null;
    }
    const pkey = getPkey(contextPointer);
    return pkey === null || pkey.isNull() ? null : pkey;
}

// Everything an EVP_PKEY can tell us about itself, by asking it.
function describePkey(pkey, result) {
    if (pkey === null || pkey.isNull()) {
        return result;
    }
    const baseId = resolver('EVP_PKEY_get_base_id', 'int', ['pointer']);
    if (baseId !== null) {
        result.algorithm = nidToName(baseId(pkey));
    }
    const bits = resolver('EVP_PKEY_get_bits', 'int', ['pointer']);
    if (bits !== null) {
        const size = bits(pkey);
        result.keySizeBits = size > 0 ? size : null;
    }
    return result;
}

// Identity resolution. Every branch either asks the library or returns null;
// there is deliberately no branch that derives a name from context.
function resolveIdentity(hook, args) {
    const result = emptyIdentity();
    const index = hook.argumentIndex;

    if (hook.identity === 'symbol-name') {
        result.algorithm = hook.algorithmFromSymbol;
        return result;
    }

    if (hook.identity === 'curve-nid-argument') {
        result.curve = nidToName(args[index].toInt32());
        return result;
    }

    if (hook.identity === 'pkey-context-argument') {
        return describePkey(pkeyFromContext(args[index]), result);
    }

    if (hook.identity === 'pkey-out-parameter') {
        // Resolved in `onLeave` — the key does not exist yet.
        return result;
    }

    if (hook.identity === 'enum-argument') {
        const table = CC_ENUMS[hook.enumTable];
        if (table === undefined) {
            return result;
        }
        // An unlisted value reports no algorithm: a number the library's
        // own header does not name is not something to guess at.
        const named = table[String(args[index].toInt32())];
        result.algorithm = named === undefined ? null : named;
        return result;
    }

    if (hook.identity === 'handle-lookup') {
        // Null when nothing bound this handle — a provider opened before the
        // agent attached, most often. Reported as no algorithm rather than
        // as a guess; the operation itself is still a real observation.
        result.algorithm = handleNames[handleKey(args[index])] || null;
        return result;
    }

    if (hook.identity === 'nid-lookup') {
        const handle = args[index];
        if (handle === null || handle.isNull()) {
            // The documented "reuse what is already bound to this context"
            // call: EVP_DigestInit_ex(ctx, NULL, ...) and HMAC_Init_ex(ctx,
            // key, len, NULL, ...) both mean it, and OpenSSL's own re-init
            // path takes it on every call after the first. The name was read
            // from the library on the naming call and bound then, so
            // recovering it here is still the library's own answer.
            return withContextBinding(hook, args, result);
        }
        for (let i = 0; i < hook.resolvers.length; i++) {
            const name = hook.resolvers[i];
            if (name === 'OBJ_nid2sn') {
                continue;
            }
            if (name === 'EVP_MD_get0_name') {
                const fn = resolver(name, 'pointer', ['pointer']);
                if (fn !== null) {
                    result.algorithm = readCString(fn(handle));
                }
                continue;
            }
            if (name === 'EVP_PKEY_get_bits') {
                const fn = resolver(name, 'int', ['pointer']);
                if (fn !== null) {
                    const bits = fn(handle);
                    result.keySizeBits = bits > 0 ? bits : null;
                }
                continue;
            }
            // Everything else in this position returns a NID.
            const fn = resolver(name, 'int', ['pointer']);
            if (fn !== null && result.algorithm === null) {
                result.algorithm = nidToName(fn(handle));
            }
        }
        return withContextBinding(hook, args, result);
    }

    return result;
}

// Binds a resolved algorithm name to the call's long-lived context, or
// recovers it from an earlier binding when this call resolved nothing.
// A hook with no `contextArgumentIndex` is unaffected.
function withContextBinding(hook, args, result) {
    if (hook.contextArgumentIndex === null || hook.contextArgumentIndex === undefined) {
        return result;
    }
    const key = handleKey(args[hook.contextArgumentIndex]);
    if (key === null) {
        return result;
    }
    if (result.algorithm !== null && result.algorithm !== undefined) {
        bindHandle(key, result.algorithm);
    } else {
        // Null when nothing ever bound this context — the naming call
        // happened before the agent attached, or its binding was evicted.
        // Still reported as no algorithm rather than as a guess.
        result.algorithm = handleNames[key] || null;
    }
    return result;
}

// TLS negotiation. The whole reason this collector can report a cipher suite
// the eCapture keylog path cannot: both values are read back off the SSL
// object after the handshake returns, by asking OpenSSL for them.
function resolveTls(sslPointer) {
    const negotiated = { tlsVersion: null, cipherSuite: null };
    if (sslPointer === null || sslPointer.isNull()) {
        return negotiated;
    }
    const getVersion = resolver('SSL_get_version', 'pointer', ['pointer']);
    if (getVersion !== null) {
        negotiated.tlsVersion = readCString(getVersion(sslPointer));
    }
    const getCipher = resolver('SSL_get_current_cipher', 'pointer', ['pointer']);
    const cipherName = resolver('SSL_CIPHER_get_name', 'pointer', ['pointer']);
    if (getCipher !== null && cipherName !== null) {
        const cipher = getCipher(sslPointer);
        if (cipher !== null && !cipher.isNull()) {
            negotiated.cipherSuite = readCString(cipherName(cipher));
        }
    }
    return negotiated;
}

function operationFor(hook, args) {
    if (hook.operationArgumentIndex === null) {
        return hook.operation;
    }
    const observed = args[hook.operationArgumentIndex].toInt32();
    const mapped = hook.operationByArgumentValue[String(observed)];
    return mapped === undefined ? hook.operation : mapped;
}

const installed = {};
const reportedMissing = {};

function install(hook) {
    if (hook.library === 'jca') {
        return;  // installed through the Java bridge, not by symbol lookup
    }
    if (installed[hook.symbol] === true) {
        return;
    }
    const address = resolveExport(hook.symbol);
    if (address === null) {
        // Reported, not skipped: "this target does not export the symbol" and
        // "this target never called it" are different findings.
        //
        // Reported *once*, though. Installation is retried on every module
        // load — that is how a library dlopened after attach still gets
        // hooked — and without this guard a target that loads eighty
        // modules reports every unresolved symbol eighty times. Measured on
        // a PowerShell target: `hooks_missing` came back with 85 copies of
        // one symbol, which is not a coverage record anyone can read.
        if (reportedMissing[hook.symbol] !== true) {
            reportedMissing[hook.symbol] = true;
            send({ kind: 'hook-missing', symbol: hook.symbol });
        }
        return;
    }
    installed[hook.symbol] = true;

    const module = Process.findModuleByAddress(address);
    const location = {
        function: hook.symbol,
        module_path: module === null ? null : module.path,
    };

    Interceptor.attach(address, {
        onEnter(args) {
            // A resolver that faults must not take the observation with it.
            // Before this was guarded, one mistyped argument produced *two*
            // errors per call — the fault here, and then `onLeave` reading
            // `this.identity` of undefined — and the run reported neither
            // the operation nor the fault as anything but a rejected
            // message. The operation is still worth reporting without an
            // algorithm; silence is not.
            try {
                this.identity = resolveIdentity(hook, args);
            } catch (error) {
                this.identity = emptyIdentity();
                send({ kind: 'identity-failed', symbol: hook.symbol, reason: String(error) });
            }
            this.operation = operationFor(hook, args);
            this.ssl = hook.identity === 'return-string' ? args[0] : null;
            this.pkeyOut = hook.identity === 'pkey-out-parameter' ? args[hook.argumentIndex] : null;
        },
        onLeave(retval) {
            const parameters = {};
            if (this.identity === undefined) {
                this.identity = emptyIdentity();
            }
            if (this.pkeyOut !== null && this.pkeyOut !== undefined) {
                try {
                    describePkey(this.pkeyOut.readPointer(), this.identity);
                } catch (error) {
                    send({ kind: 'identity-failed', symbol: hook.symbol, reason: String(error) });
                }
            }
            if (this.identity.keySizeBits !== null) {
                parameters.key_size_bits = this.identity.keySizeBits;
            }
            if (this.identity.curve !== null) {
                parameters.curve = this.identity.curve;
            }
            if (this.ssl !== null) {
                const negotiated = resolveTls(this.ssl);
                if (negotiated.tlsVersion !== null) {
                    parameters.tls_version = negotiated.tlsVersion;
                }
                if (negotiated.cipherSuite !== null) {
                    parameters.cipher_suite = negotiated.cipherSuite;
                }
            }
            send({
                kind: 'observation',
                operation: this.operation,
                algorithm: this.identity.algorithm,
                parameters: parameters,
                location: location,
                deprecated: hook.deprecated,
            });
        },
    });
    send({ kind: 'hook-installed', symbol: hook.symbol });
}

function installAll() {
    HOOKS.forEach(function (hook) {
        try {
            install(hook);
        } catch (error) {
            // One hook failing to install must not cost the run the others.
            send({ kind: 'hook-failed', symbol: hook.symbol, reason: String(error) });
        }
    });
}

// --- Java bridge (JCA: Android's ART, and HotSpot where symbols allow) ---
//
// A different mechanism from everything above: there is no export to find,
// so `Interceptor.attach` does not apply. `Java.perform` runs a callback on
// a thread attached to the VM, and a method is replaced by assigning to its
// `.implementation`, which must call through to the original or the app
// breaks.
//
// `Java.available` being false is a *reported* condition, not a silent skip:
// a target with no VM and a target whose VM could not be reached must not
// look the same, and neither may look like an app that performed no crypto.
const javaInstanceNames = {};

function javaOwnerOf(hook) {
    return hook.owner;
}

// A stable key for a Java object. `String(obj)` is not one: every wrapper
// stringifies to "[object Object]", so one engine instance's algorithm
// would be read back for all of them. frida-java-bridge exposes the
// underlying JNI handle as `$h`, which is distinct per instance.
//
// Measured: without this, `Signature.initSign` reported its algorithm as
// the literal string "[object Object]" — a value that passed every
// validation this project has, because it is a short, safe-looking string.
function javaKey(instance) {
    if (instance === null || instance === undefined) {
        return null;
    }
    // `hashCode()`, not `$h`: the latter is a JNI *local* reference, which
    // differs between the call that created the object and the call that
    // later uses it, so keying on it silently never matches. Measured —
    // every `Cipher.init` reported no algorithm even though the binding had
    // been recorded microseconds earlier.
    try {
        return 'h' + instance.hashCode();
    } catch (error) {
        // Not a Java wrapper, or a class that refuses hashCode.
    }
    try {
        if (instance.$h !== undefined && instance.$h !== null) {
            return 'r' + instance.$h;
        }
    } catch (error) {
        // fall through
    }
    return null;
}

function installJavaHook(hook) {
    const clazz = Java.use(javaOwnerOf(hook));
    const method = clazz[hook.symbol];
    if (method === undefined || method === null) {
        send({ kind: 'hook-missing', symbol: hook.owner + '.' + hook.symbol });
        return;
    }
    method.overloads.forEach(function (overload) {
        overload.implementation = function () {
            const args = arguments;
            let algorithm = null;
            if (hook.resolvers.length > 0) {
                // The hook names a resolver, so the algorithm came from a
                // `getInstance` probe and lives on the instance. Its own
                // arguments are *not* the name: `Cipher.init`'s argument 0
                // is an opmode integer and `Signature.initSign`'s is a key
                // object, both of which stringify into something that looks
                // like an algorithm and is not one.
                algorithm = javaInstanceNames[javaKey(this)] || null;
            } else if (hook.identity === 'argument-string' && args.length > hook.argumentIndex) {
                const value = args[hook.argumentIndex];
                algorithm = value === null || value === undefined ? null : String(value);
            }
            let operation = hook.operation;
            if (hook.operationArgumentIndex !== null && args.length > hook.operationArgumentIndex) {
                const selector = args[hook.operationArgumentIndex];
                const mapped = hook.operationByArgumentValue[String(selector)];
                if (mapped !== undefined) {
                    operation = mapped;
                }
            }
            send({
                kind: 'observation',
                operation: operation,
                algorithm: algorithm,
                parameters: {},
                location: { function: hook.owner + '.' + hook.symbol, module_path: null },
                deprecated: hook.deprecated,
            });
            return overload.apply(this, args);
        };
    });
    send({ kind: 'hook-installed', symbol: hook.owner + '.' + hook.symbol });
}

function installJavaProbe(probe) {
    const clazz = Java.use(probe.owner);
    const method = clazz[probe.symbol];
    if (method === undefined || method === null) {
        send({ kind: 'probe-missing', symbol: probe.owner + '.' + probe.symbol });
        return;
    }
    method.overloads.forEach(function (overload) {
        overload.implementation = function () {
            const args = arguments;
            const instance = overload.apply(this, args);
            if (args.length > probe.argumentIndex) {
                const name = args[probe.argumentIndex];
                if (name !== null && name !== undefined) {
                    // Binds the algorithm string to the returned engine
                    // object — the JCA analogue of CNG's handle map, and
                    // what recovers a name that was decrypted or assembled
                    // moments earlier (dynamic-exclusive capability 4).
                    const bound = javaKey(instance);
                    if (bound !== null) {
                        javaInstanceNames[bound] = String(name);
                    }
                }
            }
            return instance;
        };
    });
    send({ kind: 'probe-installed', symbol: probe.owner + '.' + probe.symbol });
}

let javaInstalled = false;
let javaUnavailableReported = false;
let javaBridgeInitialised = false;

// The bridge, deferred — and this is the second thing spawn-gating broke
// that only running it showed.
//
// Frida 17 removed the Java bridge from its core runtime, so `Java` must be
// compiled in from the `frida-java-bridge` package. That bundle decides
// whether a VM is present *once, at its own load time*, and caches the
// answer. Under gating the agent loads before `libjvm` is mapped, so a
// bridge evaluated at the top of this script would permanently conclude
// there is no VM — measured on Linux/JDK 17, where attaching to an already
// running JVM works perfectly and the gated run reported nothing at all.
//
// Wrapping it in a function and calling that only once a JVM module has
// appeared is what makes gating and the Java bridge coexist. The bundle's
// top-level `var`s simply become function-locals; its one global effect,
// `globalThis.Java = ...`, still lands.
function __initJavaBridge() {
__JAVA_BRIDGE__
}

// Is a Java runtime actually mapped yet? Asked before initialising the
// bridge, because the bridge caches its verdict: initialising it while the
// target is still gated — before `libjvm` exists — permanently poisons it,
// which is precisely what happened on the first attempt here.
function javaRuntimePresent() {
    const modules = Process.enumerateModules();
    for (let i = 0; i < modules.length; i++) {
        if (/libjvm|jvm[.]dll|libart|libdvm/i.test(modules[i].name)) {
            return true;
        }
    }
    return false;
}

// `Java.available` is a *getter* that probes the runtime, and it throws
// rather than returning false when the VM is not ready — which aborted the
// whole agent at load time, taking the module observer and the poll
// scheduler with it. The native hooks had already installed by then, so the
// failure looked like "the Java half does nothing" rather than like a
// crash: hooks were reported, no Java message ever arrived, and nothing
// retried. Every read of it goes through here.
function javaIsAvailable() {
    try {
        return typeof Java !== 'undefined' && Java.available === true;
    } catch (error) {
        return false;
    }
}

function ensureJavaBridge() {
    if (javaBridgeInitialised || typeof Java !== 'undefined') {
        return;
    }
    javaBridgeInitialised = true;
    try {
        __initJavaBridge();
    } catch (error) {
        send({ kind: 'java-unavailable', reason: 'bridge failed to initialise: ' + error });
    }
}

// Retried on every module load, and that is not an optimisation — it is
// what makes the Java bridge work at all under spawn-gating.
//
// Measured against a real JDK 17 target: the agent loads while the process
// is still held at its entry point, so `libjvm` has not been mapped yet and
// `Java.available` is false. Reporting that once and giving up would mean
// gating — the thing that made every *native* observation complete — turned
// the managed half off entirely. The two features each worked and the
// combination did not, which only running them together showed.
function installJava() {
    if (javaInstalled) {
        return;
    }
    const javaHooks = HOOKS.filter(function (h) { return h.library === 'jca'; });
    const javaProbes = PROBES.filter(function (p) { return p.library === 'jca'; });
    if (javaHooks.length === 0 && javaProbes.length === 0) {
        return;
    }
    ensureJavaBridge();
    if (!javaIsAvailable()) {
        // Deliberately silent here. Under gating the VM does not exist yet,
        // and saying "no VM" at this point would describe the gate rather
        // than the target. `scheduleJavaInstall` reports it if a VM never
        // turns up.
        return;
    }
    javaInstalled = true;
    Java.perform(function () {
        javaProbes.forEach(function (probe) {
            try {
                installJavaProbe(probe);
            } catch (error) {
                send({ kind: 'probe-failed', symbol: probe.symbol, reason: String(error) });
            }
        });
        javaHooks.forEach(function (hook) {
            try {
                installJavaHook(hook);
            } catch (error) {
                send({ kind: 'hook-failed', symbol: hook.symbol, reason: String(error) });
            }
        });
        send({ kind: 'java-ready', hooks: javaHooks.length });
    });
}

function installAllProbes() {
    PROBES.forEach(function (probe) {
        try {
            installProbe(probe);
        } catch (error) {
            send({ kind: 'probe-failed', symbol: probe.symbol, reason: String(error) });
        }
    });
}

// The Java bridge, polled rather than tried once — the third thing gating
// changed, and again only visible by running it.
//
// The bridge is initialised at load and tolerates there being no VM yet:
// its `available` flips to true once the runtime comes up. But that moment
// is *after* `libjvm` appears as a module, so retrying only on module-load
// checks one instant too early and never looks again. Measured on
// Linux/JDK 17: `libjvm.so` arrives, `Java.available` is still false, and a
// poll half a second later returns true.
const JAVA_POLL_INTERVAL_MS = 500;
const JAVA_POLL_ATTEMPTS = 20;  // ten seconds, then report honestly

function scheduleJavaInstall() {
    const javaHooks = HOOKS.filter(function (h) { return h.library === 'jca'; });
    if (javaHooks.length === 0) {
        return;
    }
    let attempts = 0;
    const timer = setInterval(function () {
        attempts += 1;
        try {
            installJava();
        } catch (error) {
            // Kept inside the timer: one bad attempt must not stop the
            // remaining ones, and the VM may simply not be ready yet.
        }
        if (javaInstalled || attempts >= JAVA_POLL_ATTEMPTS) {
            clearInterval(timer);
            if (!javaInstalled && !javaUnavailableReported) {
                javaUnavailableReported = true;
                send({
                    kind: 'java-unavailable',
                    reason: javaRuntimePresent()
                        ? 'a Java runtime is loaded but the bridge could not enter it'
                        : 'no Java runtime appeared in this process',
                });
            }
        }
    }, JAVA_POLL_INTERVAL_MS);
}

// Probes before hooks, deliberately: a hook that fires before its probe is
// installed reports an operation it cannot name.
installAllProbes();
installAll();
try {
    installJava();
} catch (error) {
    send({ kind: 'java-unavailable', reason: 'bridge threw during install: ' + error });
}
scheduleJavaInstall();

// A target that loads its crypto library *after* attach is the common case,
// not the exotic one: CPython imports `ssl` lazily, a plugin host may dlopen
// libssl minutes in, and a spawn-gated target has loaded almost nothing at
// all when the agent arrives. Installation is therefore retried, from two
// places that cover different cases.
//
// **Never inline in the loader callback.** `onAdded` runs inside the
// dynamic loader's own notification with the loader lock held, and
// installing hooks there kills the target — measured on Linux, where a
// spawn-gated Python process died within a second of `resume` as soon as
// `import hashlib` pulled in libcrypto. The work is deferred to the next
// tick so it runs clear of that callback.
if (typeof Process.attachModuleObserver === 'function') {
    Process.attachModuleObserver({
        onAdded: function (module) {
            setTimeout(function () {
                try {
                    installAllProbes();
                    installAll();
                    // The JVM is itself a module that arrives after the gate
                    // is lifted; this is where the Java bridge lands.
                    installJava();
                } catch (error) {
                    send({ kind: 'hook-failed', symbol: module.name, reason: String(error) });
                }
            }, 0);
        },
    });
}

send({ kind: 'agent-ready', hooks: HOOKS.length });
"""


def _render_cc_enums() -> str:
    """CommonCrypto's enumerations as the agent sees them: table name ->
    stringified value -> algorithm name. Stringified because a JavaScript
    object's keys are strings, and an integer lookup would silently miss."""
    return json.dumps(
        {
            table: {str(value): name for value, name in members.items()}
            for table, members in COMMONCRYPTO_NAME_BY_VALUE.items()
        },
        indent=4,
        sort_keys=True,
    )


def render_agent(
    hooks: Sequence[HookDef] | None = None,
    probes: Sequence[IdentityProbe] | None = None,
    *,
    java_bridge_source: str | None = None,
) -> str:
    """The JavaScript a Frida script runs, with the hook and probe tables
    embedded.

    Both default to every supported library's. Passing explicit sequences is
    how a test pins the agent to one hook without also pinning it to whatever
    the knowledge base happens to contain today.
    """
    selected_hooks = hooks_for() if hooks is None else tuple(hooks)
    selected_probes = probes_for() if probes is None else tuple(probes)
    bridge = _NO_JAVA_BRIDGE if java_bridge_source is None else java_bridge_source
    return (
        _AGENT_TEMPLATE.replace("__JAVA_BRIDGE__", bridge)
        .replace("__CC_ENUMS__", _render_cc_enums())
        .replace(
            "__HOOKS__",
            json.dumps([_hook_payload(hook) for hook in selected_hooks], indent=4, sort_keys=True),
        )
        .replace(
            "__PROBES__",
            json.dumps(
                [_probe_payload(probe) for probe in selected_probes], indent=4, sort_keys=True
            ),
        )
    )


# What the agent does when JCA hooks are selected but no bridge was
# supplied. Reporting it is the whole point: frida 17 has no Java support of
# its own, so silently installing nothing would make a JVM target look like
# an app that performs no crypto.
_NO_JAVA_BRIDGE = (
    "    send({ kind: 'java-unavailable',"
    " reason: 'no frida-java-bridge bundle was supplied to this agent' });"
)


def render_agent_for(
    libraries: frozenset[HookLibrary], java_bridge_source: str | None = None
) -> str:
    """`render_agent` for one library selection — what the collector calls
    once the host is known, so hooks and probes are always chosen together.

    `java_bridge_source` is a compiled `frida-java-bridge` bundle. It is a
    parameter rather than something this package vendors because frida 17
    dropped the bridge from its core runtime, making it an *operator-supplied
    component* in exactly the way the `ecapture` binary already is — see
    `HostCapabilities.frida_java_bridge`.
    """
    return render_agent(
        hooks_for(libraries), probes_for(libraries), java_bridge_source=java_bridge_source
    )


def message_kinds() -> frozenset[str]:
    """Every `kind` the agent can send. Named here so the collector's
    dispatch and this module cannot disagree about the protocol between
    them."""
    return frozenset(
        {
            "observation",
            "hook-installed",
            "hook-missing",
            "hook-failed",
            "identity-failed",
            "java-unavailable",
            "java-ready",
            "probe-installed",
            "probe-missing",
            "probe-failed",
            "handle-bindings-evicted",
            "agent-ready",
        }
    )


def is_supported(library: HookLibrary) -> bool:
    return library in SUPPORTED_LIBRARIES


def identity_sources_handled() -> frozenset[IdentitySource]:
    """What the rendered agent actually implements.

    Stated as data, and asserted against the table by `test_hooks.py`: a hook
    whose identity source has no branch here would install, fire, and report
    no algorithm — the silent-partial-coverage failure this project spends
    most of its design avoiding. Keeping the two in step is what stops a hook
    being added to the knowledge base that the agent cannot actually name.
    """
    return frozenset(
        {
            IdentitySource.NID_LOOKUP,
            IdentitySource.CURVE_NID_ARGUMENT,
            IdentitySource.SYMBOL_NAME,
            IdentitySource.RETURN_STRING,
            IdentitySource.PKEY_CONTEXT_ARGUMENT,
            IdentitySource.PKEY_OUT_PARAMETER,
            IdentitySource.HANDLE_LOOKUP,
            IdentitySource.ENUM_ARGUMENT,
            IdentitySource.ARGUMENT_STRING,
            IdentitySource.UNRESOLVED,
        }
    )
