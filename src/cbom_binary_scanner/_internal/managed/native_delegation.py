"""Phase 5 Step 4 — the native-delegation detector.

A JVM `native`-declared method has no bytecode body at all — its
implementation lives in a shared library loaded at runtime, almost always
via a `System.loadLibrary("name")` (or, less commonly, `System.load(path)`)
call in the same class's static initializer. Neither `resolver.py` nor
`reflection.py` can see into that library; this module's only job is to
detect the co-occurrence and hand back a structured reference —
`_internal/pipeline.py` (Step 6) uses it to find the matching `.so`/`.dll`/
`.dylib` already extracted into the same containment unit and route it
through the native pipeline (`_analyze_native_bytes`) if it hasn't been
scanned already. This module never analyzes native bytes itself.

**Scope, stated honestly**: only the same-class case is detected (a
`native` method and a `System.loadLibrary`/`System.load` call declared in
the *same* class) — matching the real, dominant convention (the loading
call typically sits in that class's own `static { }` block, exactly as in
this project's `CryptoUsage.java` fixture). A native method whose owning
library is loaded from a *different* class (a shared central loader class)
is a real but distinct pattern this module does not detect; that is a
known gap for a later refinement, not a silent claim of completeness.
"""

from __future__ import annotations

from dataclasses import dataclass

from cbom_binary_scanner._internal.managed.classfile import InsnKind, ParsedClass, ParsedMethod
from cbom_binary_scanner._internal.managed.flow import (
    descriptor_params,
    find_argument_candidates,
    make_chain_resolver,
    simulate,
)

_LOAD_METHODS = frozenset(
    {
        ("java/lang/System", "loadLibrary"),
        ("java/lang/System", "load"),
    }
)


def _native_method_names(parsed_class: ParsedClass) -> tuple[str, ...]:
    return tuple(m.name for m in parsed_class.methods if m.is_native)


def _resolved_load_library_names(
    parsed_class: ParsedClass,
    methods_by_class: dict[str, dict[tuple[str, str], ParsedMethod]],
) -> tuple[str | None, ...]:
    """One entry per `System.loadLibrary`/`System.load` call site found
    anywhere in `parsed_class`'s methods — the resolved library/path
    literal, or `None` if that particular call's argument couldn't be
    resolved (still recorded, since "native delegation present, target
    unknown" is a meaningfully different, honestly-reported case from "no
    native delegation at all")."""
    resolve_chain = make_chain_resolver(methods_by_class)
    results: list[str | None] = []
    for method in parsed_class.methods:
        for _idx, insn, stack_before in simulate(method.instructions, resolve_chain):
            if insn.kind is not InsnKind.INVOKE or insn.member is None:
                continue
            key = (insn.member.owner_internal_name, insn.member.member_name)
            if key not in _LOAD_METHODS:
                continue
            argument_count = len(descriptor_params(insn.member.descriptor))
            candidates = find_argument_candidates(stack_before, argument_count, 0)
            results.append(candidates[0] if len(candidates) == 1 else None)
    return tuple(results)


@dataclass(frozen=True)
class NativeDelegation:
    class_name: str
    native_methods: tuple[str, ...]
    library_names: tuple[str, ...]  # resolved library/path literals, may be empty
    has_unresolved_load_call: bool  # a loadLibrary/load call whose argument didn't resolve


def find_native_delegations(classes: tuple[ParsedClass, ...]) -> tuple[NativeDelegation, ...]:
    """Every class in `classes` that both declares at least one `native`
    method and calls `System.loadLibrary`/`System.load` somewhere in its own
    methods (almost always its static initializer)."""
    methods_by_class: dict[str, dict[tuple[str, str], ParsedMethod]] = {
        c.this_class: {(m.name, m.descriptor): m for m in c.methods} for c in classes
    }

    delegations: list[NativeDelegation] = []
    for parsed_class in classes:
        native_methods = _native_method_names(parsed_class)
        if not native_methods:
            continue
        resolved = _resolved_load_library_names(parsed_class, methods_by_class)
        if not resolved:
            continue  # native methods present, but no loadLibrary/load call in this class
        library_names = tuple(sorted({name for name in resolved if name is not None}))
        delegations.append(
            NativeDelegation(
                class_name=parsed_class.this_class,
                native_methods=native_methods,
                library_names=library_names,
                has_unresolved_load_call=any(name is None for name in resolved),
            )
        )
    return tuple(delegations)
