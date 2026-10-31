"""Detect JVM classes that delegate to native code.

A `native` method has no bytecode; its code is in a library loaded with
`System.loadLibrary("name")` or `System.load(path)`. This module reports the
pairing; `pipeline.py` finds the matching `.so`/`.dll`/`.dylib` in the same
containment unit and scans it.

Only the same-class case is detected (native method and load call in one
class, usually its `static {}` block). Loading from a separate class is not
detected yet.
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
    """One entry per `loadLibrary`/`load` call in the class: the name, or `None` if unresolved.

    Unresolved calls are kept: "delegation, target unknown" differs from "no delegation"."""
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
    """Classes that declare a `native` method and call `System.loadLibrary`/`System.load`."""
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
