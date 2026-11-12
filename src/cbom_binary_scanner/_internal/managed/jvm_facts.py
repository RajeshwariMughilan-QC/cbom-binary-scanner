"""Facts for the call-site parameter rules from JVM bytecode (dossier 0023).

The same stack simulation as `resolver.py` (`flow.simulate`), watching every call the JVM rules
(`params/jvm_rules*.toml`) or the knowledge base's decision points name. Each such call becomes
one fact in the shape `params/apply.py` reads, as Ghidra's facts do for Go and C:

    {"caller": "com/acme/Crypto.keys", "callee": "java/security/KeyPairGenerator.initialize",
     "address": "57", "receiver": [12], "args": [[{"int": 2048}]]}

- `args` are the Java signature's parameters (the receiver is not one): `{"str"}` a string
  constant, `{"int"}` an int constant, `{"len"}` a `byte[]`'s length, `{"site"}` an object
  created at that instruction of the same method.
- `receiver` lists the creating sites of the object a method is called on; a call whose result
  is a new crypto object (`getInstance`, a constructor) records it as `site`. That is how
  `initialize(2048)` reaches its `getInstance("RSA")` (`params/bytecode_report.py`).

Provider-internal classes (BouncyCastle, `sun.security`) are registration, not usage: skipped,
as by the resolver.
"""

from __future__ import annotations

from functools import cache

from cbom_binary_scanner._internal.managed import jvm_opcodes as op
from cbom_binary_scanner._internal.managed.classfile import InsnKind, ParsedClass, ParsedMethod
from cbom_binary_scanner._internal.managed.flow import (
    StackEntry,
    array_lengths_of,
    descriptor_params,
    descriptor_returns_void,
    find_argument_entry,
    int_values_of,
    literals,
    make_chain_resolver,
    simulate,
    site_ids_of,
    static_fields_of,
)
from cbom_binary_scanner._internal.managed.jca_parameters import (
    BUILDER_CLASSES,
    INHERITING_CALLS,
    TRACKED_CLASSES,
)
from cbom_binary_scanner._internal.managed.resolver import _is_provider_internal
from cbom_binary_scanner._internal.params.jvm_api_generated import JVM_DECISIONS
from cbom_binary_scanner._internal.params.rules import load_rules

Fact = dict[str, object]


@cache
def watched() -> frozenset[str]:
    """`owner.method` of every call a fact is written for."""
    return JVM_DECISIONS | frozenset(s for r in load_rules("jvm").rules for s in r.symbols)


@cache
def _tags() -> tuple[dict[tuple[str, str], bool], frozenset[str]]:
    """What `simulate` tags: the result of every watched call that makes an object (its own
    site), the calls whose result is their receiver's object (`generateKeyPair`), and every
    watched class constructed with `new`."""
    calls: dict[tuple[str, str], bool] = {}
    constructed: set[str] = set(TRACKED_CLASSES)
    for symbol in watched():
        owner, method = symbol.rsplit(".", 1)
        if method == "<init>":
            constructed.add(owner)
        elif owner not in BUILDER_CLASSES:  # a builder's chained calls return the builder
            calls[(owner, method)] = False
    calls.update(dict.fromkeys(INHERITING_CALLS, True))
    return calls, frozenset(constructed)


def values(entry: StackEntry) -> list[dict[str, object]]:
    out: list[dict[str, object]] = [{"str": s} for s in literals(entry)]
    return (
        out
        + [{"int": n} for n in int_values_of(entry)]
        + [{"len": n} for n in array_lengths_of(entry)]
        + [{"site": n} for n in site_ids_of(entry)]
        + [{"sym": f} for f in static_fields_of(entry)]  # a static field: dossier 0033
    )


def method_facts(owner_class: str, method: ParsedMethod, resolve_chain: object) -> list[Fact]:
    calls, constructed = _tags()
    names = watched()
    out: list[Fact] = []
    for idx, insn, stack in simulate(
        method.instructions,
        resolve_chain,  # type: ignore[arg-type]
        tag_calls=calls,
        tag_new=constructed,
        inherit_owners=BUILDER_CLASSES,
    ):
        if insn.kind is not InsnKind.INVOKE or insn.member is None:
            continue
        owner, name = insn.member.owner_internal_name, insn.member.member_name
        callee = f"{owner}.{name}"
        if callee not in names:
            continue
        params = descriptor_params(insn.member.descriptor)
        count = len(params)
        has_receiver = insn.opcode != op.INVOKESTATIC
        if len(stack) < count + (1 if has_receiver else 0):
            continue
        receiver = site_ids_of(stack[-count - 1]) if has_receiver else ()
        fact: Fact = {
            "caller": f"{owner_class}.{method.name}",
            "callee": callee,
            "address": str(insn.offset),
            "receiver": list(receiver),
            "args": [values(find_argument_entry(stack, count, i)) for i in range(count)],
        }
        if name == "<init>":
            fact["site"] = list(receiver)  # the object `new` made
        elif (
            not descriptor_returns_void(insn.member.descriptor)
            and calls.get((owner, name)) is False
        ):
            fact["site"] = [idx]
        out.append(fact)
    return out


def jvm_facts(classes: tuple[ParsedClass, ...]) -> list[Fact]:
    """Facts for every watched call in the application classes of one unit (a `.jar`, a
    directory of `.class` files)."""
    resolve_chain = make_chain_resolver(
        {c.this_class: {(m.name, m.descriptor): m for m in c.methods} for c in classes}
    )
    out: list[Fact] = []
    for parsed in classes:
        if _is_provider_internal(parsed.this_class):
            continue
        for method in parsed.methods:
            out.extend(method_facts(parsed.this_class, method, resolve_chain))
    return out
