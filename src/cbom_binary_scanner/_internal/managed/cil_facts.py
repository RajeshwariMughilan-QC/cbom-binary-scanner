"""Facts for the call-site parameter rules from .NET CIL (dossier 0023).

The .NET counterpart of `jvm_facts.py`: the same stack simulation as `dotnet_resolver.py`
(`cil_flow.simulate`), watching every call the `dotnet` rules (`params/dotnet_rules*.toml`) or
the knowledge base's decision points name. Each becomes one fact in the shape
`params/apply.py` reads:

    {"caller": "Acme/Crypto.Keys", "callee": "System/Security/Cryptography/RSA.Create",
     "address": "12", "site": [3], "args": [[{"int": 4096}]]}

Names use `/` between namespace parts, as JVM internal names do, so a method's owner is
everything before the last `.`; a constructor is `<ctor>` (CIL's `.ctor`).

- `args` are the signature's parameters (not the receiver): `{"str"}` a string constant or the
  name of a static property read (`HashAlgorithmName.SHA256` -> "SHA256",
  `RSASignaturePadding.Pss` -> "Pss", `ECCurve.NamedCurves.nistP256` -> "nistP256"), `{"int"}`
  an int constant (enum values: `CipherMode.CBC` is 1), `{"len"}` a `byte[]`'s length,
  `{"site"}` an object created at that instruction of the same method.
- `receiver` lists the creating sites of the object an instance method is called on; a call or
  `newobj` that makes a crypto object records it as `site` (`params/bytecode_report.py` links
  `aes.KeySize = 256` to its `Aes.Create()` that way).
"""

from __future__ import annotations

from collections import Counter
from functools import cache

from cbom_binary_scanner._internal.managed import cil_opcodes as op
from cbom_binary_scanner._internal.managed.cil_flow import (
    ResolveChain,
    StackEntry,
    array_lengths_of,
    find_argument_entry,
    int_values_of,
    literals,
    make_chain_resolver,
    simulate,
    site_ids_of,
)
from cbom_binary_scanner._internal.managed.cilfile import CilMemberRef, CilMethod, InsnKind
from cbom_binary_scanner._internal.managed.dotnet_parameters import (
    NAME_GETTER_OWNERS,
    PASSTHROUGH_CALLS,
)
from cbom_binary_scanner._internal.params.dotnet_api_generated import DOTNET_DECISIONS
from cbom_binary_scanner._internal.params.rules import load_rules

Fact = dict[str, object]

# Static properties whose name is the value a rule reads (`RSAEncryptionPadding.OaepSHA256`).
_NAME_GETTERS = NAME_GETTER_OWNERS | {"RSAEncryptionPadding", "RSASignaturePadding"}


def callee_name(member: CilMemberRef) -> str:
    """Namespace `System.Security.Cryptography`, type `RSA`, method `Create` ->
    `System/Security/Cryptography/RSA.Create`."""
    owner = member.owner_name
    if member.owner_namespace:
        owner = f"{member.owner_namespace.replace('.', '/')}/{owner}"
    return f"{owner}.{'<ctor>' if member.name == '.ctor' else member.name}"


@cache
def watched() -> frozenset[str]:
    """Every call a fact is written for."""
    return DOTNET_DECISIONS | frozenset(s for r in load_rules("dotnet").rules for s in r.symbols)


@cache
def _tags() -> tuple[dict[tuple[str, str], bool], frozenset[str]]:
    """What `simulate` tags (it keys by type and method name, without the namespace): the
    result of every watched call (its own site) and every watched type constructed with
    `newobj`. A void call's tag is never pushed, so tagging setters too is harmless."""
    calls: dict[tuple[str, str], bool] = {}
    constructed: set[str] = set()
    for symbol in watched():
        owner, method = symbol.rsplit(".", 1)
        owner = owner.rsplit("/", 1)[-1]
        if method == "<ctor>":
            constructed.add(owner)
        else:
            calls[(owner, method)] = False
    return calls, frozenset(constructed)


def values(entry: StackEntry) -> list[dict[str, object]]:
    out: list[dict[str, object]] = [{"str": s} for s in literals(entry)]
    return (
        out
        + [{"int": n} for n in int_values_of(entry)]
        + [{"len": n} for n in array_lengths_of(entry)]
        + [{"site": n} for n in site_ids_of(entry)]
    )


def method_facts(caller: str, method: CilMethod, resolve_chain: ResolveChain) -> list[Fact]:
    calls, constructed = _tags()
    names = watched()
    out: list[Fact] = []
    for idx, insn, stack in simulate(
        method.instructions,
        resolve_chain,
        tag_calls=calls,
        tag_new=constructed,
        literal_calls=dict.fromkeys(PASSTHROUGH_CALLS),
        name_getter_owners=_NAME_GETTERS,
    ):
        if insn.kind is not InsnKind.CALL or insn.member is None:
            continue
        member = insn.member
        callee = callee_name(member)
        if callee not in names:
            continue
        count = member.signature.param_count
        is_new = insn.opcode == op.NEWOBJ
        has_receiver = member.signature.has_this and not is_new
        if len(stack) < count + (1 if has_receiver else 0):
            continue
        fact: Fact = {
            "caller": caller,
            "callee": callee,
            "address": str(insn.offset),
            "receiver": list(site_ids_of(stack[-count - 1])) if has_receiver else [],
            "args": [values(find_argument_entry(stack, count, i)) for i in range(count)],
        }
        if is_new:
            fact["site"] = [idx] if member.owner_name in constructed else []
        elif not member.signature.returns_void:
            fact["site"] = [idx]
        out.append(fact)
    return out


def cil_facts(methods_by_rid: dict[int, CilMethod]) -> list[Fact]:
    """Facts for every watched call in one assembly. A method's name is `Namespace/Type.Method`;
    overloads that share one get `#<MethodDef row>` so their objects stay apart."""
    resolve_chain = make_chain_resolver(methods_by_rid)

    def name(method: CilMethod) -> str:
        owner = method.owner_name
        if method.owner_namespace:
            owner = f"{method.owner_namespace.replace('.', '/')}/{owner}"
        return f"{owner}.{method.name}"

    shared = Counter(name(m) for m in methods_by_rid.values())
    out: list[Fact] = []
    for rid, method in methods_by_rid.items():
        caller = name(method)
        if shared[caller] > 1:
            caller = f"{caller}#{rid}"
        out.extend(method_facts(caller, method, resolve_chain))
    return out
