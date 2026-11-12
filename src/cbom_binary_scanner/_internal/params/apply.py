"""Apply parameter rules to an engine's facts: which parameters each crypto call was given.

Facts are JSON lines, one per call or per struct value, written by
`params/ghidra/CryptoFacts.java`:

    {"caller": "main.main", "callee": "crypto/rsa.GenerateKey", "address": "0x4a1f20",
     "args": [[], [{"int": 3072}]]}
    {"caller": "main.main", "struct": "crypto/tls.Config", "address": "0x4a2010",
     "fields": {"MinVersion": [{"int": 772}], "CurvePreferences": [{"int": 4588}, {"int": 23}]}}

`args` is in the order the engine sees the call: a method's receiver first, a generic
instantiation's hidden dictionary before the Go parameters. Both are accounted for here, so a
rule's `arg` always counts the Go signature's own parameters. A call listed as machine words
(no signature known to Ghidra) is first regrouped into parameters, or read as passed with no
value, by `go_arguments`; its `raw` is still the engine's own list.

Python facts (`python/facts.py`, dossier 0024) carry `"lang": "python"`: `args` are the
positional arguments only (no receiver, no dictionary) and `kwargs` the keyword ones; a
parameter with a `keyword` is read from `kwargs` first. An attribute store
(`"kind": "store"`, callee `ssl.SSLContext.minimum_version=`) is read like a call whose one
argument is the stored value.
"""

from __future__ import annotations

import dataclasses
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from cbom_binary_scanner._internal.params.decode import Decoded, Value, as_c_int, decode
from cbom_binary_scanner._internal.params.go_constants_generated import TLS_DEFAULT_GROUPS
from cbom_binary_scanner._internal.params.go_layouts_generated import GO_ARG_LAYOUTS
from cbom_binary_scanner._internal.params.rules import RuleSet
from cbom_binary_scanner._internal.params.schema import NUMERIC_FIELDS, ParamSpec, Rule

_GENERIC = re.compile(r"\[[^\[\]]*(?:\[[^\[\]]*\][^\[\]]*)*\]")


@dataclass(frozen=True)
class ParamFinding:
    """One parameter of one crypto call (or config value), with how it was established.

    `source` is `symbol` (field `algorithm`: what the called function is), `argument` (read from
    the call), `implied` (the function states it: `NewGCM` is GCM), `field` (a config struct's
    field) or `default` (the field was not set; the Go release's default applies). `values`
    holds every candidate; `exact` means there is one. `raw` is the engine's own record of the
    call's arguments (or the struct's fields), JSON, kept so a finding can always be re-read.
    """

    rule_id: str
    origin: str
    symbol: str
    caller: str
    address: str
    algorithm: str
    operation: str
    field: str
    values: tuple[Decoded, ...]
    unit: str
    source: str
    raw: str = ""

    @property
    def exact(self) -> bool:
        return len(self.values) == 1


def plain_symbol(symbol: str) -> str:
    """`crypto/pbkdf2.Key[go.shape...]` -> `crypto/pbkdf2.Key`: the instantiation dropped; an ELF
    import's symbol version too (`EVP_sha256@OPENSSL_3.0.0` -> `EVP_sha256`; Go names have no @)."""
    symbol = symbol.split("@", 1)[0] or symbol
    previous = None
    while previous != symbol:
        previous, symbol = symbol, _GENERIC.sub("", symbol)
    return symbol


def has_receiver(symbol: str) -> bool:
    """A method (`crypto/ecdh.(*PrivateKey).ECDH`, `crypto.Hash.New`), not a function."""
    last = symbol.rsplit("/", 1)[-1]
    return last.count(".") >= 2


def _offset(callee: str, plain: str, call: dict[str, object] | None = None) -> int:
    """Arguments before the signature's own: a generic instantiation's dictionary (the
    callee carries `[...]`), then a method's receiver. Python and script-language facts
    (dossier 0034) list neither: their dotted callees are names, not Go-style methods."""
    if call is not None and call.get("lang") in ("python", "javascript", "php", "ruby"):
        return 0
    return (1 if _GENERIC.search(callee) else 0) + (1 if has_receiver(plain) else 0)


def _spec_values(
    call: dict[str, object], spec: ParamSpec, args: list[list[Value]], offset: int
) -> list[Value]:
    """The values of the argument a parameter spec names: by keyword where the call passed it
    so (Python), else by position."""
    kwargs = call.get("kwargs")
    if spec.keyword and isinstance(kwargs, dict) and spec.keyword in kwargs:
        values = kwargs[spec.keyword]
        return values if isinstance(values, list) else []
    if spec.arg < 1:
        return []
    index = spec.arg - 1 + offset
    return args[index] if index < len(args) else []


def _arguments(call: dict[str, object]) -> list[list[Value]]:
    args = call.get("args", [])
    return args if isinstance(args, list) else []


# Go's register ABI (abi-internal): integer argument registers on amd64 and arm64.
_GO_INT_REGISTERS = (9, 16)
_GO_WORDS = {"w": 1, "s": 1, "str": 2, "if": 2, "sl": 3}


def _in_source_order(kinds: list[str], registers: int) -> bool:
    """Whether the words of these arguments reach the decompiler in source order: Go assigns
    each argument to registers whole or, if it no longer fits, to the stack; a later argument
    that still fits a register would jump ahead of a stack one, and a small integer on the stack
    shares a word with its neighbour."""
    used, spilled = 0, False
    for k in kinds:
        if not spilled and used + _GO_WORDS[k] <= registers:
            used += _GO_WORDS[k]
        elif spilled and used + _GO_WORDS[k] <= registers:
            return False
        else:
            spilled = True
            if k == "s":
                return False
    return True


def _regrouped(words: list[list[Value]], kinds: list[str]) -> list[list[Value]]:
    """One argument per Go parameter from its machine words: a slice or string is its length
    (the word at byte 8) plus what its data pointer is; an interface keeps both words."""
    out: list[list[Value]] = []
    at = 0
    for k in kinds:
        part = words[at : at + _GO_WORDS[k]]
        at += _GO_WORDS[k]
        if k in ("sl", "str"):
            lengths = [{"len": v["int"]} for v in part[1] if isinstance(v.get("int"), int)]
            out.append(list(part[0]) + lengths)
        else:
            out.append([v for word in part for v in word])
    return out


def go_arguments(fact: dict[str, object]) -> dict[str, object]:
    """A Go call whose callee Ghidra had no signature for lists machine words, not arguments
    (dossier 0019): regrouped by the function's layout from Go's source when the words are in
    source order, else listed as passed with no value read -- a word shifted into the wrong
    parameter would be reported as that parameter's value. The engine's own list stays in
    `words`. Calls that are not Go, or match their signature, are returned unchanged."""
    callee = fact.get("callee")
    if fact.get("lang") == "python" or not isinstance(callee, str):
        return fact
    layout = GO_ARG_LAYOUTS.get(plain_symbol(callee))
    args = _arguments(fact)
    if layout is None:
        return fact
    kinds = layout.split()
    if len(args) == len(kinds):
        return fact
    if (
        "?" not in kinds
        and len(args) == sum(_GO_WORDS[k] for k in kinds)
        and all(_in_source_order(kinds, r) for r in _GO_INT_REGISTERS)
    ):
        return {**fact, "args": _regrouped(args, kinds), "words": args}
    return {**fact, "args": [[] for _ in kinds], "words": args}


def passed_arguments(call: dict[str, object], rules: RuleSet) -> list[list[Value]]:
    """The values of every argument a matching rule reads and the call passes (an empty list:
    passed, value not known). Used to report a decision point whose choice the binary does not
    fix (`hashlib.new(sys.argv[1])`) instead of dropping it."""
    callee = str(call.get("callee", ""))
    plain = plain_symbol(callee)
    offset = _offset(callee, plain, call)
    args = _arguments(call)
    kwargs = call.get("kwargs")
    out = []
    for rule in matching_rules(call, rules):
        for spec in rule.params:
            by_keyword = spec.keyword and isinstance(kwargs, dict) and spec.keyword in kwargs
            if by_keyword or (spec.arg > 0 and spec.arg - 1 + offset < len(args)):
                out.append(_spec_values(call, spec, args, offset))
    return out


def _holds(call: dict[str, object], rule: Rule) -> bool:
    """Each `when` condition: the argument has exactly that one constant value; and the
    program's pointer size, for a rule limited to one."""
    if rule.pointer_size and call.get("ptr") != rule.pointer_size:
        return False
    if rule.library_abi and not set(rule.library_abi) & set(_abi(call)):
        return False
    if rule.arity >= 0 and len(_arguments(call)) != rule.arity:
        return False
    args = _arguments(call)
    for condition in rule.when:
        index = condition.arg - 1
        values = args[index] if 0 <= index < len(args) else []
        found: set[object]
        if isinstance(condition.value, int):
            found = {as_c_int(n) for v in values if isinstance(n := v.get("int"), int)}
        else:
            found = {v["str"] for v in values if "str" in v}
        if found != {condition.value}:
            return False
    return True


def matching_rules(call: dict[str, object], rules: RuleSet) -> list[Rule]:
    """The rules that read this call. A rule with conditions is the more specific reading of
    the same function (a macro over `EVP_PKEY_CTX_ctrl`): where one holds, the unconditional
    rules for that function step aside."""
    candidates = [r for r in rules.for_symbol(plain_symbol(str(call["callee"]))) if _holds(call, r)]
    # A rule for the binary's library release family (dossier 0022) is the reading with that
    # release's numbers: the unscoped rules, with the numbers all releases agree on, step aside.
    scoped = [r for r in candidates if r.library_abi]
    candidates = scoped or candidates
    specific = [r for r in candidates if r.when]
    return specific or candidates


def _abi(call: dict[str, object]) -> list[str]:
    """The library release families the call's binary imports (`report.build_report` adds them
    to C facts as `abi`)."""
    abi = call.get("abi", [])
    return [str(a) for a in abi] if isinstance(abi, list) else []


def _from_call(call: dict[str, object], rule: Rule, rules: RuleSet) -> Iterable[ParamFinding]:
    callee = str(call["callee"])
    plain = plain_symbol(callee)
    args = _arguments(call)
    offset = _offset(callee, plain, call)
    algorithm = rule.algorithm
    for spec in rule.params:  # an argument that names the algorithm, when it names one
        if spec.field == "algorithm" and (spec.arg > 0 or spec.keyword):
            named = decode(spec.decode, _spec_values(call, spec, args, offset), rules)
            if len(named) == 1:
                algorithm = str(named[0])
    common: dict[str, str] = {
        "rule_id": rule.id,
        "origin": rule.origin,
        "symbol": plain,
        "caller": str(call.get("caller", "")),
        "address": str(call.get("address", "")),
        "algorithm": algorithm,
        "operation": rule.operation,
        "raw": json.dumps(call.get("words", args)),
    }
    if rule.algorithm:
        yield ParamFinding(
            **common, field="algorithm", values=(rule.algorithm,), unit="", source="symbol"
        )
    units = dict(rule.implies_units)
    for field, value in rule.implies:
        unit = units.get(field, "")
        implied: str | int = int(value) if field in NUMERIC_FIELDS and value.isdigit() else value
        yield ParamFinding(**common, field=field, values=(implied,), unit=unit, source="implied")
    for spec in rule.params:
        if spec.arg == 0 and not spec.keyword:
            # The receiver: its value, or -- for an interface method -- the concrete method's own
            # name (`(*x25519Curve).GenerateKey` is X25519 whatever the receiver holds).
            values: list[Value] = (args[0] if has_receiver(plain) and args else []) + [
                {"sym": callee}
            ]
        else:
            values = _spec_values(call, spec, args, offset)
        if spec.with_arg:
            other = dataclasses.replace(spec, arg=spec.with_arg, keyword="", with_arg=0)
            values = values + [{"with": v} for v in _spec_values(call, other, args, offset)]
        decoded = decode(spec.decode, values, rules)
        if decoded:
            yield ParamFinding(
                **common, field=spec.field, values=tuple(decoded), unit=spec.unit, source="argument"
            )


def _from_struct(
    fact: dict[str, object], rule: Rule, rules: RuleSet, go_release: str
) -> Iterable[ParamFinding]:
    fields = fact.get("fields", {})
    assert isinstance(fields, dict)
    common: dict[str, str] = {
        "rule_id": rule.id,
        "origin": rule.origin,
        "symbol": rule.struct,
        "caller": str(fact.get("caller", "")),
        "address": str(fact.get("address", "")),
        "algorithm": rule.algorithm,
        "operation": rule.operation,
        "raw": json.dumps(fields),
    }
    if rule.algorithm:
        yield ParamFinding(
            **common, field="algorithm", values=(rule.algorithm,), unit="", source="symbol"
        )
    for spec in rule.struct_fields:
        if spec.name in fields:
            decoded = decode(spec.decode, fields[spec.name], rules)
            if decoded:
                yield ParamFinding(
                    **common, field=spec.field, values=tuple(decoded), unit="", source="field"
                )
        elif spec.field == "tls_groups" and go_release in TLS_DEFAULT_GROUPS:
            default, _ = TLS_DEFAULT_GROUPS[go_release]
            yield ParamFinding(
                **common, field=spec.field, values=default, unit="", source="default"
            )


def apply_rules(
    facts: Iterable[dict[str, object]], rules: RuleSet, go_release: str = ""
) -> list[ParamFinding]:
    """Every parameter the facts establish. `go_release` (`go1.24`, from the binary's build info)
    enables Go's defaults for fields a config leaves unset."""
    out: list[ParamFinding] = []
    calls: list[tuple[dict[str, object], Rule]] = []
    for fact in facts:
        if "struct" in fact:
            for rule in rules.for_struct(str(fact["struct"])):
                out.extend(_from_struct(fact, rule, rules, go_release))
        elif "callee" in fact:
            fact = go_arguments(fact)
            for rule in matching_rules(fact, rules):
                out.extend(_from_call(fact, rule, rules))
                calls.append((fact, rule))
    out.extend(_linked(calls, out))
    return out


# What a key carries from the call that made it to the calls that use it.
_KEY_FIELDS = ("key_size", "curve")


def _linked(
    calls: list[tuple[dict[str, object], Rule]], found: list[ParamFinding]
) -> Iterable[ParamFinding]:
    """A key argument that is another call's result (`DecryptOAEP(..., rsa.GenerateKey(...), ...)`)
    carries that call's key size or curve: `source` `linked`. The rule's `link` says which
    argument is the key; the making call must be in the same function, so the value is the one
    that call returned, not one from elsewhere in the program."""
    made = {(f.caller, f.symbol, f.field): f for f in found if f.field in _KEY_FIELDS and f.exact}
    for fact, rule in calls:
        if not rule.links:
            continue
        callee = str(fact["callee"])
        plain = plain_symbol(callee)
        offset = _offset(callee, plain, fact)
        args = _arguments(fact)
        caller = str(fact.get("caller", ""))
        for link in rule.links:
            index = link.arg - 1 + offset
            for value in args[index] if 0 <= index < len(args) else []:
                maker = value.get("fn")
                if not isinstance(maker, str):
                    continue
                for field in _KEY_FIELDS:
                    source = made.get((caller, plain_symbol(maker), field))
                    if source is not None:
                        yield ParamFinding(
                            rule_id=rule.id,
                            origin=rule.origin,
                            symbol=plain,
                            caller=caller,
                            address=str(fact.get("address", "")),
                            algorithm=rule.algorithm,
                            operation=rule.operation,
                            field=field,
                            values=source.values,
                            unit=source.unit,
                            source=f"linked:{source.symbol}@{source.address}",
                            raw=json.dumps(fact.get("words", args)),
                        )


# Packages whose functions are crypto API. `crypto/internal/...` is the standard library's own
# implementation, called from inside it, never by an application: listing it would bury the gaps.
_CRYPTO_API = re.compile(r"^(crypto(/(?!internal/)[\w/]+)?|golang\.org/x/crypto/[\w/]+)\.")


@dataclass(frozen=True)
class UnclassifiedCall:
    """A call into a crypto package that no rule interprets: reported with its raw arguments,
    so a missing rule is a visible gap -- and names the rule to write next -- not a silent one."""

    symbol: str
    caller: str
    address: str
    raw: str


def is_go_crypto_api(symbol: str) -> bool:
    return _CRYPTO_API.match(symbol) is not None


def unclassified_calls(
    facts: Iterable[dict[str, object]],
    rules: RuleSet,
    is_api: Callable[[str], bool] = is_go_crypto_api,
) -> list[UnclassifiedCall]:
    """Calls into the crypto API (`is_api`: Go's crypto packages by default) that no rule reads:
    no rule for the function, or none whose `when` conditions hold (a ctrl call with a code no
    rule knows)."""
    out = []
    for fact in facts:
        callee = fact.get("callee")
        if not isinstance(callee, str):
            continue
        plain = plain_symbol(callee)
        if is_api(plain) and not matching_rules(go_arguments(fact), rules):
            out.append(
                UnclassifiedCall(
                    symbol=plain,
                    caller=str(fact.get("caller", "")),
                    address=str(fact.get("address", "")),
                    raw=json.dumps(_arguments(fact)),
                )
            )
    return out
