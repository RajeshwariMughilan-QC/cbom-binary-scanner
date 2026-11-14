"""A bytecode unit's call-site parameters, in the same report as Ghidra's (dossier 0023).

JVM and Dalvik facts (`managed/jvm_facts.py`, `managed/dex_parameters.py`) go through the same
rules engine as Go and C (`params/apply.py`) with the `jvm` rules. Bytecode adds one thing
native code does not need: an object's algorithm is fixed by the call that made it, and later
calls on it say only their own parameter --

    KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");   // site 12: RSA
    g.initialize(2048);                                          // receiver 12: RSA, 2048 bits
    g.initialize(new RSAKeyGenParameterSpec(4096, F4));          // the spec (site 20) is RSA too

So a finding whose rule names no algorithm takes the one its receiver's creating call named,
and an object passed to such a call takes it too (a spec, a builder's product). Only an exact,
single algorithm is passed on; several candidates pass nothing.
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Callable, Iterable, Sequence

from cbom_binary_scanner._internal.params.apply import (
    ParamFinding,
    UnclassifiedCall,
    apply_rules,
    matching_rules,
    passed_arguments,
    plain_symbol,
    unclassified_calls,
)
from cbom_binary_scanner._internal.params.report import ParameterReport
from cbom_binary_scanner._internal.params.rules import load_rules

Fact = dict[str, object]


def _sites(fact: Fact, key: str) -> list[int]:
    value = fact.get(key, [])
    return [v for v in value if isinstance(v, int)] if isinstance(value, list) else []


def _argument_sites(fact: Fact) -> list[int]:
    args = fact.get("args", [])
    out: list[int] = []
    for arg in args if isinstance(args, list) else []:
        out.extend(v["site"] for v in arg if isinstance(v.get("site"), int))
    return out


def link_algorithms(facts: Sequence[Fact], findings: list[ParamFinding]) -> list[ParamFinding]:
    """Findings with no algorithm get the one their object was made with (see the module)."""
    by_call = {(str(f.get("caller")), str(f.get("address"))): f for f in facts}
    algorithm: dict[tuple[str, int], str] = {}
    for finding in findings:
        fact = by_call.get((finding.caller, finding.address))
        if fact is None or not finding.algorithm:
            continue
        for site in _sites(fact, "site"):
            algorithm.setdefault((finding.caller, site), finding.algorithm)
    # A call on an object whose argument names the algorithm names the object's, when the call
    # that made it named none (Jasypt: `new StandardPBEStringEncryptor()` then
    # `enc.setAlgorithm("PBEWithMD5AndDES")`). Several names for one object: none (dossier 0033).
    named: dict[tuple[str, int], set[str]] = {}
    for finding in findings:
        fact = by_call.get((finding.caller, finding.address))
        if fact is None or finding.field != "algorithm" or finding.source != "argument":
            continue
        for site in _sites(fact, "receiver"):
            named.setdefault((finding.caller, site), set()).add(finding.algorithm)
    for key, names in named.items():
        if len(names) == 1 and key not in algorithm:
            algorithm[key] = next(iter(names))
    # An object passed into a call that has an algorithm belongs to it, unless it has its own:
    # `Cipher(algorithms.AES(k), modes.GCM(iv))` makes the GCM object's nonce AES's. After the
    # loop above, so an object's own algorithm always wins.
    for finding in findings:
        fact = by_call.get((finding.caller, finding.address))
        if fact is None or not finding.algorithm:
            continue
        for site in _argument_sites(fact):
            algorithm.setdefault((finding.caller, site), finding.algorithm)
    for _ in range(4):  # builder -> spec -> generator chains are a few steps deep
        changed = False
        for fact in facts:
            caller = str(fact.get("caller"))
            known = {
                algorithm[(caller, r)] for r in _sites(fact, "receiver") if (caller, r) in algorithm
            }
            if len(known) != 1:
                continue
            (name,) = known
            for site in _argument_sites(fact) + _sites(fact, "site"):
                if (caller, site) not in algorithm:
                    algorithm[(caller, site)] = name
                    changed = True
        if not changed:
            break
    out = []
    for finding in findings:
        fact = by_call.get((finding.caller, finding.address))
        if finding.algorithm or fact is None:
            out.append(finding)
            continue
        names = {
            algorithm[(finding.caller, s)]
            for s in _sites(fact, "receiver") + _sites(fact, "site")
            if (finding.caller, s) in algorithm
        }
        out.append(
            dataclasses.replace(finding, algorithm=names.pop()) if len(names) == 1 else finding
        )
    return out


def one_site_per_call(findings: list[ParamFinding]) -> list[ParamFinding]:
    """Findings of several rules at one call, as one rule's: the knowledge base's rule says what
    a .NET call is and an overload's rule reads its arguments (`dotnet_rules.toml`), and the
    CBOM lists one call site per rule. Repeated values are dropped."""
    rules: dict[tuple[str, str, str], list[str]] = {}
    named: dict[tuple[str, str, str], dict[str, str]] = {}  # the first algorithm, operation
    for f in findings:
        call = (f.caller, f.address, f.symbol)
        ids = rules.setdefault(call, [])
        if f.rule_id not in ids:
            ids.append(f.rule_id)
        first = named.setdefault(call, {})
        for name, value in (("algorithm", f.algorithm), ("operation", f.operation)):
            if value:
                first.setdefault(name, value)
    out: list[ParamFinding] = []
    seen: set[tuple[object, ...]] = set()
    for f in findings:
        call = (f.caller, f.address, f.symbol)
        ids = rules[call]
        if len(ids) > 1:
            first = named[call]
            f = dataclasses.replace(
                f,
                rule_id=" + ".join(ids),
                algorithm=first.get("algorithm", ""),
                operation=first.get("operation", ""),
            )
        key = (f.caller, f.address, f.symbol, f.field, f.values, f.unit)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def build_bytecode_report(
    file: str,
    facts: Iterable[Fact],
    is_api: Callable[[str], bool],
    language: str = "jvm",
) -> ParameterReport:
    """The report for one bytecode unit (`file`: its containment chain). `is_api` says which
    calls are crypto decision points, so one no rule reads is listed as unclassified."""
    facts = list(facts)
    rules = load_rules(language)
    findings = one_site_per_call(link_algorithms(facts, apply_rules(facts, rules)))
    unclassified: list[UnclassifiedCall] = unclassified_calls(facts, rules, is_api)
    # A rule reads an argument the call passes, yet nothing came of it: the binary does not fix
    # the value (`hashlib.new(sys.argv[1])`, `Cipher.getInstance(name)`). With no finding the
    # call would vanish; listed with its raw arguments, as a call no rule reads is.
    found = {(f.caller, f.address) for f in findings}
    made_by_rule = {  # objects a rule-read call made: what they carry is read at that call
        (str(fact.get("caller", "")), site)
        for fact in facts
        if matching_rules(fact, rules)
        for site in _sites(fact, "site")
    }
    for fact in facts:
        callee = fact.get("callee")
        key = (str(fact.get("caller", "")), str(fact.get("address", "")))
        if not isinstance(callee, str) or key in found:
            continue
        unread = [
            values
            for values in passed_arguments(fact, rules)
            if not values
            or not all(
                (key[0], v["site"]) in made_by_rule if "site" in v else "call" in v for v in values
            )
        ]
        if unread:
            unclassified.append(
                UnclassifiedCall(
                    symbol=plain_symbol(callee),
                    caller=key[0],
                    address=key[1],
                    raw=json.dumps(fact.get("args", [])),
                )
            )
    return ParameterReport(
        file=file,
        # Scripts are read as source text; the rest as compiled bytecode.
        engine="source" if language in ("javascript", "php", "ruby") else "bytecode",
        status="ok",
        detail="",
        seconds=0.0,
        cached=False,
        go_release="",
        findings=tuple(findings),
        unclassified=tuple(unclassified),
        language=language,
    )
