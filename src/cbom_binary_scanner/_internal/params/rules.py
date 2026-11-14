"""Load the parameter rules, check them against the schema, and merge overrides.

    rules = load_rules("go")
    rules.for_symbol("crypto/rsa.GenerateKey")   # -> [Rule(...)]
    rules.for_struct("crypto/tls.Config")

A rule file that names an unknown field, decoder, unit or operation, repeats an id, or extends
or replaces a rule that does not exist, raises `RuleError` at load: a typo never becomes a
rule that silently matches nothing.
"""

from __future__ import annotations

import dataclasses
import fnmatch
import tomllib
from dataclasses import dataclass
from functools import cache
from importlib import resources

from cbom_binary_scanner._internal.params import liboqs_tables, mbedtls_tables, sodium_tables
from cbom_binary_scanner._internal.params.c_constants_generated import HEADER_CONSTANTS
from cbom_binary_scanner._internal.params.schema import (
    DECODERS,
    FIELDS,
    OPERATIONS,
    UNITS,
    Condition,
    Link,
    ParamSpec,
    Rule,
    StructFieldSpec,
)

# Load order: generated knowledge first, then ours, which may extend or replace it.
RULE_FILES = {
    "go": ("go_rules_pqca.toml", "go_rules.toml"),
    "c": (
        "c_rules_openssl.toml",
        "c_rules_windows.toml",
        "c_rules_mbedtls.toml",
        "c_rules_liboqs.toml",
        "c_rules_libsodium.toml",
        "c_rules_argon2.toml",
        "c_rules_s2n.toml",
        "c_rules_nss.toml",
        "cpp_rules_botan.toml",
        "cpp_rules_qt.toml",
        "c_rules.toml",
    ),
    # JVM and Dalvik (dossier 0023); library APIs read from their own sources (0033)
    "jvm": ("jvm_rules_pqca.toml", "jvm_rules.toml", "jvm_rules_libs.toml"),
    # .NET CIL (dossier 0023); library APIs read from their own sources (0033)
    "dotnet": ("dotnet_rules_kb.toml", "dotnet_rules.toml", "dotnet_rules_libs.toml"),
    # Python bytecode and source (dossier 0024)
    "python": ("python_rules_pqca.toml", "python_rules_kb.toml", "python_rules.toml"),
    # JavaScript / TypeScript: Node crypto, tls and WebCrypto (dossier 0034)
    "javascript": ("js_rules.toml", "js_rules_libs.toml"),
    "php": ("php_rules.toml", "php_rules_libs.toml"),  # PHP core functions (dossier 0034)
    "ruby": (
        "ruby_rules.toml",
        "ruby_rules_libs.toml",
    ),  # Ruby openssl / digest (dossier 0034)
}

# Header constants a `when = [{arg = 4, const = "..."}]` may name, per language: hand-written
# rules name a ctrl code; the number comes from the vendored headers (dossier 0020).
CONSTANTS: dict[str, dict[str, int]] = {"c": HEADER_CONSTANTS}


class RuleError(ValueError):
    """A rule file that does not follow the schema."""


def _param(raw: dict[str, object], where: str) -> ParamSpec:
    spec = ParamSpec(
        arg=int(raw["arg"]),  # type: ignore[call-overload]
        field=str(raw["field"]),
        decode=str(raw.get("decode", "int")),
        unit=str(raw.get("unit", "")),
        keyword=str(raw.get("keyword", "")),
        with_arg=int(raw.get("with_arg", 0)),  # type: ignore[call-overload]
    )
    _check(spec.with_arg == 0 or spec.with_arg not in (spec.arg, -1), where, "bad with_arg")
    _check(spec.with_arg >= 0, where, "bad with_arg")
    _check(spec.field in FIELDS, where, f"unknown field {spec.field!r}")
    _check(_known_decoder(spec.decode), where, f"unknown decoder {spec.decode!r}")
    _check(spec.unit in UNITS, where, f"unknown unit {spec.unit!r}")
    _check(
        spec.arg >= 0 or (spec.arg == -1 and bool(spec.keyword)),
        where,
        "arg counts from 1 (0 = receiver; -1 = keyword-only, with keyword)",
    )
    _check(spec.field != "key_size" or bool(spec.unit), where, "key_size needs a unit")
    return spec


def _known_decoder(name: str) -> bool:
    """A decoder of the schema, or `name:family` -- one read with a release family's numbers
    (mbedTLS, dossier 0022), the family one of the generated tables' or `any`."""
    base, separator, family = name.partition(":")
    if not separator:
        return name in DECODERS
    known = family == mbedtls_tables.ANY or family in library_families()
    return base in DECODERS and known


def library_families() -> frozenset[str]:
    """The release families of every library with per-release tables (mbedTLS 0022, liboqs
    0025)."""
    return mbedtls_tables.families() | liboqs_tables.families() | sodium_tables.families()


def _struct_field(raw: dict[str, object], where: str) -> StructFieldSpec:
    spec = StructFieldSpec(
        name=str(raw["name"]), field=str(raw["field"]), decode=str(raw["decode"])
    )
    _check(spec.field in FIELDS, where, f"unknown field {spec.field!r}")
    _check(spec.decode in DECODERS, where, f"unknown decoder {spec.decode!r}")
    return spec


def _condition(raw: dict[str, object], where: str, constants: dict[str, int]) -> Condition:
    kinds = [k for k in ("int", "str", "const") if k in raw]
    _check(len(kinds) == 1, where, "a when condition needs exactly one of int, str, const")
    value = raw[kinds[0]]
    if kinds[0] == "const":
        _check(value in constants, where, f"unknown header constant {value!r}")
        value = constants[str(value)]
    _check(isinstance(value, int | str), where, f"bad when value {value!r}")
    assert isinstance(value, int | str)
    return Condition(arg=int(raw["arg"]), value=value)  # type: ignore[call-overload]


def _check(ok: bool, where: str, message: str) -> None:
    if not ok:
        raise RuleError(f"{where}: {message}")


_KNOWN_KEYS = {
    "id", "origin", "algorithm", "kind", "operation", "symbols", "symbol_globs",
    "unexported_symbols", "struct",
    "implies", "implies_units", "param", "struct_field", "link", "when", "pointer_size", "arity",
    "context_kind",
    "library_abi",
    "extends", "replaces",
    "disabled", "note", "since",
}  # fmt: skip


def parse_rule(
    raw: dict[str, object], source: str, constants: dict[str, int] | None = None
) -> Rule:
    where = f"{source}: {raw.get('id', '<no id>')}"
    unknown = set(raw) - _KNOWN_KEYS
    _check(not unknown, where, f"unknown keys {sorted(unknown)}")
    _check(bool(raw.get("id")) and bool(raw.get("origin")), where, "id and origin are required")
    implies = raw.get("implies", {})
    assert isinstance(implies, dict)
    for key in implies:
        _check(key in FIELDS, where, f"implies unknown field {key!r}")
    implies_units = raw.get("implies_units", {})
    assert isinstance(implies_units, dict)
    for key, unit in implies_units.items():
        _check(key in implies and unit in UNITS and bool(unit), where, f"bad unit for {key!r}")
        _check(str(implies[key]).isdigit(), where, f"implied {key!r} with a unit is not a number")
    rule = Rule(
        id=str(raw["id"]),
        origin=str(raw["origin"]),
        algorithm=str(raw.get("algorithm", "")),
        kind=str(raw.get("kind", "")),
        operation=str(raw.get("operation", "")),
        symbols=tuple(raw.get("symbols", ())),  # type: ignore[arg-type]
        symbol_globs=tuple(raw.get("symbol_globs", ())),  # type: ignore[arg-type]
        unexported_symbols=tuple(raw.get("unexported_symbols", ())),  # type: ignore[arg-type]
        struct=str(raw.get("struct", "")),
        implies=tuple(sorted((str(k), str(v)) for k, v in implies.items())),
        implies_units=tuple(sorted((str(k), str(v)) for k, v in implies_units.items())),
        params=tuple(_param(p, where) for p in raw.get("param", ())),  # type: ignore[attr-defined]
        struct_fields=tuple(_struct_field(f, where) for f in raw.get("struct_field", ())),  # type: ignore[attr-defined]
        links=tuple(
            Link(arg=int(link["arg"]), rules=tuple(link["rules"]))
            for link in raw.get("link", ())  # type: ignore[attr-defined]
        ),
        when=tuple(_condition(c, where, constants or {}) for c in raw.get("when", ())),  # type: ignore[attr-defined]
        pointer_size=int(raw.get("pointer_size", 0)),  # type: ignore[call-overload]
        arity=int(raw.get("arity", -1)),  # type: ignore[call-overload]
        library_abi=tuple(raw.get("library_abi", ())),  # type: ignore[arg-type]
        context_kind=str(raw.get("context_kind", "")),
        extends=str(raw.get("extends", "")),
        replaces=str(raw.get("replaces", "")),
        disabled=bool(raw.get("disabled", False)),
        note=str(raw.get("note", "")),
        since=str(raw.get("since", "")),
    )
    _check(rule.operation in OPERATIONS, where, f"unknown operation {rule.operation!r}")
    _check(not (rule.extends and rule.replaces), where, "extends or replaces, not both")
    unknown_abi = set(rule.library_abi) - library_families()
    _check(not unknown_abi, where, f"unknown library_abi {sorted(unknown_abi)}")
    standalone = not rule.extends and not rule.disabled
    _check(
        not standalone or bool(rule.symbols or rule.symbol_globs or rule.struct),
        where,
        "a rule needs symbols, symbol_globs or struct",
    )
    return rule


def merge(rules: list[Rule]) -> list[Rule]:
    """Apply `extends` and `replaces`, in file order; return the rules in force."""
    by_id: dict[str, Rule] = {}
    for rule in rules:
        _check(rule.id not in by_id, rule.id, "duplicate rule id")
        if rule.extends:
            base = by_id.get(rule.extends)
            _check(base is not None, rule.id, f"extends unknown rule {rule.extends!r}")
            assert base is not None
            by_id[rule.extends] = dataclasses.replace(
                base,
                origin=f"{base.origin} + {rule.origin}:{rule.id}",
                implies=tuple(sorted(set(base.implies) | set(rule.implies))),
                implies_units=tuple(sorted(set(base.implies_units) | set(rule.implies_units))),
                unexported_symbols=base.unexported_symbols + rule.unexported_symbols,
                params=base.params + rule.params,
                struct_fields=base.struct_fields + rule.struct_fields,
                note="; ".join(n for n in (base.note, rule.note) if n),
            )
            continue
        if rule.replaces:
            _check(rule.replaces in by_id, rule.id, f"replaces unknown rule {rule.replaces!r}")
            del by_id[rule.replaces]
            if rule.disabled:
                continue
        by_id[rule.id] = rule
    return list(by_id.values())


@dataclass(frozen=True)
class RuleSet:
    rules: tuple[Rule, ...]

    def for_symbol(self, symbol: str) -> list[Rule]:
        return [
            r
            for r in self.rules
            if symbol in r.symbols
            or symbol in r.unexported_symbols
            or any(fnmatch.fnmatchcase(symbol, g) for g in r.symbol_globs)
        ]

    def for_struct(self, type_name: str) -> list[Rule]:
        return [r for r in self.rules if r.struct == type_name]

    def by_id(self, rule_id: str) -> Rule | None:
        return next((r for r in self.rules if r.id == rule_id), None)


@cache
def load_rules(language: str) -> RuleSet:
    package = resources.files("cbom_binary_scanner._internal.params")
    parsed: list[Rule] = []
    for name in RULE_FILES[language]:
        document = tomllib.loads(package.joinpath(name).read_text(encoding="utf-8"))
        constants = CONSTANTS.get(language, {})
        parsed.extend(parse_rule(raw, name, constants) for raw in document.get("rule", ()))
    return RuleSet(tuple(merge(parsed)))
