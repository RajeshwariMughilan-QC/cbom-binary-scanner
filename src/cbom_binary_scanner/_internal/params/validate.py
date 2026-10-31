"""Check the Go parameter rules against Go's own API listing (`vendor/go-crypto-api`).

For every rule in force: each named function, method or variable exists in the Go release the
listing covers; each interface method a glob stands for exists; each argument position exists
in the function's signature and its Go type suits the decoder (a key size read as a slice's
length must be a slice); each struct field exists. APIs outside the standard library
(`golang.org/x/crypto/...`) cannot be checked this way and are returned separately.

Run by the test suite (tests/_internal/params/test_rules.py), not at scan time.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from cbom_binary_scanner._internal.params.go_api import GoApi
from cbom_binary_scanner._internal.params.schema import Rule

# Which Go types each decoder can read. A type is matched after `$0`-style type parameters are
# resolved to their constraint's role (a `func() $0` is a hash constructor).
_DECODER_TYPES: dict[str, re.Pattern[str]] = {
    "int": re.compile(r"^(int|int\d+|uint\d*|uint16)$"),
    "slice_len": re.compile(r"^\[\]"),
    "crypto_hash": re.compile(r"^(crypto\.Hash|Hash|crypto\.SignerOpts)$"),
    "hash_func": re.compile(r"^(func\(\) (hash\.Hash|\$\d+)|hash\.Hash)$"),
    "curve_value": re.compile(r"^(elliptic\.Curve|Curve|\*?\w*Curve\w*)$"),
    "tls_curve_ids": re.compile(r"^\[\]CurveID$"),
    "tls_version": re.compile(r"^uint16$"),
    "tls_cipher_suites": re.compile(r"^\[\]uint16$"),
}


@dataclass
class Report:
    problems: list[str] = field(default_factory=list)
    unverifiable: list[str] = field(default_factory=list)  # outside the standard library
    since: dict[str, str] = field(default_factory=dict)  # rule id -> first Go release


def _in_stdlib(symbol: str) -> bool:
    return symbol.startswith("crypto")


def validate_rules(rules: tuple[Rule, ...], api: GoApi) -> Report:
    report = Report()
    for rule in rules:
        where = rule.id
        for symbol in rule.symbols:
            if not _in_stdlib(symbol):
                report.unverifiable.append(f"{where}: {symbol}")
                continue
            if symbol in api.variables:
                if rule.params:
                    report.problems.append(f"{where}: {symbol} is a variable; it has no arguments")
                continue
            func = api.funcs.get(symbol)
            if func is None:
                report.problems.append(f"{where}: {symbol} is not in Go's API")
                continue
            report.since.setdefault(rule.id, func.since)
            for spec in rule.params:
                if spec.arg == 0:
                    go_type = func.receiver
                    if not go_type:
                        report.problems.append(f"{where}: {symbol} has no receiver (arg 0)")
                        continue
                elif spec.arg > len(func.params):
                    report.problems.append(
                        f"{where}: {symbol} has {len(func.params)} arguments, rule reads {spec.arg}"
                    )
                    continue
                else:
                    go_type = func.params[spec.arg - 1]
                if not _DECODER_TYPES[spec.decode].match(go_type):
                    report.problems.append(
                        f"{where}: {symbol} argument {spec.arg} is {go_type!r}, "
                        f"not readable as {spec.decode}"
                    )
        for symbol in rule.unexported_symbols:
            report.unverifiable.append(f"{where}: {symbol} (unexported)")
            if rule.params:
                report.problems.append(
                    f"{where}: an unexported alias takes no params (its signature differs)"
                )
        for glob in rule.symbol_globs:
            package, _, rest = glob.partition(".*.")
            methods = [k for k in api.interface_methods if k[0] == package and k[2] == rest]
            if not methods:
                report.problems.append(f"{where}: no interface in {package} has method {rest}")
                continue
            params = api.interface_methods[methods[0]]
            for spec in rule.params:
                if spec.arg > len(params):
                    report.problems.append(
                        f"{where}: {glob} has {len(params)} arguments, rule reads {spec.arg}"
                    )
        if rule.struct:
            package, _, type_name = rule.struct.rpartition(".")
            for field_spec in rule.struct_fields:
                field_type = api.struct_fields.get((package, type_name, field_spec.name))
                if field_type is None:
                    report.problems.append(f"{where}: {rule.struct} has no field {field_spec.name}")
                elif not _DECODER_TYPES[field_spec.decode].match(field_type):
                    report.problems.append(
                        f"{where}: {rule.struct}.{field_spec.name} is {field_type!r}, "
                        f"not readable as {field_spec.decode}"
                    )
    return report
