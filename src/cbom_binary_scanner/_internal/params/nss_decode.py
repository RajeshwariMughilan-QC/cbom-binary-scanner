"""Decoders for the NSS rules (dossier 0030): a number at the call -> what it names.

`nss_tables_generated.json` (from `scripts/generate_c_param_rules_nss.py`) maps PKCS#11 mechanism
numbers, SECOidTag values, HASH_HashType values and TLS suite ids, read from the headers of five
NSS releases and checked to keep one number per name; a number not in the table gives nothing.
`nss_version_range` reads an `SSLVersionRange {PRUint16 min; PRUint16 max;}` the caller filled
on the stack (the `mem` fact): the versions from min to max.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from functools import cache
from importlib import resources
from typing import Any

from cbom_binary_scanner._internal.params.decode import Decoded, Value, _ints, mem_field
from cbom_binary_scanner._internal.params.rules import RuleSet

Decoder = Callable[[Sequence[Value], RuleSet], list[Decoded]]
_ORDER = ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3")


@cache
def document() -> dict[str, Any]:
    package = resources.files("cbom_binary_scanner._internal.params")
    text = package.joinpath("nss_tables_generated.json").read_text(encoding="utf-8")
    loaded: dict[str, Any] = json.loads(text)
    return loaded


def _field(table: str, field: str) -> Decoder:
    def decode(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
        entries: dict[str, dict[str, str]] = document()[table]
        return [entries[str(n)][field] for n in _ints(values) if field in entries.get(str(n), {})]

    return decode


def _named(table: str) -> Decoder:
    def decode(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
        names: dict[str, str] = document()[table]
        return [names[str(n)] for n in _ints(values) if str(n) in names]

    return decode


def _version_range(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    versions: dict[str, str] = document()["version"]
    out: list[Decoded] = []
    for value in values:
        lows, highs = mem_field([value], 0, 2), mem_field([value], 2, 2)
        if len(lows) != 1 or len(highs) != 1:
            continue
        low, high = versions.get(str(lows[0])), versions.get(str(highs[0]))
        if low in _ORDER and high in _ORDER and _ORDER.index(low) <= _ORDER.index(high):
            out.append(", ".join(_ORDER[_ORDER.index(low) : _ORDER.index(high) + 1]))
    return out


NSS_DECODERS: dict[str, Decoder] = {
    "nss_ckm_algorithm": _field("ckm", "algorithm"),
    "nss_ckm_mode": _field("ckm", "mode"),
    "nss_ckm_padding": _field("ckm", "padding"),
    "nss_ckm_hash": _field("ckm", "hash_algorithm"),
    "nss_oid_algorithm": _field("oid", "algorithm"),
    "nss_oid_hash": _field("oid", "hash_algorithm"),
    "nss_oid_padding": _field("oid", "padding"),
    "nss_hash_type": _named("hash_type"),
    "nss_suite": _named("suite"),
    "nss_version_range": _version_range,
}


def decoder(name: str) -> Decoder | None:
    return NSS_DECODERS.get(name)
