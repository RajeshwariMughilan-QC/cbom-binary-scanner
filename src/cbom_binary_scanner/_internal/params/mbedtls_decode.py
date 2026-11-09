"""Decoders for the mbedTLS / PSA Crypto rules (dossier 0022).

A rule names a decoder with the release family whose numbers apply, `mbedtls_md:mbedtls-3.6`
(`:any` -- values every vendored release agrees on). Besides `int` and `mem` values these read
`data`: the bytes a constant pointer argument points to in read-only memory (CryptoFacts.java),
for mbedTLS's zero-terminated lists:

    mbedtls_ssl_conf_ciphersuites(&conf, suites)     # static const int suites[] = {..., 0}
    {"data": "2bc000002cc0000000000000", "be": 0}   # TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:...

A list is read only up to its terminator; a list without one, or (for an enum list) with a value
the table does not know, gives no value -- never a guess.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from functools import cache
from typing import Any, Literal

from cbom_binary_scanner._internal.params import mbedtls_tables
from cbom_binary_scanner._internal.params.decode import Decoded, Value, _ints, mem_field
from cbom_binary_scanner._internal.params.rules import RuleSet

FamilyDecoder = Callable[[Sequence[Value], RuleSet, str], list[Decoded]]


def _lookup(name: str, family: str, numbers: list[int]) -> list[Any]:
    found = mbedtls_tables.table(name, family)
    return [found[str(n)] for n in numbers if str(n) in found]


def _enum(name: str) -> FamilyDecoder:
    def decode(values: Sequence[Value], rules: RuleSet, family: str) -> list[Decoded]:
        return _lookup(name, family, _ints(values))

    return decode


def _entry_field(name: str, key: str) -> FamilyDecoder:
    """One field of a table whose entries are objects (a cipher type: algorithm, mode, size)."""

    def decode(values: Sequence[Value], rules: RuleSet, family: str) -> list[Decoded]:
        return [e[key] for e in _lookup(name, family, _ints(values)) if key in e]

    return decode


# --- zero-terminated lists ---------------------------------------------------------------------


def _mem_bytes(value: Value) -> bytes:
    """The bytes the caller wrote from the pointer onwards, up to the first byte not written
    exactly once."""
    cells = value.get("mem")
    written: dict[int, set[int]] = {}
    for at, width, number in cells if isinstance(cells, list) else []:
        for i in range(width):
            written.setdefault(at + i, set()).add((number >> (8 * i)) & 0xFF)
    out = bytearray()
    while len(written.get(len(out), ())) == 1:
        out.append(next(iter(written[len(out)])))
    return bytes(out)


def _lists(values: Sequence[Value], width: int) -> Iterator[list[int]]:
    """Each candidate zero-terminated list of `width`-byte integers, without the terminator."""
    order: Literal["little", "big"]
    for value in values:
        if isinstance(value.get("data"), str):
            raw = bytes.fromhex(str(value["data"]))
            order = "big" if value.get("be") else "little"
        elif "mem" in value:
            raw, order = _mem_bytes(value), "little"
        else:
            continue
        items = [
            int.from_bytes(raw[i : i + width], order) for i in range(0, len(raw) - width + 1, width)
        ]
        if 0 in items[1:]:
            yield items[: items.index(0)]


def _enum_list(name: str) -> FamilyDecoder:
    def decode(values: Sequence[Value], rules: RuleSet, family: str) -> list[Decoded]:
        found = mbedtls_tables.table(name, family)
        return [
            ":".join(found[str(n)] for n in items)
            for items in _lists(values, 4)
            if all(str(n) in found for n in items)
        ]

    return decode


@cache
def _suite_names() -> dict[int, str]:
    from cbom_binary_scanner._internal.x1.ciphersuites_generated import ALL_CIPHER_SUITES

    out = {}
    for suite in ALL_CIPHER_SUITES:
        high, low = (int(b, 16) for b in suite.code_point.split(","))
        out[high << 8 | low] = suite.name
    return out


def tls_suite_id_list(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    """A zero-terminated `int[]` of TLS cipher-suite code points -> their IANA names, in
    order, as one value (a code point no table knows is kept as hex)."""
    names = _suite_names()
    return [
        ":".join(names.get(n, f"0x{n:04X}") for n in items) for items in _lists(values, 4) if items
    ]


def tls_group_id_list(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
    """A zero-terminated `uint16_t[]` of TLS supported-group code points -> group names."""
    groups = mbedtls_tables.tls_groups()
    return [
        ":".join(groups.get(str(n), f"0x{n:04X}") for n in items)
        for items in _lists(values, 2)
        if items
    ]


# --- structs the caller filled on the stack ----------------------------------------------------


def _ssl_config(bound: str) -> FamilyDecoder:
    """A `mbedtls_ssl_config` the caller set the TLS versions of with the inline setters (3.2+:
    `max_tls_version` and `min_tls_version` are its first two fields)."""

    def decode(values: Sequence[Value], rules: RuleSet, family: str) -> list[Decoded]:
        at = mbedtls_tables.table("mbedtls_ssl_config", family).get(bound)
        if at is None:
            return []
        return _lookup("mbedtls_tls_version", family, [n for n in mem_field(values, at, 4) if n])

    return decode


def _attributes(values: Sequence[Value], family: str) -> list[tuple[list[str], int, int]]:
    """(key type entry, bits, policy algorithm or 0) of a `psa_key_attributes_t` on the stack,
    when its key type is one PSA defines -- otherwise the memory is not read as attributes (a
    layout this build does not have, or nothing written)."""
    layout = mbedtls_tables.table("psa_key_attributes", family)
    types = mbedtls_tables.table("psa_key_type", family)
    if "type" not in layout or "bits" not in layout:
        return []
    out = []
    for value in values:
        for key_type in mem_field([value], layout["type"], 2):
            if str(key_type) not in types:
                continue
            bits = mem_field([value], layout["bits"], 2)
            alg = mem_field([value], layout["alg"], 4) if "alg" in layout else []
            out.append((types[str(key_type)], bits[0] if bits else 0, alg[0] if alg else 0))
    return out


def _attribute(part: str) -> FamilyDecoder:
    def decode(values: Sequence[Value], rules: RuleSet, family: str) -> list[Decoded]:
        out: list[Decoded] = []
        for (algorithm, curve_family), bits, alg in _attributes(values, family):
            if part == "algorithm":
                out.append(algorithm)
            elif part == "bits" and bits > 0:
                out.append(bits)
            elif part == "curve" and curve_family and bits:
                curves = mbedtls_tables.table("psa_curves", family).get(curve_family, {})
                if str(bits) in curves:
                    out.append(curves[str(bits)])
            elif part in ("hash_algorithm", "mode", "padding") and alg:
                entry = mbedtls_tables.table("psa_alg", family).get(str(alg), {})
                if part in entry:
                    out.append(entry[part])
        return out

    return decode


FAMILY_DECODERS: dict[str, FamilyDecoder] = {
    **{
        name: _enum(name)
        for name in (
            "mbedtls_md",
            "mbedtls_cipher_id",
            "mbedtls_mode",
            "mbedtls_padding",
            "mbedtls_ecp",
            "mbedtls_pk",
            "mbedtls_rsa_padding",
            "mbedtls_ssl_minor",
            "mbedtls_tls_version",
            "mbedtls_sha3",
            "mbedtls_lms",
        )
    },
    "mbedtls_cipher": _entry_field("mbedtls_cipher_type", "algorithm"),
    "mbedtls_cipher_mode": _entry_field("mbedtls_cipher_type", "mode"),
    "mbedtls_cipher_bits": _entry_field("mbedtls_cipher_type", "key_size"),
    "mbedtls_md_list": _enum_list("mbedtls_md"),
    "mbedtls_ecp_list": _enum_list("mbedtls_ecp"),
    "mbedtls_ssl_config_min": _ssl_config("min"),
    "mbedtls_ssl_config_max": _ssl_config("max"),
    "psa_alg": _entry_field("psa_alg", "algorithm"),
    "psa_alg_hash": _entry_field("psa_alg", "hash_algorithm"),
    "psa_alg_mode": _entry_field("psa_alg", "mode"),
    "psa_alg_padding": _entry_field("psa_alg", "padding"),
    "psa_key_type": lambda values, rules, family: [
        e[0] for e in _lookup("psa_key_type", family, _ints(values))
    ],
    "psa_attr_algorithm": _attribute("algorithm"),
    "psa_attr_bits": _attribute("bits"),
    "psa_attr_curve": _attribute("curve"),
    "psa_attr_hash": _attribute("hash_algorithm"),
    "psa_attr_mode": _attribute("mode"),
    "psa_attr_padding": _attribute("padding"),
}

PLAIN_DECODERS: dict[str, Callable[[Sequence[Value], RuleSet], list[Decoded]]] = {
    "tls_suite_id_list": tls_suite_id_list,
    "tls_group_id_list": tls_group_id_list,
}


def decoder(name: str) -> Callable[[Sequence[Value], RuleSet], list[Decoded]] | None:
    """`base:family` -> that family's decoder; a plain name -> one of `PLAIN_DECODERS`."""
    base, _, family = name.partition(":")
    if not family:
        return PLAIN_DECODERS.get(name)
    found = FAMILY_DECODERS.get(base)
    if found is None:
        return None
    return lambda values, rules: found(values, rules, family)
