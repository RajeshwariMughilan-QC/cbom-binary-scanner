"""Decoders for the liboqs rules (dossier 0025): an identifier string -> one of its fields.

A rule names the decoder with the soname family whose table applies, `liboqs_algorithm:liboqs-so5`
(`:any` -- what every release with the identifier agrees on). The value read is the `str` a
factory's argument points to (`OQS_KEM_new("ML-KEM-768")`). A string no vendored release
defines is still the program's choice: `liboqs_algorithm` reports it as written (inventory), the
other fields stay unread.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence

from cbom_binary_scanner._internal.params import liboqs_tables
from cbom_binary_scanner._internal.params.decode import Decoded, Value
from cbom_binary_scanner._internal.params.rules import RuleSet

_FIELDS = {
    "liboqs_algorithm": "algorithm",
    "liboqs_parameter_set": "parameter_set",
    "liboqs_edition": "edition",
    "liboqs_hash": "hash_algorithm",
}


def decoder(name: str) -> Callable[[Sequence[Value], RuleSet], list[Decoded]] | None:
    base, _, family = name.partition(":")
    field = _FIELDS.get(base)
    if field is None or not family:
        return None

    def decode(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
        known = liboqs_tables.table(family)
        out: list[Decoded] = []
        for value in values:
            text = value.get("str")
            if not isinstance(text, str):
                continue
            if text in known:
                if field in known[text]:
                    out.append(known[text][field])
            elif field == "algorithm":
                out.append(text)
        return out

    return decode
