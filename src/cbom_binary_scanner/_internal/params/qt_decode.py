"""Qt enum numbers for the C++ parameter rules (dossier 0031).

`qt_tables_generated.json` (from `scripts/generate_cpp_param_rules_qt.py`) holds the numbers of
`QCryptographicHash::Algorithm`, `QSsl::SslProtocol` and `QSsl::KeyAlgorithm`, read from Qt 6.4's
headers -- which are not in the tree (LGPL / GPL): only these derived numbers are.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from functools import cache
from importlib import resources
from typing import Any

from cbom_binary_scanner._internal.params.rules import RuleSet

Value = dict[str, object]
Decoded = str | int
Decoder = Callable[[Sequence[Value], RuleSet], list[Decoded]]


@cache
def document() -> dict[str, Any]:
    package = resources.files("cbom_binary_scanner._internal.params")
    text = package.joinpath("qt_tables_generated.json").read_text(encoding="utf-8")
    loaded: dict[str, Any] = json.loads(text)
    return loaded


def _table(name: str) -> Decoder:
    def decode(values: Sequence[Value], rules: RuleSet) -> list[Decoded]:
        table: dict[str, str] = document()["tables"][name]
        return [table[str(v["int"])] for v in values if isinstance(v.get("int"), int)
                and str(v["int"]) in table]  # fmt: skip

    return decode


QT_DECODERS: dict[str, Decoder] = {
    "qt_hash": _table("hash"),
    "qt_ssl_protocol": _table("ssl_protocol"),
    "qt_key_algorithm": _table("key_algorithm"),
}
