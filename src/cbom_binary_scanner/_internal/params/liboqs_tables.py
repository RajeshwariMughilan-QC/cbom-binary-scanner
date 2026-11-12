"""liboqs identifier tables for the C parameter rules (dossier 0025).

Generated from liboqs's headers and algorithm docs, one table per soname *family* (releases that
ship the same `liboqs.so.N`), by `scripts/generate_c_param_rules_liboqs.py`, into
`liboqs_tables_generated.json`:

    table("liboqs-so5")["ML-KEM-768"]   # {"algorithm": "ML-KEM-768", "edition": "FIPS 203 draft"}
    family_tags(["liboqs.so.5", "libc.so.6"])   # {"liboqs-so5"}

`any` holds what every release with the identifier agrees on, for a binary whose soname is
unknown (a static link, an unversioned Windows DLL).
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from functools import cache
from importlib import resources
from typing import Any

ANY = "any"


@cache
def _document() -> dict[str, Any]:
    package = resources.files("cbom_binary_scanner._internal.params")
    text = package.joinpath("liboqs_tables_generated.json").read_text(encoding="utf-8")
    document: dict[str, Any] = json.loads(text)
    return document


def families() -> frozenset[str]:
    return frozenset(_document()["families"])


def table(family: str) -> dict[str, dict[str, str]]:
    """Identifier -> its fields, for one family (or `any`)."""
    found: dict[str, dict[str, str]] = _document()["tables"].get(family, {})
    return found


def api(key: str) -> frozenset[str]:
    """The knowledge base's lists: `liboqs_api`, `liboqs_decisions`."""
    return frozenset(_document()[key])


def family_tags(libraries: Iterable[str]) -> frozenset[str]:
    """The family a binary's imported liboqs soname names; empty for none, or for several."""
    sonames: dict[str, list[str]] = _document()["sonames"]
    found = {f for library in libraries for f in sonames.get(library.rsplit("/", 1)[-1], [])}
    return frozenset(found) if len(found) == 1 else frozenset()
