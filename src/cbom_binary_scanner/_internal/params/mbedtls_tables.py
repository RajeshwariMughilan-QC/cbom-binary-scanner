"""mbedTLS / PSA Crypto numbers for the C parameter rules (dossier 0022).

The tables are generated from mbedTLS's headers, one per release *family* (releases that ship
the same shared-library sonames), by `scripts/generate_c_param_rules_mbedtls.py`, into
`mbedtls_tables_generated.json`. A family is what a binary's imports reveal:

    family_tags(["libmbedtls.so.21", "libmbedcrypto.so.16", "libc.so.6"])  # {"mbedtls-3.6"}

A rule decoder `mbedtls_md:mbedtls-3.6` reads that family's table; `mbedtls_md:any` the values
every vendored release agrees on, for a binary whose family is unknown.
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
    text = package.joinpath("mbedtls_tables_generated.json").read_text(encoding="utf-8")
    document: dict[str, Any] = json.loads(text)
    return document


def families() -> frozenset[str]:
    return frozenset(_document()["families"])


def table(name: str, family: str) -> dict[str, Any]:
    """One family's table (JSON keys are strings: `table("mbedtls_md", "any")["9"]`)."""
    by_family: dict[str, dict[str, Any]] = _document()["tables"].get(name, {})
    return by_family.get(family, {})


def tls_groups() -> dict[str, str]:
    """IANA supported-group code point (as a string) -> name."""
    groups: dict[str, str] = _document()["tls_groups"]
    return groups


def api(key: str) -> frozenset[str]:
    """The knowledge base's lists: `mbedtls_api`, `mbedtls_decisions`, `mbedtls_psa_api`,
    `mbedtls_psa_decisions`."""
    return frozenset(_document()[key])


def family_tags(libraries: Iterable[str]) -> frozenset[str]:
    """The release family a binary's imported libraries point to: the families consistent with
    every mbedTLS soname it imports. Empty when it imports none, or when they do not settle on
    exactly one family (then the `any` tables apply)."""
    sonames: dict[str, list[str]] = _document()["sonames"]
    candidates: set[str] | None = None
    for library in libraries:
        name = library.rsplit("/", 1)[-1]
        if name in sonames:
            found = set(sonames[name])
            candidates = found if candidates is None else candidates & found
    return frozenset(candidates) if candidates is not None and len(candidates) == 1 else frozenset()
