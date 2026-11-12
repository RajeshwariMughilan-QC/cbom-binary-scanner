"""libsodium and libargon2 tables for the C parameter rules (dossier 0026).

Generated from libsodium's headers and pwhash sources (every 1.0.x tag) and the Argon2 reference
headers by `scripts/generate_c_param_rules_sodium.py`, into `sodium_tables_generated.json`.
libsodium releases that ship the same `libsodium.so.N` form one *family*; a family's table holds
what its releases agree on, `any` what every release agrees on:

    table("libsodium-so23")["limits"]["crypto_pwhash_opslimit_interactive"]   # 2
    table("libsodium-so18")["limits"]["crypto_pwhash_opslimit_interactive"]   # 4 (Argon2i's)
    family_tags(["libsodium.so.23", "libc.so.6"])                            # {"libsodium-so23"}

A number written in the program (`crypto_pwhash_OPSLIMIT_INTERACTIVE` is a macro, compiled in as
2) needs no table; a limit *function* (`crypto_pwhash_opslimit_interactive()`) returns what the
library the program runs with defines.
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
    text = package.joinpath("sodium_tables_generated.json").read_text(encoding="utf-8")
    document: dict[str, Any] = json.loads(text)
    return document


def families() -> frozenset[str]:
    return frozenset(_document()["families"])


def table(family: str) -> dict[str, Any]:
    """`limits` (limit / alg function -> number) and `str_variant` (crypto_pwhash_str's Argon2
    variant), for one family or `any`."""
    found: dict[str, Any] = _document()["tables"].get(family, {})
    return found


def shared(key: str) -> dict[str, Any]:
    """Tables every release shares: `pwhash_algs` (crypto_pwhash_ALG_* -> variant),
    `argon2_types`, `argon2_versions`, `argon2_context` (field offsets by pointer size)."""
    found: dict[str, Any] = _document()[key]
    return found


def api(key: str) -> frozenset[str]:
    """The knowledge base's lists: `libsodium_api`, `libsodium_decisions`, `libargon2_api`,
    `libargon2_decisions`."""
    return frozenset(_document()[key])


def family_tags(libraries: Iterable[str]) -> frozenset[str]:
    """The family a binary's imported libsodium soname names; empty for none, or for several."""
    sonames: dict[str, list[str]] = _document()["sonames"]
    found = {f for library in libraries for f in sonames.get(library.rsplit("/", 1)[-1], [])}
    return frozenset(found) if len(found) == 1 else frozenset()
