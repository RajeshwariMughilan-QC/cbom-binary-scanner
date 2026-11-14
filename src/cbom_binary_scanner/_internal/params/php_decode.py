"""Decoders for PHP call-site arguments (dossier 0034).

PHP's constants arrive by name (`{"name": "OPENSSL_PKCS1_OAEP_PADDING"}`). What each one is comes
from `php_tables_generated.json` (scripts/generate_php_param_rules.py): php-src's `@cvalue`
(the C macro a constant is: `RSA_PKCS1_OAEP_PADDING`, read as OpenSSL's value through the
scanner's header constants) and the manual's password algorithm constants. Digest and cipher
names go to OpenSSL as Node's do (`node_openssl_name`).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sequence
from functools import cache
from importlib import resources
from typing import Any

Value = dict[str, object]
Decoded = str | int

_OVERRIDE: dict[str, Any] | None = None


def use_tables(tables: dict[str, Any] | None) -> None:
    """The generator decodes the stubs' defaults with the tables it is about to write."""
    global _OVERRIDE
    _OVERRIDE = tables
    _tables.cache_clear()


@cache
def _tables() -> dict[str, Any]:
    if _OVERRIDE is not None:
        return _OVERRIDE
    package = resources.files("cbom_binary_scanner._internal.params")
    loaded: dict[str, Any] = json.loads(
        package.joinpath("php_tables_generated.json").read_text(encoding="utf-8")
    )
    return loaded


def _names(values: Sequence[Value]) -> list[str]:
    return [n.rsplit("\\", 1)[-1] for v in values if isinstance(n := v.get("name"), str)]


def _strs(values: Sequence[Value]) -> list[str]:
    return [s for v in values if isinstance(s := v.get("str"), str)]


def php_key_type(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """`OPENSSL_KEYTYPE_RSA` (php-src `@cvalue OPENSSL_KEYTYPE_RSA`) -> RSA."""
    from cbom_binary_scanner._internal.params.js_decode import node_key_type

    out: list[Decoded] = []
    for name in _names(values):
        m = re.fullmatch(r"OPENSSL_KEYTYPE_(\w+)", name)
        if m and _tables()["cvalue"].get(name):
            out.extend(node_key_type([{"str": m.group(1).lower()}], rules))
    return out


def php_rsa_padding(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """`OPENSSL_PKCS1_OAEP_PADDING` -> its `@cvalue` (`RSA_PKCS1_OAEP_PADDING`) -> OAEP."""
    from cbom_binary_scanner._internal.params.js_decode import node_rsa_padding

    macros = [_tables()["cvalue"].get(n) for n in _names(values)]
    return node_rsa_padding(
        [{"name": f"crypto.constants.{m}"} for m in macros if isinstance(m, str)], rules
    )


def php_openssl_algo(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """`OPENSSL_ALGO_SHA256` or a digest name ("sha256") -> the digest."""
    from cbom_binary_scanner._internal.params.js_decode import node_openssl_name

    names: list[Value] = []
    for name in _names(values):
        m = re.fullmatch(r"OPENSSL_ALGO_(\w+)", name)
        if m and _tables()["cvalue"].get(name):
            names.append({"str": m.group(1)})
    names += [{"str": s} for s in _strs(values)]
    return node_openssl_name(names, rules)


def php_password_algo(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """`PASSWORD_ARGON2ID` -> Argon2id (the manual's constants page)."""
    table: dict[str, str] = _tables()["password"]
    return [table[n] for n in _names(values) if n in table]


def _sodium(decoder: str) -> Callable[[Sequence[Value], Any], list[Decoded]]:
    """A `SODIUM_CRYPTO_*` constant -> its `@cvalue` macro (`crypto_pwhash_OPSLIMIT_INTERACTIVE`)
    -> libsodium's getter of that name in lower case, which returns it -> the libsodium decoder
    (unscoped); a number is passed as it is."""

    def decode(values: Sequence[Value], rules: Any) -> list[Decoded]:
        from cbom_binary_scanner._internal.params.decode import decode as run

        passed: list[Value] = [v for v in values if isinstance(v.get("int"), int)]
        for name in _names(values):
            macro = _tables()["cvalue"].get(name)
            if isinstance(macro, str) and macro.startswith("crypto_"):
                passed.append({"fn": macro.lower()})
        return run(decoder, passed, rules)

    return decode


# --- phpseclib 3 (dossier 0034, milestone 5) ---------------------------------------------------

# SymmetricKey::__construct's modes (its docblock: ecb, cbc, ctr, cfb, cfb8, ofb, ofb8, gcm;
# TripleDES adds cbc3 = cbc and 3cbc, inner-CBC triple DES, which names no standard mode).
_SECLIB_MODES = {"ecb": "ECB", "cbc": "CBC", "cbc3": "CBC", "ctr": "CTR", "cfb": "CFB",
                 "cfb8": "CFB8", "ofb": "OFB", "ofb8": "OFB8", "gcm": "GCM"}  # fmt: skip


@cache
def _library_tables() -> dict[str, Any]:
    package = resources.files("cbom_binary_scanner._internal.params")
    loaded: dict[str, Any] = json.loads(
        package.joinpath("php_library_tables_generated.json").read_text(encoding="utf-8")
    )
    return loaded


def phpseclib_rsa_padding(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """`RSA::ENCRYPTION_OAEP` -> OAEP, by each constant's docblock (read into
    php_library_tables_generated.json by scripts/generate_php_library_rules.py)."""
    table: dict[str, str] = _library_tables()["rsa_padding"]
    out: list[Decoded] = []
    for v in values:
        name = v.get("name")
        if isinstance(name, str) and name.lstrip("\\") in table:
            out.append(table[name.lstrip("\\")])
    return out


def phpseclib_mode(values: Sequence[Value], rules: Any) -> list[Decoded]:
    texts = [str(v["str"]).lower() for v in values if isinstance(v.get("str"), str)]
    return [_SECLIB_MODES[t] for t in texts if t in _SECLIB_MODES]


PHP_DECODERS: dict[str, Callable[[Sequence[Value], Any], list[Decoded]]] = {
    "php_key_type": php_key_type,
    "php_rsa_padding": php_rsa_padding,
    "php_openssl_algo": php_openssl_algo,
    "php_password_algo": php_password_algo,
    "php_sodium_limit": _sodium("sodium_limit:any"),
    "php_sodium_alg": _sodium("sodium_pwhash_alg:any"),
    "phpseclib_rsa_padding": phpseclib_rsa_padding,
    "phpseclib_mode": phpseclib_mode,
}
