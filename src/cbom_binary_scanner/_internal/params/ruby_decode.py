"""Decoders for Ruby call-site arguments (dossier 0034).

Ruby's openssl hands names to OpenSSL as Node's does (`node_openssl_name`). A digest may be a
name, a digest built in place (`OpenSSL::Digest.new("SHA256")`, `OpenSSL::Digest::SHA256.new`)
or its class. TLS versions are symbols / `OpenSSL::SSL::*_VERSION` constants
(`ext/openssl/ossl_ssl.c` maps `:TLS1_2` to `TLS1_2_VERSION`); RSA paddings are
`OpenSSL::PKey::RSA::*` constants whose values `lib/openssl/pkey.rb` defines
(`PKCS1_OAEP_PADDING = 4`), read into ruby_tables_generated.json.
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

_DIGEST_CLASS = re.compile(r"^(?:OpenSSL::)?Digest::(\w+)(?:\.new)?$")
# ossl_ssl.c's protocol names (TLS1, TLS1_1, ...; SSL3) -> the scanner's spelling.
_TLS = re.compile(r"^(?:OpenSSL::SSL::)?(TLS1(?:_[0-3])?|SSL[23])(?:_VERSION)?$")


def ruby_digest(values: Sequence[Value], rules: Any) -> list[Decoded]:
    from cbom_binary_scanner._internal.params.js_decode import node_openssl_name

    names: list[Value] = []
    for v in values:
        if isinstance(v.get("str"), str):
            names.append({"str": v["str"]})
        call = v.get("call") if isinstance(v.get("call"), str) else v.get("name")
        if not isinstance(call, str):
            continue
        if call == "OpenSSL::Digest.new":
            first = v.get("first")
            names += (
                [f for f in first if isinstance(f.get("str"), str)]
                if isinstance(first, list)
                else []
            )
        elif (m := _DIGEST_CLASS.match(call)) is not None:
            names.append({"str": m.group(1)})
    return node_openssl_name(names, rules)


def ruby_tls_version(values: Sequence[Value], rules: Any) -> list[Decoded]:
    out: list[Decoded] = []
    for v in values:
        text = v.get("symbol") or v.get("name") or v.get("str")
        m = _TLS.match(text) if isinstance(text, str) else None
        if m is None:
            continue
        token = m.group(1)
        if token.startswith("SSL"):
            out.append(f"SSL {token[3]}.0")
        else:
            out.append(f"TLS 1.{token[5] if len(token) > 4 else '0'}")
    return out


def ruby_rsa_padding(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """`OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING` -> its value (lib/openssl/pkey.rb: `= 4`, read
    into ruby_tables_generated.json) -> OpenSSL's padding of that value."""
    from cbom_binary_scanner._internal.params.decode import decode
    from cbom_binary_scanner._internal.params.js_decode import _c_rules

    table: dict[str, int] = _tables()["rsa_padding"]
    ints: list[Value] = [v for v in values if isinstance(v.get("int"), int)]
    for v in values:
        name = v.get("name")
        short = name.rsplit("::", 1)[-1] if isinstance(name, str) else ""
        if isinstance(name, str) and "RSA::" in name and short in table:
            ints.append({"int": table[short]})
    return decode("openssl_rsa_padding", ints, _c_rules())


_OVERRIDE: dict[str, Any] | None = None


def use_tables(tables: dict[str, Any] | None) -> None:
    global _OVERRIDE
    _OVERRIDE = tables
    _tables.cache_clear()


@cache
def _tables() -> dict[str, Any]:
    if _OVERRIDE is not None:
        return _OVERRIDE
    package = resources.files("cbom_binary_scanner._internal.params")
    loaded: dict[str, Any] = json.loads(
        package.joinpath("ruby_tables_generated.json").read_text(encoding="utf-8")
    )
    return loaded


RUBY_DECODERS: dict[str, Callable[[Sequence[Value], Any], list[Decoded]]] = {
    "ruby_digest": ruby_digest,
    "ruby_tls_version": ruby_tls_version,
    "ruby_rsa_padding": ruby_rsa_padding,
}
