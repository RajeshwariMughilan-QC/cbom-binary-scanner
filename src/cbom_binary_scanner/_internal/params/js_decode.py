"""Decoders for JavaScript call-site arguments (dossier 0034).

Node's `crypto` hands its names to OpenSSL (`createCipheriv("aes-256-gcm")` ->
`EVP_get_cipherbyname`, `createHash("sha256")` -> `EVP_get_digestbyname`), so they are spelled
as the scanner's own OpenSSL rules spell the matching getter (`openssl_name` with the C
rules): AES-256-GCM, SHA-256. `crypto.constants.RSA_*_PADDING` are OpenSSL's macros of the same
name. WebCrypto names are the W3C registry's ("AES-GCM", "RSASSA-PKCS1-v1_5").
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from functools import cache
from typing import Any

Value = dict[str, object]
Decoded = str | int

# Node's KeyType union (`generateKeyPair(type, ...)`) -> the scanner's names.
_KEY_TYPES = {
    "rsa": "RSA", "rsa-pss": "RSA-PSS", "dsa": "DSA", "ec": "EC", "ed25519": "Ed25519",
    "ed448": "Ed448", "x25519": "X25519", "x448": "X448", "dh": "DH",
    "hmac": "HMAC", "aes": "AES",  # generateKey(type, ...)
}  # fmt: skip
# WebCrypto registered algorithm names whose scanner spelling differs; others as written.
_WEBCRYPTO = {"RSASSA-PKCS1-V1_5": "RSA-PKCS1v15"}
_WEBCRYPTO_NAME = re.compile(
    r"^(AES-(GCM|CBC|CTR|KW)|RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|ECDH|HMAC|PBKDF2|HKDF|"
    r"Ed25519|Ed448|X25519|X448|SHA-(1|256|384|512))$",
    re.I,
)


@cache
def _c_rules() -> Any:
    from cbom_binary_scanner._internal.params.rules import load_rules

    return load_rules("c")


def _strs(values: Sequence[Value]) -> list[str]:
    return [v["str"] for v in values if isinstance(v.get("str"), str)]  # type: ignore[misc]


def node_openssl_name(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """A cipher / digest name Node passes to OpenSSL, spelled as the OpenSSL getter's rule."""
    from cbom_binary_scanner._internal.params.decode import openssl_name

    return openssl_name(values, _c_rules())


def node_sign_digest(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """`createSign("RSA-SHA256")` / `"sha256WithRSAEncryption"` / `"SHA256"`: the digest (Node
    uses the corresponding digest algorithm)."""
    names = []
    for text in _strs(values):
        m = re.fullmatch(r"(?:RSA-|ecdsa-with-)?(SHA[\w-]*?)(?:WithRSAEncryption)?", text, re.I)
        if m:
            names.append({"str": m.group(1)})
    return node_openssl_name(names, rules)


def node_key_type(values: Sequence[Value], rules: Any) -> list[Decoded]:
    return [_KEY_TYPES[t.lower()] for t in _strs(values) if t.lower() in _KEY_TYPES]


def node_rsa_padding(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """`crypto.constants.RSA_PKCS1_OAEP_PADDING` (OpenSSL's macro of that name) or its value."""
    from cbom_binary_scanner._internal.params.c_constants_generated import HEADER_CONSTANTS
    from cbom_binary_scanner._internal.params.decode import decode

    ints: list[Value] = []
    for v in values:
        name = v.get("name")
        if isinstance(name, str) and name.startswith("crypto.constants."):
            macro = name.rsplit(".", 1)[1]
            if isinstance(HEADER_CONSTANTS.get(macro), int):
                ints.append({"int": HEADER_CONSTANTS[macro]})
        elif isinstance(v.get("int"), int):
            ints.append(v)
    return decode("openssl_rsa_padding", ints, _c_rules())


def webcrypto_name(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """A WebCrypto registered algorithm name -> the scanner's spelling."""
    out: list[Decoded] = []
    for text in _strs(values):
        if _WEBCRYPTO_NAME.match(text):
            out.append(_WEBCRYPTO.get(text.upper(), text))
    return out


def _with_c_rules(name: str) -> Callable[[Sequence[Value], Any], list[Decoded]]:
    def decoder(values: Sequence[Value], rules: Any) -> list[Decoded]:
        from cbom_binary_scanner._internal.params.decode import decode

        return decode(name, values, _c_rules())

    return decoder


JS_DECODERS: dict[str, Callable[[Sequence[Value], Any], list[Decoded]]] = {
    "node_openssl_name": node_openssl_name,
    "node_sign_digest": node_sign_digest,
    "node_key_type": node_key_type,
    "node_rsa_padding": node_rsa_padding,
    "node_curve": _with_c_rules("openssl_curve_name"),
    "node_cipher_list": _with_c_rules("openssl_cipher_list"),
    "node_groups_list": _with_c_rules("openssl_groups_list"),
    "webcrypto_name": webcrypto_name,
}
