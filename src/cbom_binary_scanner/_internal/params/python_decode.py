"""Decoders for Python call-site arguments (dossier 0024).

`python/facts.py` reports each argument as what it statically is:

    {"int": 2048}  {"str": "sha256"}  {"len": 16}  {"bool": true}  {"none": true}
    {"name": "Crypto.Cipher.AES.MODE_GCM"}   a dotted constant (an attribute chain on a module)
    {"site": 17}, {"call": "cryptography.hazmat.primitives.hashes.SHA256"}   an object a call made

A decoder keeps only the kinds that can mean its parameter. A dotted constant is read through
the knowledge base's constants table (`python_constants.csv`, written as code spells it:
`AES.MODE_GCM`), matched on the longest dotted suffix of the resolved name; an object through
the rule of the call that made it (`modes.GCM(iv)` is GCM because its rule implies it). Spellings
are the scanner's (dossiers 0019-0023): SHA-256, P-256, GCM, TLS 1.2.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from functools import cache
from typing import Any

from cbom_binary_scanner._internal.params.python_api_generated import PYTHON_CONSTANTS

Value = dict[str, object]
Decoded = str | int

_HASHES = {
    "md4": "MD4", "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256",
    "sha384": "SHA-384", "sha512": "SHA-512", "sha512_224": "SHA-512/224",
    "sha512_256": "SHA-512/256", "sha3_224": "SHA3-224", "sha3_256": "SHA3-256",
    "sha3_384": "SHA3-384", "sha3_512": "SHA3-512", "shake_128": "SHAKE128",
    "shake_256": "SHAKE256", "shake128": "SHAKE128", "shake256": "SHAKE256",
    "blake2b": "BLAKE2b", "blake2s": "BLAKE2s", "ripemd160": "RIPEMD-160", "sm3": "SM3",
    "keccak": "Keccak",
}  # fmt: skip
_HASH_NAMES = frozenset(_HASHES.values()) | {"BLAKE2b-512", "BLAKE2s-256"}
_CURVES = {
    "P256": "P-256", "SECP256R1": "P-256", "PRIME256V1": "P-256", "NISTP256": "P-256",
    "P384": "P-384", "SECP384R1": "P-384", "NISTP384": "P-384",
    "P521": "P-521", "SECP521R1": "P-521", "NISTP521": "P-521",
    "P224": "P-224", "SECP224R1": "P-224", "NISTP224": "P-224",
    "P192": "P-192", "SECP192R1": "P-192", "PRIME192V1": "P-192", "NISTP192": "P-192",
    "SECP256K1": "secp256k1", "ED25519": "Ed25519", "ED448": "Ed448",
    "X25519": "X25519", "X448": "X448", "CURVE25519": "X25519",
    "BRAINPOOLP256R1": "brainpoolP256r1", "BRAINPOOLP384R1": "brainpoolP384r1",
    "BRAINPOOLP512R1": "brainpoolP512r1",
}  # fmt: skip
_MODES = frozenset(
    {"ECB", "CBC", "CFB", "CFB8", "OFB", "CTR", "GCM", "CCM", "EAX", "SIV", "OCB", "XTS",
     "OPENPGP", "GCM-SIV", "KW", "KWP"}
)  # fmt: skip
_TLS = {
    "SSLV2": "SSL 2.0", "SSLV3": "SSL 3.0", "TLSV1": "TLS 1.0", "TLSV1.0": "TLS 1.0",
    "TLSV1.1": "TLS 1.1", "TLSV1.2": "TLS 1.2", "TLSV1.3": "TLS 1.3", "TLS1": "TLS 1.0",
    "TLS1.0": "TLS 1.0", "TLS1.1": "TLS 1.1", "TLS1.2": "TLS 1.2", "TLS1.3": "TLS 1.3",
    "SSL3": "SSL 3.0", "DTLSV1.2": "DTLS 1.2",
}  # fmt: skip
# pyOpenSSL / M2Crypto spell versions as constants the KB table does not list.
_TLS_SUFFIXES = (
    (re.compile(r"(?:^|\.)TLS1_3_VERSION$"), "TLS 1.3"),
    (re.compile(r"(?:^|\.)TLS1_2_VERSION$"), "TLS 1.2"),
    (re.compile(r"(?:^|\.)TLS1_1_VERSION$"), "TLS 1.1"),
    (re.compile(r"(?:^|\.)TLS1_VERSION$"), "TLS 1.0"),
    (re.compile(r"(?:^|\.)SSL3_VERSION$"), "SSL 3.0"),
    (re.compile(r"(?:^|\.)TLSv1_2_METHOD$"), "TLS 1.2"),
    (re.compile(r"(?:^|\.)TLSv1_1_METHOD$"), "TLS 1.1"),
    (re.compile(r"(?:^|\.)TLSv1_METHOD$"), "TLS 1.0"),
    (re.compile(r"(?:^|\.)SSLv3_METHOD$"), "SSL 3.0"),
)
# JOSE "alg" / "enc" names (RFC 7518, RFC 8037, RFC 8812) -> the scanner's algorithm names.
_JOSE = {
    "HS256": "HMAC-SHA-256", "HS384": "HMAC-SHA-384", "HS512": "HMAC-SHA-512",
    "RS256": "RSA-SHA-256", "RS384": "RSA-SHA-384", "RS512": "RSA-SHA-512",
    "PS256": "RSA-PSS-SHA-256", "PS384": "RSA-PSS-SHA-384", "PS512": "RSA-PSS-SHA-512",
    "ES256": "ECDSA-P-256-SHA-256", "ES384": "ECDSA-P-384-SHA-384",
    "ES512": "ECDSA-P-521-SHA-512", "ES256K": "ECDSA-secp256k1-SHA-256", "EDDSA": "EdDSA",
    "ED25519": "Ed25519", "ED448": "Ed448",
    "RSA1_5": "RSA-PKCS1v15", "RSA-OAEP": "RSA-OAEP", "RSA-OAEP-256": "RSA-OAEP-SHA-256",
    "A128KW": "AES-128-KW", "A192KW": "AES-192-KW", "A256KW": "AES-256-KW", "DIR": "direct",
    "ECDH-ES": "ECDH-ES", "A128GCM": "AES-128-GCM", "A192GCM": "AES-192-GCM",
    "A256GCM": "AES-256-GCM", "A128CBC-HS256": "AES-128-CBC-HMAC-SHA-256",
    "A256CBC-HS512": "AES-256-CBC-HMAC-SHA-512", "NONE": "none",
}  # fmt: skip
_MECHANISM = re.compile(r"^[A-Za-z][A-Za-z0-9+_\-]{1,63}$")


def _ints(values: Sequence[Value], kind: str = "int") -> list[int]:
    return [v[kind] for v in values if isinstance(v.get(kind), int)]  # type: ignore[misc]


def _strs(values: Sequence[Value], kind: str = "str") -> list[str]:
    return [v[kind] for v in values if isinstance(v.get(kind), str)]  # type: ignore[misc]


def _tuple_strs(values: Sequence[Value]) -> list[str]:
    """The strings of a tuple / list constant (`{"tuple": [[{"str": ...}], ...]}`)."""
    out: list[str] = []
    for value in values:
        items = value.get("tuple")
        for element in items if isinstance(items, list) else []:
            if isinstance(element, list):
                out.extend(_strs(element))
    return out


def constant(name: str) -> str | None:
    """What a dotted constant stands for: the longest suffix of two or more parts the KB lists
    (`Crypto.Cipher.AES.MODE_GCM` -> `AES.MODE_GCM` -> GCM)."""
    parts = name.split(".")
    for start in range(len(parts) - 1):
        found = PYTHON_CONSTANTS.get(".".join(parts[start:]))
        if found is not None:
            return found
    return None


def _rule_values(call: str, rules: Any, want: Callable[[str, str], str | None]) -> list[str]:
    """What the rules for the call that made an object say about it: `want(field, value)`
    picks from each rule's algorithm (`field` "algorithm") and implied values."""
    out = []
    for rule in rules.for_symbol(call):
        if rule.algorithm and (found := want("algorithm", rule.algorithm)) is not None:
            out.append(found)
        for field, value in rule.implies:
            if (found := want(field, value)) is not None:
                out.append(found)
    return out


def _hash_name(text: str) -> str | None:
    key = re.sub(r"[^a-z0-9_]", "", text.lower().replace("-", "_").replace("/", "_"))
    key = key.removeprefix("openssl_")
    if key in _HASHES:
        return _HASHES[key]
    compact = key.replace("_", "")
    return next((v for k, v in _HASHES.items() if k.replace("_", "") == compact), None)


def py_int(values: Sequence[Value], rules: Any) -> list[Decoded]:
    return list(_ints(values))


def py_len(values: Sequence[Value], rules: Any) -> list[Decoded]:
    return list(_ints(values, "len"))


def py_symbol(values: Sequence[Value], rules: Any) -> list[Decoded]:
    return [found for name in _strs(values, "name") if (found := constant(name)) is not None]


def py_hash(values: Sequence[Value], rules: Any) -> list[Decoded]:
    out: list[Decoded] = []
    for text in _strs(values):
        if (found := _hash_name(text)) is not None:
            out.append(found)
    for name in _strs(values, "name"):
        found = constant(name)
        if found in _HASH_NAMES:
            out.append(found)
        else:
            out.extend(
                _rule_values(
                    name, rules, lambda f, v: v if f == "algorithm" and v in _HASH_NAMES else None
                )
            )
    for call in _strs(values, "call"):
        out.extend(
            _rule_values(
                call, rules, lambda f, v: v if f == "algorithm" and v in _HASH_NAMES else None
            )
        )
    return out


def _curve(text: str) -> str | None:
    return _CURVES.get(re.sub(r"[^A-Z0-9]", "", text.upper()))


def py_curve(values: Sequence[Value], rules: Any) -> list[Decoded]:
    out: list[Decoded] = []
    for text in _strs(values):
        if (found := _curve(text)) is not None:
            out.append(found)
    for name in _strs(values, "name"):
        found = constant(name)
        if found is not None and (curve := _curve(found)) is not None:
            out.append(curve)
        elif (curve := _curve(name.rsplit(".", 1)[-1])) is not None:
            out.append(curve)  # ecdsa.NIST256p, ecdsa.curves.SECP256k1 (a curve object)
    for call in _strs(values, "call"):
        out.extend(
            _rule_values(
                call, rules, lambda f, v: _curve(v) if f in ("curve", "algorithm") else None
            )
        )
    return out


def py_mode(values: Sequence[Value], rules: Any) -> list[Decoded]:
    out: list[Decoded] = []
    for name in _strs(values, "name"):
        found = constant(name)
        last = name.rsplit(".", 1)[-1]
        if found in _MODES:
            out.append(found)
        elif last.startswith("MODE_") and last[5:] in _MODES:
            out.append(last[5:])  # PyCryptodome's <Cipher>.MODE_<mode>, for a cipher the KB omits
    for call in _strs(values, "call"):
        out.extend(_rule_values(call, rules, lambda f, v: v if f == "mode" else None))
    return out


def py_object(values: Sequence[Value], rules: Any) -> list[Decoded]:
    out: list[Decoded] = []
    for call in _strs(values, "call"):
        out.extend(_rule_values(call, rules, lambda f, v: v if f == "algorithm" else None))
    return out


def _tls(text: str) -> str | None:
    return _TLS.get(re.sub(r"[^A-Z0-9.]", "", text.upper().replace("_", ".")))


def py_tls(values: Sequence[Value], rules: Any) -> list[Decoded]:
    out: list[Decoded] = []
    for name in _strs(values, "name"):
        found = constant(name)
        if found is not None and (version := _tls(found)) is not None:
            out.append(version)
            continue
        for pattern, version_name in _TLS_SUFFIXES:
            if pattern.search(name):
                out.append(version_name)
                break
    for text in _strs(values):
        if (version := _tls(text)) is not None:
            out.append(version)
    return out


def jose_alg(values: Sequence[Value], rules: Any) -> list[Decoded]:
    texts = _strs(values)
    texts += [found for name in _strs(values, "name") if (found := constant(name)) is not None]
    texts += _tuple_strs(values)  # algorithms=["RS256"]: a list of candidates
    return [_JOSE[t.upper()] for t in texts if t.upper() in _JOSE]


def oqs_mechanism(values: Sequence[Value], rules: Any) -> list[Decoded]:
    return [t for t in _strs(values) if _MECHANISM.match(t)]


def py_name(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """A library's own algorithm name, as written (`schemes=["bcrypt"]`, `key_type="RSA"`):
    a string, or each string of a tuple / list."""
    texts = _strs(values) + _tuple_strs(values)
    return [t for t in texts if _MECHANISM.match(t)]


@cache
def _decoders() -> dict[str, Callable[[Sequence[Value], Any], list[Decoded]]]:
    return {
        "py_int": py_int,
        "py_len": py_len,
        "py_symbol": py_symbol,
        "py_hash": py_hash,
        "py_curve": py_curve,
        "py_mode": py_mode,
        "py_object": py_object,
        "py_tls": py_tls,
        "jose_alg": jose_alg,
        "oqs_mechanism": oqs_mechanism,
        "py_name": py_name,
    }


PYTHON_DECODERS = _decoders()
