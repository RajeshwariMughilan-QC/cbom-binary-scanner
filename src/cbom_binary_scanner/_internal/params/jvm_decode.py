"""Decoders for JVM (JCA / JSSE / Android) call-site arguments (dossier 0023).

JCA names carry several parameters in one string: `"AES/GCM/NoPadding"` is an algorithm, a mode
and a padding; `"PBKDF2WithHmacSHA256"` and `"SHA256withRSA"` name a hash; `"TLSv1.3"` a protocol.
Each decoder reads one of them from the same argument and returns nothing when the string does
not carry it, so a rule lists one argument under several fields. The spellings are the
scanner's (dossiers 0019-0021): PKCS7, OAEP, PSS, PKCS1v15, none; SHA-256; P-256; TLS 1.3.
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

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/+\-]{0,95}$")
# Asymmetric algorithms whose transformation's middle part ("RSA/ECB/...") is not a block mode.
_NO_MODE = frozenset({"RSA", "EC", "ECIES", "ELGAMAL", "DH", "ML-KEM", "MLKEM", "IES"})
_MODES = {
    "CBC": "CBC", "ECB": "ECB", "GCM": "GCM", "CTR": "CTR", "CCM": "CCM", "XTS": "XTS",
    "OCB": "OCB", "CTS": "CTS", "PCBC": "PCBC", "KW": "KW", "KWP": "KWP", "GCM-SIV": "GCM-SIV",
}  # fmt: skip
_PADDINGS = {
    "NOPADDING": "none", "PKCS5PADDING": "PKCS7", "PKCS7PADDING": "PKCS7",
    "PKCS1PADDING": "PKCS1v15", "ISO10126PADDING": "ISO10126", "ZEROBYTEPADDING": "zero",
    "ISO7816-4PADDING": "ISO7816-4", "X923PADDING": "X9.23",
}  # fmt: skip
_HASH = r"(SHA3-?\d{3}|SHA-?512/2(?:24|56)|SHA-?\d{1,3}|MD[245]|RIPEMD-?\d{3}|SM3)"
_HASH_IN_NAME = (
    re.compile(rf"^Hmac{_HASH}$", re.I),  # Mac / KeyGenerator: HmacSHA256
    re.compile(rf"^PBKDF2WithHmac{_HASH}$", re.I),  # SecretKeyFactory: PBKDF2WithHmacSHA1
    re.compile(
        rf"^PBEWith(?:Hmac)?{_HASH}And", re.I
    ),  # PBEWithMD5AndDES, PBEWithHmacSHA256AndAES_256
    re.compile(rf"^{_HASH}with", re.I),  # Signature: SHA256withRSA, SHA384withECDSA
    re.compile(rf"OAEPWith{_HASH}And", re.I),  # Cipher: RSA/ECB/OAEPWithSHA-256AndMGF1Padding
)
_NIST = {
    "SECP256R1": "P-256", "PRIME256V1": "P-256", "P-256": "P-256", "NISTP256": "P-256",
    "SECP384R1": "P-384", "P-384": "P-384", "NISTP384": "P-384",
    "SECP521R1": "P-521", "P-521": "P-521", "NISTP521": "P-521",
    "SECP224R1": "P-224", "P-224": "P-224", "X25519": "X25519", "X448": "X448",
    "ED25519": "Ed25519", "ED448": "Ed448",
}  # fmt: skip
_PROTOCOLS = {
    "TLSV1.3": "TLS 1.3", "TLSV1.2": "TLS 1.2", "TLSV1.1": "TLS 1.1", "TLSV1": "TLS 1.0",
    "SSLV3": "SSL 3.0", "SSLV2HELLO": "SSL 2.0 hello", "DTLSV1.2": "DTLS 1.2",
    "DTLSV1.0": "DTLS 1.0", "DTLSV1.3": "DTLS 1.3",
    # SSLContext.getInstance("TLS"): the provider's enabled versions, not one version.
    "TLS": "provider default", "SSL": "provider default", "DTLS": "provider default",
    "DEFAULT": "provider default",
}  # fmt: skip


def _strs(values: Sequence[Value]) -> list[str]:
    texts = [v["str"] for v in values if isinstance(v.get("str"), str)]
    return [t for t in texts if isinstance(t, str) and _NAME.match(t)]


def _hash_name(text: str) -> str:
    """`SHA256` / `sha-256` -> SHA-256; `SHA1` -> SHA-1; `SHA512/256` -> SHA-512/256;
    `SHA3-256` -> SHA3-256. SHA-3 is always written with its hyphen (`SHA384` is SHA-384)."""
    if text.upper().startswith("SHA3-"):
        return f"SHA3-{text[5:]}"
    t = text.upper().replace("-", "")
    if t.startswith("SHA512/"):
        return f"SHA-512/{t[7:]}"
    if t.startswith("SHA"):
        return "SHA-1" if t[3:] in ("1", "") else f"SHA-{t[3:]}"
    if t.startswith("RIPEMD"):
        return f"RIPEMD-{t[6:]}"
    return t


def jca_algorithm(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """A JCA algorithm or transformation: the algorithm part, as the JCA names it (`DESede`, the
    same name the call's identification finding carries)."""
    return [s.split("/", 1)[0] for s in _strs(values)]


def jca_mode(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """`AES/GCM/NoPadding` -> GCM; `CFB8` -> CFB. Not for RSA-style names, whose `ECB` is not a
    mode, nor for a transformation without one."""
    out: list[Decoded] = []
    for s in _strs(values):
        parts = s.split("/")
        if len(parts) < 2 or parts[0].upper() in _NO_MODE:
            continue
        mode = (
            re.sub(r"\d+$", "", parts[1].upper())
            if parts[1][:3].upper() in ("CFB", "OFB")
            else parts[1].upper()
        )
        if mode in _MODES or mode in ("CFB", "OFB"):
            out.append(_MODES.get(mode, mode))
    return out


def jca_padding(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """A transformation's padding (`PKCS5Padding` -> PKCS7, `OAEPWith...` -> OAEP), or the one a
    signature name fixes (`SHA256withRSA` -> PKCS1v15, `.../PSS`, `RSASSA-PSS` -> PSS)."""
    out: list[Decoded] = []
    for s in _strs(values):
        parts = s.split("/")
        if len(parts) >= 3:
            padding = parts[2].upper()
            out.extend(
                ["OAEP"]
                if padding.startswith("OAEP")
                else [_PADDINGS[padding]]
                if padding in _PADDINGS
                else []
            )
        elif re.search(r"withRSA(/PSS|andMGF1)$|^RSASSA-PSS$", s, re.I):
            out.append("PSS")
        elif re.search(r"withRSA$", s, re.I):
            out.append("PKCS1v15")
    return out


def jca_hash(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """The hash a compound name fixes: HmacSHA256, PBKDF2WithHmacSHA1, PBEWithMD5AndDES,
    SHA256withRSA, OAEPWithSHA-256AndMGF1Padding. A plain digest name (`SHA-256`) is the
    algorithm, not a separate hash: nothing."""
    out: list[Decoded] = []
    for s in _strs(values):
        for pattern in _HASH_IN_NAME:
            if (m := pattern.search(s)) is not None:
                out.append(_hash_name(m.group(1)))
                break
    return out


def jca_hash_static(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """The hash an enum constant's name fixes, when the argument is a `getstatic` of it
    (`Pbkdf2PasswordEncoder$SecretKeyFactoryAlgorithm.PBKDF2WithHmacSHA256` -> SHA-256). The
    rule's argument position has the enum's type, so the constant's name is the JCA name the
    enum wraps; it is read as `jca_hash` reads a string. Anything else: nothing."""
    names = [s.rsplit(".", 1)[-1] for v in values if isinstance(s := v.get("sym"), str)]
    return jca_hash([{"str": n} for n in names], rules)


@cache
def _enum_strings() -> dict[str, str]:
    """`owner/Class$Enum.CONSTANT` -> the string the constant wraps, read from each library's
    enum declaration by scripts/generate_jvm_param_rules_libs.py (dossier 0033)."""
    package = resources.files("cbom_binary_scanner._internal.params")
    text = package.joinpath("jvm_lib_tables_generated.json").read_text(encoding="utf-8")
    table: dict[str, str] = json.loads(text)["enum_strings"]
    return table


@cache
def _tables() -> dict[str, Any]:
    package = resources.files("cbom_binary_scanner._internal.params")
    text = package.joinpath("jvm_lib_tables_generated.json").read_text(encoding="utf-8")
    loaded: dict[str, Any] = json.loads(text)
    return loaded


def _tink(field: str) -> Callable[[Sequence[Value], Any], list[Decoded]]:
    """A Tink template name (`KeyTemplates.get("AES256_GCM")`) or Predefined constant
    (`PredefinedAeadParameters.AES256_GCM`): one field of what its parameters builder sets,
    read from Tink's sources by scripts/generate_jvm_param_rules_libs.py (dossier 0033)."""

    def decode(values: Sequence[Value], rules: Any) -> list[Decoded]:
        tink = _tables()["tink"]
        out: list[Decoded] = []
        for v in values:
            text, sym = v.get("str"), v.get("sym")
            entry = (
                tink["names"].get(text)
                if isinstance(text, str)
                else tink["constants"].get(sym)
                if isinstance(sym, str)
                else None
            )
            if entry is not None and field in entry:
                out.append(entry[field])
        return out

    return decode


def _static_strings(values: Sequence[Value]) -> list[Value]:
    table = _enum_strings()
    return [{"str": table[s]} for v in values if isinstance(s := v.get("sym"), str) and s in table]


def static_jca_mode(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """An enum constant that wraps a transformation (`AesBytesEncryptor.CipherAlgorithm.GCM`
    is "AES/GCM/NoPadding"): its mode. A constant not in the generated table: nothing."""
    return jca_mode(_static_strings(values), rules)


def jose_alg_static(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """A JOSE algorithm constant (Nimbus `JWSAlgorithm.RS256`, which wraps "RS256"): named as
    Python's `jose_alg` names the string."""
    from cbom_binary_scanner._internal.params.python_decode import jose_alg

    return jose_alg(_static_strings(values), rules)


def static_jca_padding(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """As `static_jca_mode`, the transformation's padding."""
    return jca_padding(_static_strings(values), rules)


def jca_curve(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """`secp256r1` / `prime256v1` / `NIST P-256` -> P-256; other curves as written."""
    return [
        _NIST.get(s.upper().replace("NIST ", "NIST").replace(" ", ""), s) for s in _strs(values)
    ]


def jca_tls_protocol(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """`TLSv1.3` -> TLS 1.3; `TLS` (SSLContext) -> provider default; unknown names: nothing."""
    return [_PROTOCOLS[s.upper()] for s in _strs(values) if s.upper() in _PROTOCOLS]


def jca_cipher_suites(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """Suite names a JSSE call enables, as written (they are IANA names)."""
    return [s for s in _strs(values) if s.startswith(("TLS_", "SSL_"))]


def jca_mode_name(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """A bare block-mode token (Android `KeyProperties.BLOCK_MODE_GCM` is "GCM")."""
    return [_MODES[s.upper()] for s in _strs(values) if s.upper() in _MODES]


_PADDING_TOKENS = {**_PADDINGS, "OAEPPADDING": "OAEP", "PSS": "PSS", "PKCS1": "PKCS1v15"}


def jca_padding_name(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """A bare padding token (Android `ENCRYPTION_PADDING_PKCS7` "PKCS7Padding",
    `SIGNATURE_PADDING_RSA_PSS` "PSS")."""
    return [_PADDING_TOKENS[s.upper()] for s in _strs(values) if s.upper() in _PADDING_TOKENS]


_DIGEST = re.compile(rf"^{_HASH}$", re.I)


def jca_hash_name(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """A bare digest name (Android `KeyProperties.DIGEST_SHA256` is "SHA-256")."""
    return [_hash_name(s) for s in _strs(values) if _DIGEST.match(s)]


# XML signature algorithm URIs (W3C xmldsig / xmldsig-more / xmlenc): the fragment names it.
_XMLDSIG_URI = re.compile(r"^https?://www\.w3\.org/[\w/.\-]+#([\w\-]+)$")
_XMLDSIG_HASH = re.compile(rf"(?:^|-){_HASH}$", re.I)


def _uri_fragments(values: Sequence[Value]) -> list[str]:
    texts = [v["str"] for v in values if isinstance(v.get("str"), str)]
    return [m.group(1) for t in texts if isinstance(t, str) and (m := _XMLDSIG_URI.match(t))]


def xmldsig_algorithm(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """`...xmldsig-more#rsa-sha256` -> RSA-SHA256 (the signature algorithm, as the URI names it)."""
    return [f.upper() for f in _uri_fragments(values)]


def xmldsig_digest(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """The hash a signature or digest URI names: `#rsa-sha256` / `xmlenc#sha256` -> SHA-256."""
    out: list[Decoded] = []
    for fragment in _uri_fragments(values):
        if (m := _XMLDSIG_HASH.search(fragment)) is not None:
            out.append(_hash_name(m.group(1)))
    return out


JVM_DECODERS: dict[str, Callable[[Sequence[Value], Any], list[Decoded]]] = {
    "xmldsig_algorithm": xmldsig_algorithm,
    "xmldsig_digest": xmldsig_digest,
    "jca_mode_name": jca_mode_name,
    "jca_padding_name": jca_padding_name,
    "jca_hash_name": jca_hash_name,
    "jca_algorithm": jca_algorithm,
    "jca_mode": jca_mode,
    "jca_padding": jca_padding,
    "jca_hash": jca_hash,
    "jca_hash_static": jca_hash_static,
    "static_jca_mode": static_jca_mode,
    "static_jca_padding": static_jca_padding,
    "jose_alg_static": jose_alg_static,
    "tink_algorithm": _tink("algorithm"),
    "tink_key_size": _tink("key_size"),
    "tink_mode": _tink("mode"),
    "tink_padding": _tink("padding"),
    "tink_hash_algorithm": _tink("hash_algorithm"),
    "tink_curve": _tink("curve"),
    "tink_tag_size": _tink("tag_size"),
    "tink_nonce_size": _tink("nonce_size"),
    "tink_salt_size": _tink("salt_size"),
    "jca_curve": jca_curve,
    "jca_tls_protocol": jca_tls_protocol,
    "jca_cipher_suites": jca_cipher_suites,
}
