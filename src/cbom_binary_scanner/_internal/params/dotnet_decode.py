"""Decoders for .NET call-site arguments (dossier 0023).

.NET passes most choices as enum values (`CipherMode.CBC` is the constant 1, `SslProtocols.Tls12`
3072) or as static properties the facts record by name (`HashAlgorithmName.SHA256` -> "SHA256",
`RSASignaturePadding.Pss` -> "Pss", `ECCurve.NamedCurves.nistP256` -> "nistP256"). Enum numbers
are dotnet/runtime's (MIT), `System.Security.Cryptography` and `System.Security.Authentication`.
Spellings are the scanner's, as for the JVM (`jvm_decode.py`): SHA-256, P-256, PKCS7, TLS 1.2.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from typing import Any

from cbom_binary_scanner._internal.managed.dotnet_parameters import FACTORY_TYPES

Value = dict[str, object]
Decoded = str | int

# CipherMode and PaddingMode.
_CIPHER_MODES = {1: "CBC", 2: "ECB", 3: "OFB", 4: "CFB", 5: "CTS"}
_PADDING_MODES = {1: "none", 2: "PKCS7", 3: "zero", 4: "X9.23", 5: "ISO10126"}
# SslProtocols / SecurityProtocolType flags (same numbers). 0 is "None" / "SystemDefault": the
# operating system's choice; Default (240 = Ssl3 | Tls) is obsolete but still a set of flags.
_TLS_FLAGS = (
    (12, "SSL 2.0"), (48, "SSL 3.0"), (192, "TLS 1.0"), (768, "TLS 1.1"), (3072, "TLS 1.2"),
    (12288, "TLS 1.3"),
)  # fmt: skip
_HASHES = {
    "MD5": "MD5", "SHA1": "SHA-1", "SHA256": "SHA-256", "SHA384": "SHA-384",
    "SHA512": "SHA-512", "SHA3_256": "SHA3-256", "SHA3_384": "SHA3-384", "SHA3_512": "SHA3-512",
}  # fmt: skip
# ECCurve.NamedCurves properties and the friendly names / OIDs CreateFromFriendlyName takes.
_CURVES = {
    "NISTP256": "P-256", "SECP256R1": "P-256", "PRIME256V1": "P-256", "ECDSA_P256": "P-256",
    "1.2.840.10045.3.1.7": "P-256",
    "NISTP384": "P-384", "SECP384R1": "P-384", "ECDSA_P384": "P-384", "1.3.132.0.34": "P-384",
    "NISTP521": "P-521", "SECP521R1": "P-521", "ECDSA_P521": "P-521", "1.3.132.0.35": "P-521",
}  # fmt: skip
_BRAINPOOL = re.compile(r"^brainpoolP\d{3}[rt]1$", re.I)
# CryptoConfig names (dotnet/runtime CryptoConfig.cs) -> the class they make, named as the
# scanner's .NET identification names it (`FACTORY_TYPES`: SHA256, TripleDES, HMAC-SHA256).
_CONFIG_CLASSES = {
    "SHA": "SHA1", "SHA-1": "SHA1", "SHA-256": "SHA256", "SHA-384": "SHA384", "SHA-512": "SHA512",
    "3DES": "TripleDES", "TRIPLE DES": "TripleDES", "SYSTEM.SECURITY.CRYPTOGRAPHY.AES": "Aes",
}  # fmt: skip
_CONFIG_NAMES = {
    **{name.upper(): algorithm for name, algorithm in FACTORY_TYPES.items()},
    **{name: FACTORY_TYPES[cls] for name, cls in _CONFIG_CLASSES.items()},
}


def _strs(values: Sequence[Value]) -> list[str]:
    return [s for v in values if isinstance(s := v.get("str"), str)]


def _ints(values: Sequence[Value], kind: str = "int") -> list[int]:
    return [n for v in values if isinstance(n := v.get(kind), int)]


def dotnet_hash_name(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """A `HashAlgorithmName` (or a hash name string, `PasswordDeriveBytes`'s): SHA256 -> SHA-256."""
    return [_HASHES[s.upper()] for s in _strs(values) if s.upper() in _HASHES]


def dotnet_curve(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """A named curve: nistP256 / ECDSA_P256 / its OID -> P-256; brainpool curves as written.
    Nothing for other strings (`ECDsa.Create("ECDsa")` names the class, not a curve)."""
    out: list[Decoded] = []
    for s in _strs(values):
        if s.upper() in _CURVES:
            out.append(_CURVES[s.upper()])
        elif _BRAINPOOL.match(s):
            out.append(s)
    return out


def dotnet_cipher_mode(values: Sequence[Value], rules: Any) -> list[Decoded]:
    return [_CIPHER_MODES[n] for n in _ints(values) if n in _CIPHER_MODES]


def dotnet_padding_mode(values: Sequence[Value], rules: Any) -> list[Decoded]:
    return [_PADDING_MODES[n] for n in _ints(values) if n in _PADDING_MODES]


def dotnet_rsa_padding(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """`RSAEncryptionPadding.Pkcs1` / `RSASignaturePadding.Pkcs1` -> PKCS1v15; `OaepSHA256`
    -> OAEP; `Pss` -> PSS."""
    out: list[Decoded] = []
    for s in _strs(values):
        if s == "Pkcs1":
            out.append("PKCS1v15")
        elif s.startswith("Oaep"):
            out.append("OAEP")
        elif s == "Pss":
            out.append("PSS")
    return out


def dotnet_oaep_hash(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """The hash an `RSAEncryptionPadding.OaepSHA256` names (OaepSHA1 -> SHA-1)."""
    out: list[Decoded] = []
    for s in _strs(values):
        if s.startswith("Oaep") and s[4:].upper() in _HASHES:
            out.append(_HASHES[s[4:].upper()])
    return out


def dotnet_tls_protocols(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """`SslProtocols` / `SecurityProtocolType` flags -> each version they enable; 0 (None,
    SystemDefault) -> the operating system's default."""
    out: list[Decoded] = []
    for n in _ints(values):
        if n == 0:
            out.append("system default")
        else:
            out.extend(name for bit, name in _TLS_FLAGS if n & bit == bit)
    return list(dict.fromkeys(out))


def dotnet_length(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """A size given either as a count (`GetBytes(32)`, `new Rfc2898DeriveBytes(pwd, 16, ...)`)
    or as an array of that length (`GetBytes(new byte[32])`, a salt `byte[16]`)."""
    return [n for n in _ints(values) + _ints(values, "len") if n > 0]


def dotnet_algorithm_name(values: Sequence[Value], rules: Any) -> list[Decoded]:
    """A `CryptoConfig.CreateFromName` name -> the algorithm of the class it makes ("SHA-256"
    and "SHA256" -> SHA256, "3DES" -> TripleDES)."""
    return [_CONFIG_NAMES[s.upper()] for s in _strs(values) if s.upper() in _CONFIG_NAMES]


DOTNET_DECODERS: dict[str, Callable[[Sequence[Value], Any], list[Decoded]]] = {
    "dotnet_hash_name": dotnet_hash_name,
    "dotnet_curve": dotnet_curve,
    "dotnet_cipher_mode": dotnet_cipher_mode,
    "dotnet_padding_mode": dotnet_padding_mode,
    "dotnet_rsa_padding": dotnet_rsa_padding,
    "dotnet_oaep_hash": dotnet_oaep_hash,
    "dotnet_tls_protocols": dotnet_tls_protocols,
    "dotnet_length": dotnet_length,
    "dotnet_algorithm_name": dotnet_algorithm_name,
}
