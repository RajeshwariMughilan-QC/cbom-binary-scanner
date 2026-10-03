"""Windows CNG algorithm-identifier literals (dossier 0013, W6).

`BCryptOpenAlgorithmProvider(&h, BCRYPT_AES_ALGORITHM, ...)` passes ``L"AES"``,
stored UTF-16LE. The literal values come from `x1/hooks_generated.py`, which is
generated from the vendored windows-rs bindings; nothing here restates them.

A literal counts only as a whole wide string (wide NUL on both sides) and only
in a file that also references a CNG entry point that consumes it.
"""

from __future__ import annotations

import re

from cbom_binary_scanner._internal.x1.hooks_generated import CNG_ALGORITHM_IDENTIFIERS

# Entry points whose argument is (or leads to) an algorithm-identifier string.
CNG_CONSUMERS: tuple[bytes, ...] = (
    b"BCryptOpenAlgorithmProvider",
    b"BCryptGenerateKeyPair",
    b"NCryptOpenStorageProvider",
)

# CNG identifier value -> registry names. An identifier without a registry
# name (RNG, the KDF ids, MD2, DESX, CMAC/GMAC) is not reported.
_REGISTRY_NAMES: dict[str, tuple[str, ...]] = {
    "3DES": ("Triple DES",),
    "3DES_112": ("Triple DES",),
    "AES": ("AES",),
    "XTS-AES": ("AES",),
    "CHACHA20_POLY1305": ("ChaCha20-Poly1305",),
    "DES": ("DES",),
    "DH": ("DH",),
    "DSA": ("DSA",),
    "ECDH": ("ECDH",),
    "ECDH_P256": ("ECDH", "secp256r1"),
    "ECDH_P384": ("ECDH", "secp384r1"),
    "ECDH_P521": ("ECDH", "secp521r1"),
    "ECDSA": ("ECDSA",),
    "ECDSA_P256": ("ECDSA", "secp256r1"),
    "ECDSA_P384": ("ECDSA", "secp384r1"),
    "ECDSA_P521": ("ECDSA", "secp521r1"),
    "HKDF": ("HKDF",),
    "MD4": ("MD4",),
    "MD5": ("MD5",),
    "PBKDF2": ("PBKDF2",),
    "RC2": ("RC2",),
    "RC4": ("RC4",),
    "RSA": ("RSA",),
    "RSA_SIGN": ("RSA",),
    "SHA1": ("SHA-1",),
    "SHA256": ("SHA-256",),
    "SHA384": ("SHA-384",),
    "SHA512": ("SHA-512",),
}

_KNOWN_VALUES = {identifier.value for identifier in CNG_ALGORITHM_IDENTIFIERS}
_PATTERNS: tuple[tuple[str, re.Pattern[bytes]], ...] = tuple(
    (value, re.compile(b"(?<=\x00\x00)" + re.escape(value.encode("utf-16-le")) + b"\x00\x00"))
    for value in sorted(_REGISTRY_NAMES)
    if value in _KNOWN_VALUES
)


def find_cng_algorithms(data: bytes) -> list[tuple[str, str]]:
    """(registry name, CNG identifier) pairs, in identifier order, deduplicated by name."""
    if not any(consumer in data for consumer in CNG_CONSUMERS):
        return []
    found: dict[str, str] = {}
    for value, pattern in _PATTERNS:
        if pattern.search(data):
            for name in _REGISTRY_NAMES[value]:
                found.setdefault(name, value)
    return list(found.items())
