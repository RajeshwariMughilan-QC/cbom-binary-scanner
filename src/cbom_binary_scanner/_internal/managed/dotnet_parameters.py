""".NET counterpart of `jca_parameters.py`: which BCL calls create a crypto object, and
which argument or setter carries its key size, curve, mode, padding or hash.

In .NET the algorithm is usually a *type*, not a string: `RSA.Create(1024)` and
`new RSACng(4096)` name RSA by the class and put the security level in an argument, and
`aes.KeySize = 256` is a property setter on the object `Aes.Create()` returned. A
declaration-only scan (`dotnet_metadata.py`) sees that the assembly references `RSA`; it
cannot see 1024 against 4096, nor which method asked.

Types are matched by simple name *and* namespace (`System.Security.Cryptography`), because
a TypeRef's name alone would match an application's own class called `RSA`. The one
exception is the nested types whose TypeRef carries no namespace (`ECCurve.NamedCurves`),
which the resolver keys by their own simple name.

Reference: dotnet/runtime's public API for System.Security.Cryptography (MIT), read for the
overloads and for the `CipherMode` / `PaddingMode` enumerator values below. Nothing here
guesses an overload: a call shape that is not listed contributes nothing.
"""

from __future__ import annotations

import re

from cbom_binary_scanner._internal.managed.dotnet_metadata import _ALGORITHM_TYPE_NAMES

CRYPTO_NAMESPACE = "System.Security.Cryptography"

# Abstract BCL algorithm types: `T.Create(...)` makes one. Same names as the declaration-only
# scan, so a call-site finding and a type-reference finding for `RSA` are the same algorithm.
FACTORY_TYPES: dict[str, str] = dict(_ALGORITHM_TYPE_NAMES)

# Concrete classes: `new T(...)` makes one.
CONSTRUCTED_TYPES: dict[str, str] = {
    **FACTORY_TYPES,
    "RSACryptoServiceProvider": "RSA",
    "RSACng": "RSA",
    "RSAOpenSsl": "RSA",
    "DSACryptoServiceProvider": "DSA",
    "DSACng": "DSA",
    "DSAOpenSsl": "DSA",
    "ECDsaCng": "ECDSA",
    "ECDsaOpenSsl": "ECDSA",
    "ECDiffieHellmanCng": "ECDH",
    "ECDiffieHellmanOpenSsl": "ECDH",
    "AesCryptoServiceProvider": "AES",
    "AesManaged": "AES",
    "AesCng": "AES",
    "AesGcm": "AES",
    "AesCcm": "AES",
    "TripleDESCryptoServiceProvider": "TripleDES",
    "TripleDESCng": "TripleDES",
    "DESCryptoServiceProvider": "DES",
    "RC2CryptoServiceProvider": "RC2",
    "RijndaelManaged": "Rijndael",
    "MD5CryptoServiceProvider": "MD5",
    "MD5Cng": "MD5",
    "SHA1CryptoServiceProvider": "SHA1",
    "SHA1Cng": "SHA1",
    "SHA1Managed": "SHA1",
    "SHA256CryptoServiceProvider": "SHA256",
    "SHA256Cng": "SHA256",
    "SHA256Managed": "SHA256",
    "SHA384CryptoServiceProvider": "SHA384",
    "SHA384Cng": "SHA384",
    "SHA384Managed": "SHA384",
    "SHA512CryptoServiceProvider": "SHA512",
    "SHA512Cng": "SHA512",
    "SHA512Managed": "SHA512",
    "RNGCryptoServiceProvider": "RandomNumberGenerator",
    "Rfc2898DeriveBytes": "PBKDF2",
}
FACTORY_TYPES["RandomNumberGenerator"] = "RandomNumberGenerator"

# The mode a type implies by itself.
IMPLIED_MODE: dict[str, str] = {"AesGcm": "GCM", "AesCcm": "CCM"}

# What kind of finding each type is (the evidence `operation`).
_OPERATION_BY_ALGORITHM: dict[str, str] = {
    "RandomNumberGenerator": "random_generation",
    "PBKDF2": "kdf",
}

# The post-quantum types of .NET 10: `T.GenerateKey(T.Algorithm)`. The algorithm is the
# property name of the `*Algorithm` argument (`MLKemAlgorithm.MLKem768`).
PQC_TYPES: frozenset[str] = frozenset({"MLKem", "MLDsa", "SlhDsa"})
PQC_ALGORITHM_TYPES: frozenset[str] = frozenset(
    {"MLKemAlgorithm", "MLDsaAlgorithm", "SlhDsaAlgorithm"}
)
PQC_FACTORY_METHODS: frozenset[str] = frozenset({"GenerateKey"})

# Static property getters whose value is the property's own name: `get_nistP256` on
# `ECCurve.NamedCurves` is the curve "nistP256"; `get_SHA256` on `HashAlgorithmName` is the
# hash "SHA256". The simulator turns each into that literal.
NAME_GETTER_OWNERS: frozenset[str] = frozenset(
    {"NamedCurves", "HashAlgorithmName", *PQC_ALGORITHM_TYPES}
)
# Calls whose result is their first argument unchanged (`CreateFromFriendlyName("nistP384")`).
PASSTHROUGH_CALLS: frozenset[tuple[str, str]] = frozenset(
    {("ECCurve", "CreateFromFriendlyName"), ("ECCurve", "CreateFromValue")}
)

# Setters on the algorithm object. `KeySize` is declared on SymmetricAlgorithm and
# AsymmetricAlgorithm; the compiler emits the call against the declaring type.
KEY_SIZE_SETTERS: frozenset[tuple[str, str]] = frozenset(
    {("SymmetricAlgorithm", "set_KeySize"), ("AsymmetricAlgorithm", "set_KeySize")}
)
MODE_SETTER = ("SymmetricAlgorithm", "set_Mode")
PADDING_SETTER = ("SymmetricAlgorithm", "set_Padding")

# System.Security.Cryptography.CipherMode / PaddingMode enumerator values (dotnet/runtime).
CIPHER_MODES: dict[int, str] = {1: "CBC", 2: "ECB", 3: "OFB", 4: "CFB", 5: "CTS"}
PADDING_MODES: dict[int, str] = {1: "None", 2: "PKCS7", 3: "Zeros", 4: "ANSIX923", 5: "ISO10126"}

HASH_NAMES: frozenset[str] = frozenset(
    {"MD5", "SHA1", "SHA256", "SHA384", "SHA512", "SHA3_256", "SHA3_384", "SHA3_512"}
)

# `Create(int)` / `.ctor(int)` carry a key size on these; `Create(ECCurve)` / `.ctor(ECCurve)`
# a curve on these.
SIZED_ALGORITHMS: frozenset[str] = frozenset({"RSA", "DSA", "ECDSA", "ECDH"})
CURVED_ALGORITHMS: frozenset[str] = frozenset({"ECDSA", "ECDH"})

_PQC_NAME = re.compile(r"^(MLKem|MLDsa|SlhDsa)(.*)$")
_SLH_VARIANT = re.compile(r"^(Sha2|Shake)_?(\d+)([sf])$")


def operation_for(algorithm: str, *, constructed: bool) -> str:
    if algorithm in _OPERATION_BY_ALGORITHM:
        return _OPERATION_BY_ALGORITHM[algorithm]
    return "algorithm_instance" if constructed else "algorithm_create"


def pqc_algorithm_name(property_name: str) -> str | None:
    """`MLKem768` -> `ML-KEM-768`, `MLDsa65` -> `ML-DSA-65`, `SlhDsaSha2_128s` ->
    `SLH-DSA-SHA2-128s`. `None` for a property that is not one of those shapes."""
    match = _PQC_NAME.match(property_name)
    if match is None:
        return None
    family, rest = match.groups()
    if family == "SlhDsa":
        variant = _SLH_VARIANT.match(rest)
        if variant is None:
            return None
        hash_family, bits, speed = variant.groups()
        return f"SLH-DSA-{hash_family.upper()}-{bits}{speed}"
    prefix = {"MLKem": "ML-KEM", "MLDsa": "ML-DSA"}[family]
    return f"{prefix}-{rest}" if rest else prefix
