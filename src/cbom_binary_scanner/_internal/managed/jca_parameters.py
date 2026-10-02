"""Which JCA calls carry a key size, a curve or an algorithm, and which argument.

The algorithm name is not where the security parameters are. `KeyPairGenerator.
getInstance("RSA")` says RSA; whether it is RSA-1024 or RSA-4096 is a *different
call*, `initialize(int)`, on the object the first one returned. Likewise a curve
rides in `new ECGenParameterSpec("secp256r1")` handed to `initialize`, and a
symmetric key size in `KeyGenerator.init(256)` or in the length of the array given to
`new SecretKeySpec(...)`.

This module is the table of those relationships, and nothing else: it holds no
instruction decoding, so the JVM (`resolver.py`) and Dalvik (`dex_resolver.py`)
walkers share it and cannot drift apart on what a call means. Owners are JVM internal
names (`java/security/KeyPairGenerator`); the DEX walker converts its type descriptors
into that spelling before asking.

The reference for *which argument carries what* is the JDK's own API (java.security,
javax.crypto, java.security.spec, javax.crypto.spec); GitHub CodeQL's Java crypto
models (MIT) were read as a cross-check on which constructors matter. Nothing here is
a guess about an overload: a call shape not listed contributes nothing, so an
unrecognised overload costs a missing parameter, never a wrong one.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

# (owner, method) -> the evidence `operation`. The first argument of each is the
# algorithm / type / protocol string.
CRYPTO_FACTORY_METHODS: dict[tuple[str, str], str] = {
    ("javax/crypto/Cipher", "getInstance"): "cipher",
    ("javax/crypto/KeyGenerator", "getInstance"): "key_generation",
    ("javax/crypto/Mac", "getInstance"): "mac",
    ("javax/crypto/SecretKeyFactory", "getInstance"): "secret_key_factory",
    ("java/security/MessageDigest", "getInstance"): "message_digest",
    ("java/security/Signature", "getInstance"): "signature",
    ("java/security/KeyPairGenerator", "getInstance"): "keypair_generation",
    # DH/ECDH/XDH key exchange: the harvest-now-decrypt-later target, and
    # previously invisible in bytecode.
    ("javax/crypto/KeyAgreement", "getInstance"): "key_agreement",
    ("java/security/KeyFactory", "getInstance"): "key_factory",
    ("java/security/AlgorithmParameters", "getInstance"): "algorithm_parameters",
    ("java/security/AlgorithmParameterGenerator", "getInstance"): "algorithm_parameter_generation",
    ("java/security/cert/CertificateFactory", "getInstance"): "certificate_factory",
    ("javax/net/ssl/SSLContext", "getInstance"): "tls_context",
    # The randomness, trust and key-encapsulation surface of the roadmap's W3.
    ("java/security/SecureRandom", "getInstance"): "random_generation",
    ("java/security/KeyStore", "getInstance"): "keystore",
    ("javax/net/ssl/TrustManagerFactory", "getInstance"): "trust_manager_factory",
    ("javax/net/ssl/KeyManagerFactory", "getInstance"): "key_manager_factory",
    ("javax/crypto/KEM", "getInstance"): "kem",
}

# Static factories whose product has no algorithm argument: the platform default.
DEFAULT_ALGORITHM_FACTORIES: dict[tuple[str, str], tuple[str, str]] = {
    ("java/security/SecureRandom", "getInstanceStrong"): ("random_generation", "SecureRandom"),
}

# Constructors whose object is itself a finding (an algorithm in use).
CONSTRUCTED_FINDINGS: dict[str, str] = {
    "java/security/SecureRandom": "random_generation",
    "javax/crypto/spec/SecretKeySpec": "secret_key_spec",
}

# Constructors whose object only carries parameters to a later call.
PARAMETER_SPECS: frozenset[str] = frozenset(
    {
        "java/security/spec/ECGenParameterSpec",
        "java/security/spec/RSAKeyGenParameterSpec",
        "java/security/spec/NamedParameterSpec",
        "java/security/spec/DSAGenParameterSpec",
        "javax/crypto/spec/DHGenParameterSpec",
        "javax/crypto/spec/PBEKeySpec",
    }
)

# Calls whose result is the same cryptographic object as the receiver, for the
# purpose of "what size/curve does it have": the key a generator produced, the key
# pair's halves.
INHERITING_CALLS: frozenset[tuple[str, str]] = frozenset(
    {
        ("javax/crypto/KeyGenerator", "generateKey"),
        ("java/security/KeyPairGenerator", "generateKeyPair"),
        ("java/security/KeyPairGenerator", "genKeyPair"),
        ("javax/crypto/SecretKeyFactory", "generateSecret"),
        ("java/security/KeyPair", "getPrivate"),
        ("java/security/KeyPair", "getPublic"),
    }
)

_SPEC_PARAMETER = "Ljava/security/spec/AlgorithmParameterSpec;"

# (owner, method) -> descriptors' first parameter that carries a size when it is `I`,
# or a spec object when it is AlgorithmParameterSpec.
SIZE_OR_SPEC_CALLS: frozenset[tuple[str, str]] = frozenset(
    {
        ("java/security/KeyPairGenerator", "initialize"),
        ("javax/crypto/KeyGenerator", "init"),
        ("java/security/AlgorithmParameterGenerator", "init"),
    }
)

# Parameter types that are a key: a call taking one links the receiver to the
# object that key came from.
KEY_TYPES: frozenset[str] = frozenset(
    {
        "Ljava/security/Key;",
        "Ljava/security/PrivateKey;",
        "Ljava/security/PublicKey;",
        "Ljavax/crypto/SecretKey;",
    }
)
KEY_CONSUMER_CALLS: frozenset[tuple[str, str]] = frozenset(
    {
        ("javax/crypto/Cipher", "init"),
        ("javax/crypto/Mac", "init"),
        ("java/security/Signature", "initSign"),
        ("java/security/Signature", "initVerify"),
        ("javax/crypto/KeyAgreement", "init"),
    }
)

# SecretKeyFactory.generateSecret(spec): the spec's key length rides to the factory.
SPEC_TO_RECEIVER_CALLS: frozenset[tuple[str, str]] = frozenset(
    {("javax/crypto/SecretKeyFactory", "generateSecret")}
)

# Android's `KeyGenParameterSpec.Builder`: a spec assembled by chained calls, each of which
# returns the builder. `setKeySize(int)` and `setAlgorithmParameterSpec(spec)` carry the
# parameters; `build()` hands the finished spec to `KeyGenerator.init` / `initialize`.
BUILDER_CLASSES: frozenset[str] = frozenset(
    {"android/security/keystore/KeyGenParameterSpec$Builder"}
)
BUILDER_SIZE_METHODS: frozenset[str] = frozenset({"setKeySize"})
BUILDER_SPEC_METHODS: frozenset[str] = frozenset({"setAlgorithmParameterSpec"})

TRACKED_CLASSES: frozenset[str] = (
    frozenset(CONSTRUCTED_FINDINGS) | PARAMETER_SPECS | BUILDER_CLASSES
)


@dataclass(frozen=True)
class Arg:
    """An argument's possible values, in the neutral form both walkers produce."""

    strings: tuple[str, ...] = ()
    ints: tuple[int, ...] = ()
    array_lengths: tuple[int, ...] = ()
    sites: tuple[int, ...] = ()


@dataclass
class SiteParameters:
    key_sizes: list[int] = field(default_factory=list)
    curves: list[str] = field(default_factory=list)
    # Used by the .NET resolver (CipherMode / PaddingMode / HashAlgorithmName); the JCA
    # transformation string carries mode and padding itself, so the JVM side leaves them empty.
    modes: list[str] = field(default_factory=list)
    paddings: list[str] = field(default_factory=list)
    hashes: list[str] = field(default_factory=list)

    def add_size(self, *sizes: int) -> None:
        for size in sizes:
            if size > 0 and size not in self.key_sizes:
                self.key_sizes.append(size)

    def add_curve(self, *curves: str) -> None:
        for curve in curves:
            if curve and curve not in self.curves:
                self.curves.append(curve)

    def add_mode(self, *modes: str) -> None:
        self.modes.extend(m for m in modes if m and m not in self.modes)

    def add_padding(self, *paddings: str) -> None:
        self.paddings.extend(p for p in paddings if p and p not in self.paddings)

    def add_hash(self, *hashes: str) -> None:
        self.hashes.extend(h for h in hashes if h and h not in self.hashes)

    def absorb(self, other: SiteParameters) -> None:
        self.add_size(*other.key_sizes)
        self.add_curve(*other.curves)
        self.add_mode(*other.modes)
        self.add_padding(*other.paddings)
        self.add_hash(*other.hashes)


def spec_parameters(owner: str, args: Sequence[Arg]) -> SiteParameters:
    """What a constructed parameter object contributes, from its constructor arguments."""
    out = SiteParameters()

    def arg(index: int) -> Arg:
        return args[index] if index < len(args) else Arg()

    if owner in ("java/security/spec/ECGenParameterSpec", "java/security/spec/NamedParameterSpec"):
        out.add_curve(*arg(0).strings)
    elif owner in (
        "java/security/spec/RSAKeyGenParameterSpec",
        "java/security/spec/DSAGenParameterSpec",
        "javax/crypto/spec/DHGenParameterSpec",  # (primeSize, exponentSize)
    ):
        out.add_size(*arg(0).ints)
    elif owner == "javax/crypto/spec/PBEKeySpec" and len(args) >= 4:
        out.add_size(*arg(3).ints)  # (password, salt, iterationCount, keyLength)
    elif owner == "javax/crypto/spec/SecretKeySpec":
        if len(args) >= 4:  # (key, offset, length, algorithm)
            out.add_size(*(n * 8 for n in arg(2).ints))
        else:
            out.add_size(*(n * 8 for n in arg(0).array_lengths))
    return out


def secret_key_spec_algorithm(args: Sequence[Arg]) -> tuple[str, ...]:
    """`new SecretKeySpec(key, algorithm)` / `(key, off, len, algorithm)`: the last argument."""
    return args[-1].strings if args else ()
