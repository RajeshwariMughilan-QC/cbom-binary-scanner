"""BouncyCastle lightweight API: the classes an application constructs directly.

Code like `new GCMBlockCipher(new AESEngine())` (Java) or `new GcmBlockCipher(new AesEngine())`
(C#) never passes through a JCA `getInstance` / .NET `Create` factory, so the factory-driven
resolvers saw nothing. The class itself names the algorithm, so the type is the evidence.

Java and C# spell the same classes with different capitalisation (`AESEngine` / `AesEngine`,
`SHA256Digest` / `Sha256Digest`, `ECDSASigner` / `ECDsaSigner`), so every table is keyed by the
lower-cased simple class name and serves both resolvers. Construction is recognised two ways:
the constructor, and the static `newInstance(...)` factories BouncyCastle 1.73+ added.

Two shapes wrap another object instead of naming a new algorithm:
* a block-cipher mode (`GCMBlockCipher(engine)`) adds its mode to the engine it wraps;
* `HMac(digest)` turns the digest it wraps into an HMAC over that digest.

Classes inside BouncyCastle itself are its implementation, not an application's use, and the
callers skip them (`is_bouncycastle_jvm_class`, `is_bouncycastle_namespace`).
"""

from __future__ import annotations

# Spongy Castle (com.madgag.spongycastle, for old Android) is BouncyCastle with the package
# renamed org.bouncycastle -> org.spongycastle: the same classes, so the same tables.
JVM_PACKAGE_PREFIXES = ("org/bouncycastle/", "org/spongycastle/")
DOTNET_NAMESPACE_PREFIX = "Org.BouncyCastle"
STATIC_FACTORY = "newInstance"

# lower-cased simple class name -> (algorithm, EvidenceRecord.operation)
_ALGORITHM_CLASSES: dict[str, tuple[str, str]] = {
    # block and stream ciphers (crypto/engines)
    **dict.fromkeys(
        ("aesengine", "aesfastengine", "aeslightengine", "aesengine_x86"), ("AES", "cipher")
    ),
    "aeswrapengine": ("AES-KW", "cipher"),
    "aeswrappadengine": ("AES-KWP", "cipher"),
    "desengine": ("DES", "cipher"),
    "desedeengine": ("3DES", "cipher"),
    "desedewrapengine": ("3DES", "cipher"),
    "blowfishengine": ("Blowfish", "cipher"),
    "twofishengine": ("Twofish", "cipher"),
    "camelliaengine": ("Camellia", "cipher"),
    "camellialightengine": ("Camellia", "cipher"),
    "ariaengine": ("ARIA", "cipher"),
    "seedengine": ("SEED", "cipher"),
    "sm4engine": ("SM4", "cipher"),
    "serpentengine": ("Serpent", "cipher"),
    "ideaengine": ("IDEA", "cipher"),
    "cast5engine": ("CAST5", "cipher"),
    "cast6engine": ("CAST6", "cipher"),
    "rc2engine": ("RC2", "cipher"),
    "rc532engine": ("RC5", "cipher"),
    "rc6engine": ("RC6", "cipher"),
    "rc4engine": ("RC4", "cipher"),
    "gost28147engine": ("GOST28147", "cipher"),
    "chachaengine": ("ChaCha", "cipher"),
    "chacha7539engine": ("ChaCha20", "cipher"),
    "salsa20engine": ("Salsa20", "cipher"),
    "xsalsa20engine": ("XSalsa20", "cipher"),
    "chacha20poly1305": ("ChaCha20-Poly1305", "cipher"),
    "rsaengine": ("RSA", "cipher"),
    "rsablindedengine": ("RSA", "cipher"),
    "elgamalengine": ("ElGamal", "cipher"),
    "sm2engine": ("SM2", "cipher"),
    # digests (crypto/digests)
    "md2digest": ("MD2", "message_digest"),
    "md4digest": ("MD4", "message_digest"),
    "md5digest": ("MD5", "message_digest"),
    "sha1digest": ("SHA-1", "message_digest"),
    "sha224digest": ("SHA-224", "message_digest"),
    "sha256digest": ("SHA-256", "message_digest"),
    "sha384digest": ("SHA-384", "message_digest"),
    "sha512digest": ("SHA-512", "message_digest"),
    # The output size of these is a constructor argument (`new SHA3Digest(512)`, `new
    # SHA512tDigest(224)`; `KeccakDigest()` is 288): the family, never a guessed size.
    "sha512tdigest": ("SHA-512/t", "message_digest"),
    "sha3digest": ("SHA3", "message_digest"),
    "keccakdigest": ("Keccak", "message_digest"),
    "shakedigest": ("SHAKE", "message_digest"),
    "ripemd160digest": ("RIPEMD-160", "message_digest"),
    "blake2bdigest": ("BLAKE2b", "message_digest"),
    "blake2sdigest": ("BLAKE2s", "message_digest"),
    "blake3digest": ("BLAKE3", "message_digest"),
    "sm3digest": ("SM3", "message_digest"),
    "whirlpooldigest": ("Whirlpool", "message_digest"),
    "tigerdigest": ("Tiger", "message_digest"),
    "gost3411digest": ("GOST3411", "message_digest"),
    # MACs (crypto/macs); HMac is the wrapping case below
    "cmac": ("CMAC", "mac"),  # CMac(cipher) wraps any block cipher, not only AES
    "gmac": ("GMAC", "mac"),
    "poly1305": ("Poly1305", "mac"),
    "siphash": ("SipHash", "mac"),
    # signers (crypto/signers)
    "ecdsasigner": ("ECDSA", "signature"),
    "dsasigner": ("DSA", "signature"),
    "rsadigestsigner": ("RSA", "signature"),
    "psssigner": ("RSA-PSS", "signature"),
    "ed25519signer": ("Ed25519", "signature"),
    "ed25519ctxsigner": ("Ed25519", "signature"),
    "ed25519phsigner": ("Ed25519", "signature"),
    "ed448signer": ("Ed448", "signature"),
    "sm2signer": ("SM2", "signature"),
    # key-pair generators (crypto/generators)
    "rsakeypairgenerator": ("RSA", "keypair_generation"),
    "eckeypairgenerator": ("EC", "keypair_generation"),
    "dsakeypairgenerator": ("DSA", "keypair_generation"),
    "dhkeypairgenerator": ("DH", "keypair_generation"),
    "ed25519keypairgenerator": ("Ed25519", "keypair_generation"),
    "ed448keypairgenerator": ("Ed448", "keypair_generation"),
    "x25519keypairgenerator": ("X25519", "keypair_generation"),
    "x448keypairgenerator": ("X448", "keypair_generation"),
    # key agreement (crypto/agreement)
    "x25519agreement": ("X25519", "key_agreement"),
    "x448agreement": ("X448", "key_agreement"),
    "ecdhbasicagreement": ("ECDH", "key_agreement"),
    "ecdhcbasicagreement": ("ECDH", "key_agreement"),
    "dhbasicagreement": ("DH", "key_agreement"),
    # key derivation (crypto/generators)
    "pkcs5s2parametersgenerator": ("PBKDF2", "secret_key_factory"),
    "hkdfbytesgenerator": ("HKDF", "secret_key_factory"),
    "argon2bytesgenerator": ("Argon2", "secret_key_factory"),
    "scrypt": ("scrypt", "secret_key_factory"),
    "bcrypt": ("bcrypt", "secret_key_factory"),
    "openbsdbcrypt": ("bcrypt", "secret_key_factory"),
    # post-quantum (pqc/crypto/*; the standardised names first, then the round-3 names)
    "mlkemkeypairgenerator": ("ML-KEM", "keypair_generation"),
    "mlkemgenerator": ("ML-KEM", "key_agreement"),
    "mlkemextractor": ("ML-KEM", "key_agreement"),
    "mldsakeypairgenerator": ("ML-DSA", "keypair_generation"),
    "mldsasigner": ("ML-DSA", "signature"),
    "slhdsakeypairgenerator": ("SLH-DSA", "keypair_generation"),
    "slhdsasigner": ("SLH-DSA", "signature"),
    "kyberkeypairgenerator": ("Kyber", "keypair_generation"),
    "kyberkemgenerator": ("Kyber", "key_agreement"),
    "kyberkemextractor": ("Kyber", "key_agreement"),
    "dilithiumkeypairgenerator": ("Dilithium", "keypair_generation"),
    "dilithiumsigner": ("Dilithium", "signature"),
    "falconkeypairgenerator": ("Falcon", "keypair_generation"),
    "falconsigner": ("Falcon", "signature"),
    "sphincsplussigner": ("SPHINCS+", "signature"),
    "sphincspluskeypairgenerator": ("SPHINCS+", "keypair_generation"),
    "lmssigner": ("LMS", "signature"),
    "xmsssigner": ("XMSS", "signature"),
}

# lower-cased simple class name -> the mode it adds to the block cipher it wraps (crypto/modes)
_MODE_CLASSES: dict[str, str] = {
    "gcmblockcipher": "GCM",
    "gcmsivblockcipher": "GCM-SIV",
    "ccmblockcipher": "CCM",
    "eaxblockcipher": "EAX",
    "ocbblockcipher": "OCB",
    "cbcblockcipher": "CBC",
    "cfbblockcipher": "CFB",
    "ofbblockcipher": "OFB",
    "sicblockcipher": "CTR",
    "kccmblockcipher": "CCM",
    "kgcmblockcipher": "GCM",
    "ctsblockcipher": "CTS",
    "ecbblockcipher": "ECB",
}

HMAC_CLASS = "hmac"


def _simple(name: str) -> str:
    return name.rsplit("/", 1)[-1].rsplit(".", 1)[-1].lower()


def is_bouncycastle_jvm_class(internal_name: str) -> bool:
    return internal_name.startswith(JVM_PACKAGE_PREFIXES)


def is_bouncycastle_namespace(namespace: str) -> bool:
    return namespace == DOTNET_NAMESPACE_PREFIX or namespace.startswith(
        DOTNET_NAMESPACE_PREFIX + "."
    )


def algorithm_class(name: str) -> tuple[str, str] | None:
    """(algorithm, operation) for a BouncyCastle class that names an algorithm."""
    return _ALGORITHM_CLASSES.get(_simple(name))


def mode_class(name: str) -> str | None:
    """The mode a BouncyCastle block-cipher mode class adds to the cipher it wraps."""
    return _MODE_CLASSES.get(_simple(name))


def is_hmac_class(name: str) -> bool:
    return _simple(name) == HMAC_CLASS


def hmac_name(digest: str) -> str:
    """`SHA-256` -> `HmacSHA256`, the JCA spelling every resolver already reports."""
    return "Hmac" + digest.replace("-", "").replace("/", "")


def tracked_jvm_classes(owners: frozenset[str]) -> frozenset[str]:
    """The BouncyCastle classes among `owners` whose objects the JVM walker must follow."""
    return frozenset(
        o
        for o in owners
        if is_bouncycastle_jvm_class(o)
        and (algorithm_class(o) or mode_class(o) or is_hmac_class(o))
    )


def dotnet_simple_names() -> frozenset[str]:
    """Both spellings are unknown up front for .NET, so the walker tags by lower-cased name."""
    return frozenset(_ALGORITHM_CLASSES) | frozenset(_MODE_CLASSES) | {HMAC_CLASS}
