"""The M6 dynamic-analysis hook table — what to instrument, and how to
resolve an algorithm identity once instrumented.

GENERATED, do not edit by hand. Regenerate with
`scripts/generate_hooks.py`; CI's `generated` job fails when the
checked-in copy is stale.

Every symbol here was verified present in a vendored upstream export list
at generation time — see the generator's docstring for the split between
upstream's authority (a symbol's existence and spelling) and this
project's (which symbols are worth hooking at all).

Sources (vendored snapshots, see each MANIFEST.toml):
- apple-commoncrypto: vendor/apple-commoncrypto/2026-09-22
- conscrypt-jca-provider: vendor/conscrypt-jca-provider/2026-09-18
- openssl-symbols: vendor/openssl-symbols/2026-09-26
- windows-cng-api: vendor/windows-cng-api/2026-10-03

50 hooks across 4 libraries, 6 identity probes, 41 CNG algorithm identifiers.

JCA entries name a package and method that the upstream document does not
publish — it proves the engine class exists, and the method is this
project's own relevance decision. Native entries are upstream-verified in
full, hooked symbol and resolvers alike.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.x1.schema import (
    AlgorithmIdentifier,
    EnumIdentifier,
    HookDef,
    HookLibrary,
    HookOperation,
    IdentityPlan,
    IdentityProbe,
    IdentitySource,
)

HOOKS: tuple[HookDef, ...] = (
    HookDef(
        symbol="EVP_EncryptInit_ex",
        library=HookLibrary.OPENSSL,
        operation=HookOperation.ENCRYPT,
        identity=IdentityPlan(
            source=IdentitySource.NID_LOOKUP,
            argument_index=1,
            resolver_symbols=(
                "EVP_CIPHER_get_nid",
                "OBJ_nid2sn",
            ),
        ),
        note="the symmetric-encryption entry point nearly all OpenSSL software funnels through",
    ),
    HookDef(
        symbol="EVP_DecryptInit_ex",
        library=HookLibrary.OPENSSL,
        operation=HookOperation.DECRYPT,
        identity=IdentityPlan(
            source=IdentitySource.NID_LOOKUP,
            argument_index=1,
            resolver_symbols=(
                "EVP_CIPHER_get_nid",
                "OBJ_nid2sn",
            ),
        ),
        note="the decrypt counterpart; a separate symbol, so the direction is not a guess",
    ),
    HookDef(
        symbol="EVP_DigestInit_ex",
        library=HookLibrary.OPENSSL,
        operation=HookOperation.HASH,
        identity=IdentityPlan(
            source=IdentitySource.NID_LOOKUP,
            argument_index=1,
            resolver_symbols=("EVP_MD_get0_name",),
        ),
        context_argument_index=0,
        note=(
            "hashing entry point; EVP_MD_get0_name returns the name directly, no NID round trip. "
            "EVP_DigestInit_ex(ctx, NULL, impl) is a documented re-initialisation that reuses the "
            "digest already bound to ctx, so the context carries the name across calls that do "
            "not repeat it"
        ),
    ),
    HookDef(
        symbol="EVP_DigestSignInit",
        library=HookLibrary.OPENSSL,
        operation=HookOperation.SIGN,
        identity=IdentityPlan(
            source=IdentitySource.NID_LOOKUP,
            argument_index=4,
            resolver_symbols=(
                "EVP_PKEY_get_base_id",
                "OBJ_nid2sn",
                "EVP_PKEY_get_bits",
            ),
        ),
        note="signing entry point; the EVP_PKEY argument carries both algorithm and key size",
    ),
    HookDef(
        symbol="EVP_DigestVerifyInit",
        library=HookLibrary.OPENSSL,
        operation=HookOperation.VERIFY,
        identity=IdentityPlan(
            source=IdentitySource.NID_LOOKUP,
            argument_index=4,
            resolver_symbols=(
                "EVP_PKEY_get_base_id",
                "OBJ_nid2sn",
                "EVP_PKEY_get_bits",
            ),
        ),
        note="verification entry point, paired with EVP_DigestSignInit",
    ),
    HookDef(
        symbol="EVP_PKEY_keygen",
        library=HookLibrary.OPENSSL,
        operation=HookOperation.KEY_GENERATION,
        identity=IdentityPlan(
            source=IdentitySource.PKEY_OUT_PARAMETER,
            argument_index=1,
            resolver_symbols=(
                "EVP_PKEY_get_base_id",
                "OBJ_nid2sn",
                "EVP_PKEY_get_bits",
            ),
        ),
        note=(
            "the PQC-critical hook: what key is being generated now decides migration urgency. "
            "Argument 1 is an EVP_PKEY** the call writes through, so the key only exists once it "
            "returns"
        ),
    ),
    HookDef(
        symbol="EVP_PKEY_CTX_new_id",
        library=HookLibrary.OPENSSL,
        operation=HookOperation.KEY_GENERATION,
        identity=IdentityPlan(
            source=IdentitySource.NID_LOOKUP, argument_index=0, resolver_symbols=("OBJ_nid2sn",)
        ),
        note="names the algorithm as a NID before any key exists — the earliest identity available",
    ),
    HookDef(
        symbol="EC_KEY_new_by_curve_name",
        library=HookLibrary.OPENSSL,
        operation=HookOperation.KEY_GENERATION,
        identity=IdentityPlan(
            source=IdentitySource.CURVE_NID_ARGUMENT,
            argument_index=0,
            resolver_symbols=("OBJ_nid2sn",),
        ),
        deprecated_upstream=True,
        note="the curve itself is the finding; its NID is argument 0",
    ),
    HookDef(
        symbol="RSA_generate_key_ex",
        library=HookLibrary.OPENSSL,
        operation=HookOperation.KEY_GENERATION,
        identity=IdentityPlan(source=IdentitySource.SYMBOL_NAME),
        algorithm_from_symbol="RSA",
        deprecated_upstream=True,
        note="names RSA in the symbol; argument 1 is the modulus size in bits",
    ),
    HookDef(
        symbol="ECDH_compute_key",
        library=HookLibrary.OPENSSL,
        operation=HookOperation.KEY_AGREEMENT,
        identity=IdentityPlan(source=IdentitySource.SYMBOL_NAME),
        algorithm_from_symbol="ECDH",
        deprecated_upstream=True,
        note=(
            "ECDH key agreement — quantum-broken, and invisible to static analysis when the curve "
            "comes from configuration"
        ),
    ),
    HookDef(
        symbol="EVP_PKEY_derive",
        library=HookLibrary.OPENSSL,
        operation=HookOperation.KEY_AGREEMENT,
        identity=IdentityPlan(
            source=IdentitySource.PKEY_CONTEXT_ARGUMENT,
            argument_index=0,
            resolver_symbols=(
                "EVP_PKEY_CTX_get0_pkey",
                "EVP_PKEY_get_base_id",
                "OBJ_nid2sn",
            ),
        ),
        note=(
            "the modern key-agreement path, covering X25519 and DH as well as ECDH. Argument 0 is "
            "an EVP_PKEY_CTX, so the key is reached through EVP_PKEY_CTX_get0_pkey rather than "
            "read directly"
        ),
    ),
    HookDef(
        symbol="ECDSA_do_sign",
        library=HookLibrary.OPENSSL,
        operation=HookOperation.SIGN,
        identity=IdentityPlan(source=IdentitySource.SYMBOL_NAME),
        algorithm_from_symbol="ECDSA",
        deprecated_upstream=True,
        note="the low-level ECDSA signing path, still reached directly by older software",
    ),
    HookDef(
        symbol="HMAC_Init_ex",
        library=HookLibrary.OPENSSL,
        operation=HookOperation.MAC,
        identity=IdentityPlan(
            source=IdentitySource.NID_LOOKUP,
            argument_index=3,
            resolver_symbols=("EVP_MD_get0_name",),
        ),
        deprecated_upstream=True,
        context_argument_index=0,
        note=(
            "MAC construction; the EVP_MD argument names the underlying digest. Passing NULL for "
            "it is documented as 'reuse the digest bound to this ctx', and OpenSSL's own re-init "
            "path does so on every call after the first — measured at 10,448 of 12,407 calls in "
            "one openssl-speed run, every one of which reported no algorithm before the ctx "
            "binding existed"
        ),
    ),
    HookDef(
        symbol="PKCS5_PBKDF2_HMAC",
        library=HookLibrary.OPENSSL,
        operation=HookOperation.KDF,
        identity=IdentityPlan(
            source=IdentitySource.NID_LOOKUP,
            argument_index=5,
            resolver_symbols=("EVP_MD_get0_name",),
        ),
        note="password-based KDF; iteration count (argument 4) is a runtime-only fact",
    ),
    HookDef(
        symbol="SSL_do_handshake",
        library=HookLibrary.OPENSSL,
        operation=HookOperation.TLS_HANDSHAKE,
        identity=IdentityPlan(
            source=IdentitySource.RETURN_STRING,
            resolver_symbols=(
                "SSL_get_version",
                "SSL_get_current_cipher",
                "SSL_CIPHER_get_name",
            ),
        ),
        note=(
            "the negotiated parameters exist only after this returns — the one finding that "
            "genuinely cannot be reached statically, and the cipher suite eCapture keylog mode "
            "cannot report"
        ),
    ),
    HookDef(
        symbol="SSL_CTX_use_PrivateKey_file",
        library=HookLibrary.OPENSSL,
        operation=HookOperation.CERTIFICATE_KEY_LOADING,
        identity=IdentityPlan(source=IdentitySource.UNRESOLVED),
        note=(
            "which key file a server actually loads; the path is metadata and the key bytes are "
            "never read"
        ),
    ),
    HookDef(
        symbol="SSL_CTX_use_certificate_chain_file",
        library=HookLibrary.OPENSSL,
        operation=HookOperation.CERTIFICATE_KEY_LOADING,
        identity=IdentityPlan(source=IdentitySource.UNRESOLVED),
        note="the certificate chain a server presents, as loaded rather than as configured",
    ),
    HookDef(
        symbol="BCryptEncrypt",
        library=HookLibrary.CNG,
        operation=HookOperation.ENCRYPT,
        identity=IdentityPlan(
            source=IdentitySource.HANDLE_LOOKUP,
            argument_index=0,
            resolver_symbols=("BCryptOpenAlgorithmProvider",),
        ),
        note="CNG symmetric encryption; argument 0 is the key handle",
    ),
    HookDef(
        symbol="BCryptDecrypt",
        library=HookLibrary.CNG,
        operation=HookOperation.DECRYPT,
        identity=IdentityPlan(
            source=IdentitySource.HANDLE_LOOKUP,
            argument_index=0,
            resolver_symbols=("BCryptOpenAlgorithmProvider",),
        ),
        note="CNG symmetric decryption; argument 0 is the key handle",
    ),
    HookDef(
        symbol="BCryptSignHash",
        library=HookLibrary.CNG,
        operation=HookOperation.SIGN,
        identity=IdentityPlan(
            source=IdentitySource.HANDLE_LOOKUP,
            argument_index=0,
            resolver_symbols=("BCryptOpenAlgorithmProvider",),
        ),
        note="CNG signing; argument 0 is the key handle",
    ),
    HookDef(
        symbol="BCryptVerifySignature",
        library=HookLibrary.CNG,
        operation=HookOperation.VERIFY,
        identity=IdentityPlan(
            source=IdentitySource.HANDLE_LOOKUP,
            argument_index=0,
            resolver_symbols=("BCryptOpenAlgorithmProvider",),
        ),
        note="CNG verification; argument 0 is the key handle",
    ),
    HookDef(
        symbol="BCryptGenerateKeyPair",
        library=HookLibrary.CNG,
        operation=HookOperation.KEY_GENERATION,
        identity=IdentityPlan(
            source=IdentitySource.HANDLE_LOOKUP,
            argument_index=0,
            resolver_symbols=("BCryptOpenAlgorithmProvider",),
        ),
        note=(
            "the PQC-critical CNG hook; argument 0 is the algorithm handle and argument 2 the key "
            "length in bits"
        ),
    ),
    HookDef(
        symbol="BCryptGenerateSymmetricKey",
        library=HookLibrary.CNG,
        operation=HookOperation.KEY_GENERATION,
        identity=IdentityPlan(
            source=IdentitySource.HANDLE_LOOKUP,
            argument_index=0,
            resolver_symbols=("BCryptOpenAlgorithmProvider",),
        ),
        note="symmetric key creation; argument 0 is the algorithm handle",
    ),
    HookDef(
        symbol="BCryptCreateHash",
        library=HookLibrary.CNG,
        operation=HookOperation.HASH,
        identity=IdentityPlan(
            source=IdentitySource.HANDLE_LOOKUP,
            argument_index=0,
            resolver_symbols=("BCryptOpenAlgorithmProvider",),
        ),
        note="CNG hashing and HMAC construction; argument 0 is the algorithm handle",
    ),
    HookDef(
        symbol="BCryptSecretAgreement",
        library=HookLibrary.CNG,
        operation=HookOperation.KEY_AGREEMENT,
        identity=IdentityPlan(
            source=IdentitySource.HANDLE_LOOKUP,
            argument_index=0,
            resolver_symbols=("BCryptOpenAlgorithmProvider",),
        ),
        note="CNG key agreement - the ECDH path on Windows; argument 0 is the private key handle",
    ),
    HookDef(
        symbol="BCryptDeriveKeyPBKDF2",
        library=HookLibrary.CNG,
        operation=HookOperation.KDF,
        identity=IdentityPlan(
            source=IdentitySource.HANDLE_LOOKUP,
            argument_index=0,
            resolver_symbols=("BCryptOpenAlgorithmProvider",),
        ),
        note="password-based KDF with a runtime-only iteration count; argument 0 is the PRF handle",
    ),
    HookDef(
        symbol="CCCrypt",
        library=HookLibrary.COMMONCRYPTO,
        operation=HookOperation.ENCRYPT,
        identity=IdentityPlan(source=IdentitySource.ENUM_ARGUMENT, argument_index=1),
        enum_table="cipher",
        operation_argument_index=0,
        operation_by_argument_value=(
            (0, HookOperation.ENCRYPT),
            (1, HookOperation.DECRYPT),
        ),
        note=(
            "the one-shot symmetric entry point; argument 1 is a CCAlgorithm and argument 0 is "
            "kCCEncrypt/kCCDecrypt, so neither the algorithm nor the direction is guessed"
        ),
    ),
    HookDef(
        symbol="CCCryptorCreate",
        library=HookLibrary.COMMONCRYPTO,
        operation=HookOperation.ENCRYPT,
        identity=IdentityPlan(source=IdentitySource.ENUM_ARGUMENT, argument_index=1),
        enum_table="cipher",
        operation_argument_index=0,
        operation_by_argument_value=(
            (0, HookOperation.ENCRYPT),
            (1, HookOperation.DECRYPT),
        ),
        note="the streaming symmetric entry point, same argument layout as CCCrypt",
    ),
    HookDef(
        symbol="CCCryptorCreateWithMode",
        library=HookLibrary.COMMONCRYPTO,
        operation=HookOperation.ENCRYPT,
        identity=IdentityPlan(source=IdentitySource.ENUM_ARGUMENT, argument_index=2),
        enum_table="cipher",
        operation_argument_index=0,
        operation_by_argument_value=(
            (0, HookOperation.ENCRYPT),
            (1, HookOperation.DECRYPT),
        ),
        note=(
            "the mode-explicit constructor: argument 3 is the CCAlgorithm, argument 1 the mode - "
            "reached by anything using CTR or XTS"
        ),
    ),
    HookDef(
        symbol="CCHmacInit",
        library=HookLibrary.COMMONCRYPTO,
        operation=HookOperation.MAC,
        identity=IdentityPlan(source=IdentitySource.ENUM_ARGUMENT, argument_index=1),
        enum_table="hmac",
        note="HMAC construction; argument 1 is a CCHmacAlgorithm naming the digest",
    ),
    HookDef(
        symbol="CCKeyDerivationPBKDF",
        library=HookLibrary.COMMONCRYPTO,
        operation=HookOperation.KDF,
        identity=IdentityPlan(source=IdentitySource.ENUM_ARGUMENT, argument_index=5),
        enum_table="prf",
        note=(
            "password-based KDF; argument 5 is the CCPseudoRandomAlgorithm and argument 6 the "
            "iteration count, a runtime-only fact"
        ),
    ),
    HookDef(
        symbol="CC_MD2_Init",
        library=HookLibrary.COMMONCRYPTO,
        operation=HookOperation.HASH,
        identity=IdentityPlan(source=IdentitySource.SYMBOL_NAME),
        algorithm_from_symbol="MD2",
        note="MD2 hashing; the symbol names the algorithm, so no table is involved",
    ),
    HookDef(
        symbol="CC_MD4_Init",
        library=HookLibrary.COMMONCRYPTO,
        operation=HookOperation.HASH,
        identity=IdentityPlan(source=IdentitySource.SYMBOL_NAME),
        algorithm_from_symbol="MD4",
        note="MD4 hashing; the symbol names the algorithm, so no table is involved",
    ),
    HookDef(
        symbol="CC_MD5_Init",
        library=HookLibrary.COMMONCRYPTO,
        operation=HookOperation.HASH,
        identity=IdentityPlan(source=IdentitySource.SYMBOL_NAME),
        algorithm_from_symbol="MD5",
        note="MD5 hashing; the symbol names the algorithm, so no table is involved",
    ),
    HookDef(
        symbol="CC_SHA1_Init",
        library=HookLibrary.COMMONCRYPTO,
        operation=HookOperation.HASH,
        identity=IdentityPlan(source=IdentitySource.SYMBOL_NAME),
        algorithm_from_symbol="SHA1",
        note="SHA1 hashing; the symbol names the algorithm, so no table is involved",
    ),
    HookDef(
        symbol="CC_SHA224_Init",
        library=HookLibrary.COMMONCRYPTO,
        operation=HookOperation.HASH,
        identity=IdentityPlan(source=IdentitySource.SYMBOL_NAME),
        algorithm_from_symbol="SHA224",
        note="SHA224 hashing; the symbol names the algorithm, so no table is involved",
    ),
    HookDef(
        symbol="CC_SHA256_Init",
        library=HookLibrary.COMMONCRYPTO,
        operation=HookOperation.HASH,
        identity=IdentityPlan(source=IdentitySource.SYMBOL_NAME),
        algorithm_from_symbol="SHA256",
        note="SHA256 hashing; the symbol names the algorithm, so no table is involved",
    ),
    HookDef(
        symbol="CC_SHA384_Init",
        library=HookLibrary.COMMONCRYPTO,
        operation=HookOperation.HASH,
        identity=IdentityPlan(source=IdentitySource.SYMBOL_NAME),
        algorithm_from_symbol="SHA384",
        note="SHA384 hashing; the symbol names the algorithm, so no table is involved",
    ),
    HookDef(
        symbol="CC_SHA512_Init",
        library=HookLibrary.COMMONCRYPTO,
        operation=HookOperation.HASH,
        identity=IdentityPlan(source=IdentitySource.SYMBOL_NAME),
        algorithm_from_symbol="SHA512",
        note="SHA512 hashing; the symbol names the algorithm, so no table is involved",
    ),
    HookDef(
        symbol="init",
        library=HookLibrary.JCA,
        operation=HookOperation.ENCRYPT,
        identity=IdentityPlan(
            source=IdentitySource.ARGUMENT_STRING,
            argument_index=0,
            resolver_symbols=("getInstance",),
        ),
        owner="javax.crypto.Cipher",
        operation_argument_index=0,
        operation_by_argument_value=(
            (1, HookOperation.ENCRYPT),
            (2, HookOperation.DECRYPT),
            (3, HookOperation.ENCRYPT),
            (4, HookOperation.DECRYPT),
        ),
        note=(
            "opmode 1/2 are ENCRYPT_MODE/DECRYPT_MODE; 3/4 are WRAP/UNWRAP, which encrypt and "
            "decrypt a key"
        ),
    ),
    HookDef(
        symbol="initSign",
        library=HookLibrary.JCA,
        operation=HookOperation.SIGN,
        identity=IdentityPlan(
            source=IdentitySource.ARGUMENT_STRING,
            argument_index=0,
            resolver_symbols=("getInstance",),
        ),
        owner="java.security.Signature",
        note="a distinct method from initVerify, so signing and verification are never conflated",
    ),
    HookDef(
        symbol="initVerify",
        library=HookLibrary.JCA,
        operation=HookOperation.VERIFY,
        identity=IdentityPlan(
            source=IdentitySource.ARGUMENT_STRING,
            argument_index=0,
            resolver_symbols=("getInstance",),
        ),
        owner="java.security.Signature",
        note="the verification counterpart of initSign",
    ),
    HookDef(
        symbol="getInstance",
        library=HookLibrary.JCA,
        operation=HookOperation.HASH,
        identity=IdentityPlan(source=IdentitySource.ARGUMENT_STRING, argument_index=0),
        owner="java.security.MessageDigest",
        note=(
            "the engine's operation is fixed by the class, so getInstance alone is a complete "
            "observation"
        ),
    ),
    HookDef(
        symbol="getInstance",
        library=HookLibrary.JCA,
        operation=HookOperation.MAC,
        identity=IdentityPlan(source=IdentitySource.ARGUMENT_STRING, argument_index=0),
        owner="javax.crypto.Mac",
        note="MAC engine; algorithm name is argument 0",
    ),
    HookDef(
        symbol="getInstance",
        library=HookLibrary.JCA,
        operation=HookOperation.KEY_GENERATION,
        identity=IdentityPlan(source=IdentitySource.ARGUMENT_STRING, argument_index=0),
        owner="javax.crypto.KeyGenerator",
        note="symmetric key generation",
    ),
    HookDef(
        symbol="getInstance",
        library=HookLibrary.JCA,
        operation=HookOperation.KEY_GENERATION,
        identity=IdentityPlan(source=IdentitySource.ARGUMENT_STRING, argument_index=0),
        owner="java.security.KeyPairGenerator",
        note="the PQC-critical JVM hook: asymmetric key generation",
    ),
    HookDef(
        symbol="getInstance",
        library=HookLibrary.JCA,
        operation=HookOperation.KEY_AGREEMENT,
        identity=IdentityPlan(source=IdentitySource.ARGUMENT_STRING, argument_index=0),
        owner="javax.crypto.KeyAgreement",
        note="ECDH/DH key agreement on the JVM",
    ),
    HookDef(
        symbol="getInstance",
        library=HookLibrary.JCA,
        operation=HookOperation.KDF,
        identity=IdentityPlan(source=IdentitySource.ARGUMENT_STRING, argument_index=0),
        owner="javax.crypto.SecretKeyFactory",
        note="where PBKDF2 is reached on the JVM",
    ),
    HookDef(
        symbol="getInstance",
        library=HookLibrary.JCA,
        operation=HookOperation.CERTIFICATE_KEY_LOADING,
        identity=IdentityPlan(source=IdentitySource.ARGUMENT_STRING, argument_index=0),
        owner="java.security.KeyFactory",
        note="key material loaded from an encoding rather than generated",
    ),
    HookDef(
        symbol="getInstance",
        library=HookLibrary.JCA,
        operation=HookOperation.TLS_HANDSHAKE,
        identity=IdentityPlan(source=IdentitySource.ARGUMENT_STRING, argument_index=0),
        owner="javax.net.ssl.SSLContext",
        note="the requested protocol version, as asked for rather than as configured",
    ),
)

IDENTITY_PROBES: tuple[IdentityProbe, ...] = (
    IdentityProbe(
        symbol="BCryptOpenAlgorithmProvider",
        library=HookLibrary.CNG,
        source=IdentitySource.ARGUMENT_STRING,
        argument_index=1,
        handle_argument_index=0,
        binds="algorithm-handle",
        note=(
            "the only place a CNG algorithm appears as a name; every later BCrypt call carries a "
            "handle derived from it"
        ),
    ),
    IdentityProbe(
        symbol="BCryptGenerateSymmetricKey",
        library=HookLibrary.CNG,
        source=IdentitySource.HANDLE_LOOKUP,
        argument_index=0,
        handle_argument_index=1,
        binds="key-handle",
        note=(
            "carries the algorithm's name from its handle onto the key handle, which is all "
            "BCryptEncrypt ever sees"
        ),
    ),
    IdentityProbe(
        symbol="BCryptGenerateKeyPair",
        library=HookLibrary.CNG,
        source=IdentitySource.HANDLE_LOOKUP,
        argument_index=0,
        handle_argument_index=1,
        binds="key-handle",
        note="the asymmetric half of the same rebind, reaching BCryptSignHash",
    ),
    IdentityProbe(
        symbol="BCryptCreateHash",
        library=HookLibrary.CNG,
        source=IdentitySource.HANDLE_LOOKUP,
        argument_index=0,
        handle_argument_index=1,
        binds="hash-handle",
        note="binds the digest name onto the hash handle BCryptHashData will carry",
    ),
    IdentityProbe(
        symbol="getInstance",
        library=HookLibrary.JCA,
        source=IdentitySource.ARGUMENT_STRING,
        argument_index=0,
        handle_argument_index=0,
        binds="cipher-instance",
        owner="javax.crypto.Cipher",
        note=(
            "reveals a transformation string that may have been decrypted or assembled moments "
            "earlier; Cipher.init then says which direction it is used in"
        ),
    ),
    IdentityProbe(
        symbol="getInstance",
        library=HookLibrary.JCA,
        source=IdentitySource.ARGUMENT_STRING,
        argument_index=0,
        handle_argument_index=0,
        binds="signature-instance",
        owner="java.security.Signature",
        note="names the signature algorithm; initSign/initVerify says which operation follows",
    ),
)

CNG_ALGORITHM_IDENTIFIERS: tuple[AlgorithmIdentifier, ...] = (
    AlgorithmIdentifier(constant="BCRYPT_3DES_112_ALGORITHM", value="3DES_112"),
    AlgorithmIdentifier(constant="BCRYPT_3DES_ALGORITHM", value="3DES"),
    AlgorithmIdentifier(constant="BCRYPT_AES_ALGORITHM", value="AES"),
    AlgorithmIdentifier(constant="BCRYPT_AES_CMAC_ALGORITHM", value="AES-CMAC"),
    AlgorithmIdentifier(constant="BCRYPT_AES_GMAC_ALGORITHM", value="AES-GMAC"),
    AlgorithmIdentifier(constant="BCRYPT_CAPI_KDF_ALGORITHM", value="CAPI_KDF"),
    AlgorithmIdentifier(constant="BCRYPT_CHACHA20_POLY1305_ALGORITHM", value="CHACHA20_POLY1305"),
    AlgorithmIdentifier(constant="BCRYPT_DESX_ALGORITHM", value="DESX"),
    AlgorithmIdentifier(constant="BCRYPT_DES_ALGORITHM", value="DES"),
    AlgorithmIdentifier(constant="BCRYPT_DH_ALGORITHM", value="DH"),
    AlgorithmIdentifier(constant="BCRYPT_DSA_ALGORITHM", value="DSA"),
    AlgorithmIdentifier(constant="BCRYPT_ECDH_ALGORITHM", value="ECDH"),
    AlgorithmIdentifier(constant="BCRYPT_ECDH_P256_ALGORITHM", value="ECDH_P256"),
    AlgorithmIdentifier(constant="BCRYPT_ECDH_P384_ALGORITHM", value="ECDH_P384"),
    AlgorithmIdentifier(constant="BCRYPT_ECDH_P521_ALGORITHM", value="ECDH_P521"),
    AlgorithmIdentifier(constant="BCRYPT_ECDSA_ALGORITHM", value="ECDSA"),
    AlgorithmIdentifier(constant="BCRYPT_ECDSA_P256_ALGORITHM", value="ECDSA_P256"),
    AlgorithmIdentifier(constant="BCRYPT_ECDSA_P384_ALGORITHM", value="ECDSA_P384"),
    AlgorithmIdentifier(constant="BCRYPT_ECDSA_P521_ALGORITHM", value="ECDSA_P521"),
    AlgorithmIdentifier(constant="BCRYPT_HKDF_ALGORITHM", value="HKDF"),
    AlgorithmIdentifier(constant="BCRYPT_HKDF_HASH_ALGORITHM", value="HkdfHashAlgorithm"),
    AlgorithmIdentifier(constant="BCRYPT_MD2_ALGORITHM", value="MD2"),
    AlgorithmIdentifier(constant="BCRYPT_MD4_ALGORITHM", value="MD4"),
    AlgorithmIdentifier(constant="BCRYPT_MD5_ALGORITHM", value="MD5"),
    AlgorithmIdentifier(constant="BCRYPT_PBKDF2_ALGORITHM", value="PBKDF2"),
    AlgorithmIdentifier(constant="BCRYPT_RC2_ALGORITHM", value="RC2"),
    AlgorithmIdentifier(constant="BCRYPT_RC4_ALGORITHM", value="RC4"),
    AlgorithmIdentifier(constant="BCRYPT_RNG_ALGORITHM", value="RNG"),
    AlgorithmIdentifier(constant="BCRYPT_RNG_DUAL_EC_ALGORITHM", value="DUALECRNG"),
    AlgorithmIdentifier(constant="BCRYPT_RNG_FIPS186_DSA_ALGORITHM", value="FIPS186DSARNG"),
    AlgorithmIdentifier(constant="BCRYPT_RSA_ALGORITHM", value="RSA"),
    AlgorithmIdentifier(constant="BCRYPT_RSA_SIGN_ALGORITHM", value="RSA_SIGN"),
    AlgorithmIdentifier(constant="BCRYPT_SHA1_ALGORITHM", value="SHA1"),
    AlgorithmIdentifier(constant="BCRYPT_SHA256_ALGORITHM", value="SHA256"),
    AlgorithmIdentifier(constant="BCRYPT_SHA384_ALGORITHM", value="SHA384"),
    AlgorithmIdentifier(constant="BCRYPT_SHA512_ALGORITHM", value="SHA512"),
    AlgorithmIdentifier(constant="BCRYPT_SP800108_CTR_HMAC_ALGORITHM", value="SP800_108_CTR_HMAC"),
    AlgorithmIdentifier(constant="BCRYPT_SP80056A_CONCAT_ALGORITHM", value="SP800_56A_CONCAT"),
    AlgorithmIdentifier(constant="BCRYPT_TLS1_1_KDF_ALGORITHM", value="TLS1_1_KDF"),
    AlgorithmIdentifier(constant="BCRYPT_TLS1_2_KDF_ALGORITHM", value="TLS1_2_KDF"),
    AlgorithmIdentifier(constant="BCRYPT_XTS_AES_ALGORITHM", value="XTS-AES"),
)

HOOKS_BY_LIBRARY: dict[HookLibrary, tuple[HookDef, ...]] = {
    library: tuple(hook for hook in HOOKS if hook.library is library) for library in HookLibrary
}

CNG_ALGORITHM_NAME_BY_CONSTANT: dict[str, str] = {
    identifier.constant: identifier.value for identifier in CNG_ALGORITHM_IDENTIFIERS
}

# CommonCrypto passes its algorithm as a bare integer. These are the
# library's own enumerations, read out of its headers — `HookDef.enum_table`
# names which one a given hook's argument belongs to.
COMMONCRYPTO_ENUMS: dict[str, tuple[EnumIdentifier, ...]] = {
    "cipher": (
        EnumIdentifier(constant="kCCAlgorithmAES128", value=0, name="AES128"),
        EnumIdentifier(constant="kCCAlgorithmDES", value=1, name="DES"),
        EnumIdentifier(constant="kCCAlgorithm3DES", value=2, name="3DES"),
        EnumIdentifier(constant="kCCAlgorithmCAST", value=3, name="CAST"),
        EnumIdentifier(constant="kCCAlgorithmRC4", value=4, name="RC4"),
        EnumIdentifier(constant="kCCAlgorithmRC2", value=5, name="RC2"),
        EnumIdentifier(constant="kCCAlgorithmBlowfish", value=6, name="Blowfish"),
    ),
    "hmac": (
        EnumIdentifier(constant="kCCHmacAlgSHA1", value=0, name="SHA1"),
        EnumIdentifier(constant="kCCHmacAlgMD5", value=1, name="MD5"),
        EnumIdentifier(constant="kCCHmacAlgSHA256", value=2, name="SHA256"),
        EnumIdentifier(constant="kCCHmacAlgSHA384", value=3, name="SHA384"),
        EnumIdentifier(constant="kCCHmacAlgSHA512", value=4, name="SHA512"),
        EnumIdentifier(constant="kCCHmacAlgSHA224", value=5, name="SHA224"),
    ),
    "prf": (
        EnumIdentifier(constant="kCCPRFHmacAlgSHA1", value=1, name="SHA1"),
        EnumIdentifier(constant="kCCPRFHmacAlgSHA224", value=2, name="SHA224"),
        EnumIdentifier(constant="kCCPRFHmacAlgSHA256", value=3, name="SHA256"),
        EnumIdentifier(constant="kCCPRFHmacAlgSHA384", value=4, name="SHA384"),
        EnumIdentifier(constant="kCCPRFHmacAlgSHA512", value=5, name="SHA512"),
    ),
}

COMMONCRYPTO_NAME_BY_VALUE: dict[str, dict[int, str]] = {
    table: {entry.value: entry.name for entry in entries}
    for table, entries in COMMONCRYPTO_ENUMS.items()
}
