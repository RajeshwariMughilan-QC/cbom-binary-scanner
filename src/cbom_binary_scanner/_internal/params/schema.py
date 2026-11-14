"""Call-site parameter rules: which function denotes which algorithm, and where its parameters are.

A rule is knowledge about a library API, independent of any binary and of the engine that
reads the binary: `crypto/rsa.GenerateKey` is RSA key generation and its second argument is the
key size in bits. The engine (Ghidra, `params/ghidra/`) only reports facts -- every call with the
values each argument can take; `params/apply.py` turns facts into parameters with these rules.

Rules live in TOML files beside this module, one schema for all of them:

- `go_rules_pqca.toml` -- GENERATED from PQCA/sonar-cryptography's Go rules
  (`vendor/sonar-cryptography-go-rules`, Apache-2.0) by `scripts/generate_go_param_rules.py`.
  Never edited by hand; a rule there is changed by overriding it.
- `go_rules.toml` -- written here: what PQCA's set lacks (dossier 0019) and corrections to it.
  A rule with `extends = "<id>"` adds its params, struct fields and implied values to that rule
  (the usual case: PQCA names the API, we add an argument it does not read); `replaces = "<id>"`
  takes that rule's place entirely; `disabled = true` with `replaces` withdraws one.

C (dossier 0020), the same schema:

- `c_rules_openssl.toml` -- GENERATED from OpenSSL 1.1.1w / 3.5.0 headers by
  `scripts/generate_c_param_rules.py`: a macro API is a rule on the function it expands to,
  with `when` conditions on the expansion's constant arguments.
- `c_rules.toml` -- written here; `when` names header constants, resolved at load.
- `c_rules_windows.toml` (dossier 0021) and `c_rules_mbedtls.toml` (dossier 0022) -- GENERATED
  from mingw-w64's and mbedTLS's headers; mbedTLS rules carry `library_abi` and decoders named
  `name:family`, because mbedTLS renumbers its enums between release lines.

Every Go rule is validated against Go's own API listing (`vendor/go-crypto-api`) by
`params/validate.py`: the function must exist, the argument position must exist, and its Go
type must suit the decoder.

Python (dossier 0024), the same schema: `python_rules_pqca.toml` (GENERATED from
sonar-cryptography's Python rules), `python_rules_kb.toml` (GENERATED from the knowledge base's
Python decision points) and `python_rules.toml` (written here). Symbols are dotted names as the
bytecode resolves them (`cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key`);
a method on an object a call made is `<maker>.<method>`; an attribute assignment is a `store`
fact on `<owner>.<attribute>=` (`ssl.SSLContext.minimum_version=`), its value argument 1.
"""

from __future__ import annotations

from dataclasses import dataclass

# What a parameter is, in the scanner's vocabulary (evidence.CryptoParameters and its
# extensions). A rule naming anything else is rejected by the loader.
FIELDS = frozenset(
    {
        "key_size",  # with unit: bits or bytes
        "curve",
        "hash_algorithm",
        "mode",
        "padding",
        "salt_size",
        "iterations",
        "output_size",
        "nonce_size",
        "tag_size",
        "tls_groups",
        "tls_versions",
        "cipher_suites",
        "algorithm",  # an argument that names the algorithm: EVP_CIPHER_fetch(NULL, "AES-256-GCM")
        "parameter_set",  # a named parameter set: LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W8
        # Password-hash / KDF costs beyond the iteration count (dossier 0024, decision 8):
        # scrypt's block size r and Argon2's memory in KiB; scrypt's p and Argon2's lanes.
        "memory_cost",
        "parallelism",
        # The standard or competition round a parameter set implements (liboqs, dossier 0025):
        # liboqs 0.10's ML-KEM-768 is the FIPS 203 draft, 0.11's FIPS 203.
        "edition",
    }
)

UNITS = frozenset({"", "bits", "bytes"})

# Fields whose values are numbers: an implied value of one is reported as a number, as read ones.
NUMERIC_FIELDS = frozenset(
    {"key_size", "salt_size", "iterations", "output_size", "nonce_size", "tag_size",
     "memory_cost", "parallelism"}
)  # fmt: skip

# How a recovered argument value becomes the field (params/decode.py implements each).
DECODERS = frozenset(
    {
        "int",  # the value itself
        "slice_len",  # a Go slice argument: its length
        "kib_bytes",  # a memory size in KiB (Argon2) -> bytes
        "pow2",  # a log2 cost (bcrypt) -> rounds
        "jwt_algorithm",  # a golang-jwt SigningMethod variable -> algorithm (PS512 -> RSA)
        "jwt_hash",  # ... its hash (SHA-512)
        "jwt_padding",  # ... its RSA padding (PSS, PKCS1v15)
        "jwt_curve",  # ... its curve (ES384 -> P-384)
        "crypto_hash",  # a crypto.Hash number -> hash name (5 -> SHA-256)
        "hash_func",  # a hash constructor passed as a value (sha256.New) -> hash name
        "curve_value",  # an elliptic.Curve / ecdh.Curve value -> curve name
        "tls_curve_ids",  # a []tls.CurveID -> group names (4588 -> X25519MLKEM768)
        "tls_version",  # a TLS version number -> TLS 1.x
        "tls_cipher_suites",  # a []uint16 of suite IDs -> suite names
        # C (dossier 0020); tables in c_constants_generated.py
        "c_size",  # a C length (bits or bytes): positive only; 0 means "not given here"
        "algorithm_func",  # what a factory returned (EVP_aes_256_gcm()) -> its rule's algorithm
        "openssl_nid",  # an OpenSSL NID -> the object's name (672 -> SHA-256)
        "openssl_nid_curve",  # an OpenSSL NID that is a curve (415 -> P-256)
        "openssl_pkey_id",  # an EVP_PKEY_* type (6 -> RSA)
        "openssl_rsa_padding",  # an RSA_*_PADDING number (4 -> OAEP)
        "openssl_pss_saltlen",  # a PSS salt length in bytes, or RSA_PSS_SALTLEN_* (-1 -> digest)
        "openssl_tls_version",  # TLS1_2_VERSION (0x0303) -> TLS 1.2, DTLS too
        "openssl_name",  # an algorithm name string (EVP_CIPHER_fetch, EVP_get_digestbyname)
        "openssl_curve_name",  # a curve or group name string (EVP_EC_gen("P-384"))
        "openssl_cipher_list",  # an OpenSSL cipher string -> suite names, else the string itself
        "openssl_groups_list",  # "X25519:P-256" -> group names
        # Windows (dossier 0021); tables in win_constants_generated.py
        "mem_u32",  # a pointer to a DWORD the caller filled (BCryptSetProperty KeyLength)
        "cng_algorithm",  # a CNG identifier (L"SHA256") -> algorithm (SHA-256)
        "cng_curve",  # a CNG identifier that fixes the curve (L"ECDSA_P384") -> P-384
        "cng_chaining_mode",  # L"ChainingModeGCM" -> GCM
        "cng_curve_name",  # an ECCCurveName property value (L"nistP384") -> P-384
        "cng_blob",  # a key-blob type (L"RSAPUBLICBLOB") -> the key's algorithm
        "capi_alg_id",  # a CryptoAPI ALG_ID (CALG_AES_256) -> algorithm
        "capi_key_bits",  # CryptGenKey flags: the key size in the upper 16 bits
        "capi_mode_ptr",  # a pointer to a CRYPT_MODE_* DWORD (CryptSetKeyParam KP_MODE)
        "capi_alg_id_ptr",  # a pointer to a struct starting with an ALG_ID (HMAC_INFO)
        "schannel_protocols",  # a pointer to an SCHANNEL_CRED -> the protocols it enables
        # mbedTLS / PSA Crypto (dossier 0022): written `name:family` -- the release family whose
        # numbers apply (`any`: values every vendored release agrees on); params/mbedtls_decode.py
        "mbedtls_md",  # mbedtls_md_type_t -> hash
        "mbedtls_md_list",  # a zero-terminated mbedtls_md_type_t list -> hashes
        "mbedtls_cipher",  # mbedtls_cipher_type_t -> algorithm (AES-128-GCM)
        "mbedtls_cipher_mode",  # mbedtls_cipher_type_t -> its mode
        "mbedtls_cipher_bits",  # mbedtls_cipher_type_t -> its key size
        "mbedtls_cipher_id",  # mbedtls_cipher_id_t -> block cipher
        "mbedtls_mode",  # mbedtls_cipher_mode_t -> mode
        "mbedtls_padding",  # mbedtls_cipher_padding_t -> padding
        "mbedtls_ecp",  # mbedtls_ecp_group_id -> curve
        "mbedtls_ecp_list",  # a zero-terminated mbedtls_ecp_group_id list -> curves
        "mbedtls_pk",  # mbedtls_pk_type_t -> algorithm
        "mbedtls_rsa_padding",  # MBEDTLS_RSA_PKCS_V15 / V21
        "mbedtls_ssl_minor",  # MBEDTLS_SSL_MINOR_VERSION_* (major 3) -> TLS 1.x
        "mbedtls_tls_version",  # mbedtls_ssl_protocol_version -> TLS 1.x
        "mbedtls_ssl_config_min",  # a mbedtls_ssl_config on the stack -> its min TLS version
        "mbedtls_ssl_config_max",  # ... its max TLS version
        "mbedtls_sha3",  # mbedtls_sha3_id -> SHA3-*
        "mbedtls_lms",  # LMS / LM-OTS type -> parameter set
        "psa_alg",  # psa_algorithm_t -> algorithm
        "psa_alg_hash",  # psa_algorithm_t -> its hash (PSA_ALG_RSA_PSS(PSA_ALG_SHA_256))
        "psa_alg_mode",  # psa_algorithm_t -> its mode (PSA_ALG_GCM)
        "psa_alg_padding",  # psa_algorithm_t -> its padding (OAEP, PKCS7)
        "psa_key_type",  # psa_key_type_t -> algorithm
        "psa_attr_algorithm",  # a psa_key_attributes_t on the stack -> the key's algorithm
        "psa_attr_bits",  # ... its size in bits
        "psa_attr_curve",  # ... its curve (ECC family + bits)
        "psa_attr_hash",  # ... the hash of the algorithm its policy permits
        "psa_attr_mode",  # ... the mode of that algorithm
        "psa_attr_padding",  # ... the padding of that algorithm
        "tls_suite_id_list",  # a zero-terminated int[] of IANA cipher-suite ids -> names
        "tls_group_id_list",  # a zero-terminated uint16_t[] of IANA group ids -> names
        # liboqs (dossier 0025): `name:family`, an identifier string -> one field of it, from
        # the soname family's table; params/liboqs_decode.py
        "liboqs_algorithm",  # "ML-KEM-768" -> itself; "SLH_DSA_PURE_SHA2_128S" -> SLH-DSA-...
        "liboqs_parameter_set",  # "LMS_SHA256_H5_W1" -> itself (LMS, XMSS)
        "liboqs_edition",  # "ML-KEM-768" under liboqs.so.5 -> FIPS 203 draft
        "liboqs_hash",  # a HashSLH-DSA identifier -> its prehash
        # libsodium / libargon2 (dossier 0026); params/sodium_decode.py. `:family` as liboqs.
        "sodium_limit",  # a cost as a number or a limit function's result -> the number
        "sodium_pwhash_alg",  # crypto_pwhash_ALG_* (1, 2, or crypto_pwhash_alg_*()) -> Argon2i/id
        "sodium_scrypt_n",  # scrypt (opslimit, memlimit; with_arg) -> N, as libsodium picks it
        "sodium_scrypt_p",  # ... -> p
        "sodium_scrypt_memory",  # ... -> 128 * N * r bytes
        "scrypt_memory",  # scrypt N (with_arg r) -> 128 * N * r bytes
        "argon2_type",  # argon2_type (0 d, 1 i, 2 id) -> Argon2d / Argon2i / Argon2id
        "argon2_version",  # ARGON2_VERSION_10 / _13 -> v1.0 / v1.3
        "argon2_ctx_t_cost",  # an argon2_context on the stack -> t_cost (passes)
        "argon2_ctx_memory",  # ... -> m_cost KiB, as bytes
        "argon2_ctx_lanes",  # ... -> lanes
        "argon2_ctx_version",  # ... -> v1.0 / v1.3
        "argon2_ctx_outlen",  # ... -> output length
        "argon2_ctx_saltlen",  # ... -> salt length
        # s2n-tls (dossier 0029); params/s2n_decode.py. A security-policy name string ->
        "s2n_policy_name",  # the name as written ("20240501", "default_tls13")
        "s2n_policy_versions",  # the TLS versions it allows ("TLS 1.2, TLS 1.3")
        "s2n_policy_suites",  # its cipher suites, IANA names, in order
        "s2n_policy_groups",  # its post-quantum groups and curves, in order
        # NSS (dossier 0030); params/nss_decode.py. A number at the call ->
        "nss_ckm_algorithm",  # a CKM_* mechanism -> algorithm (CKM_AES_GCM -> AES)
        "nss_ckm_mode",  # ... its mode (GCM)
        "nss_ckm_padding",  # ... its padding (CKM_RSA_PKCS_OAEP -> OAEP)
        "nss_ckm_hash",  # ... its hash (CKM_SHA256_HMAC -> SHA-256)
        "nss_oid_algorithm",  # a SECOidTag -> algorithm (SEC_OID_SHA256 -> SHA-256)
        "nss_oid_hash",  # ... its hash (SEC_OID_PKCS1_SHA384_WITH_RSA_ENCRYPTION -> SHA-384)
        "nss_oid_padding",  # ... its padding
        "nss_hash_type",  # a HASH_HashType -> hash
        "nss_suite",  # a TLS suite id -> IANA name
        "nss_version_range",  # an SSLVersionRange on the stack -> the versions it spans
        # Botan 3 (dossier 0031); params/botan_decode.py. A Botan algorithm name ->
        "botan_algorithm",  # "AES-256/GCM" -> AES; "HMAC(SHA-256)" -> HMAC
        "botan_mode",  # ... GCM
        "botan_padding",  # "AES-128/CBC/PKCS7" -> PKCS7; "PSS(SHA-256)" -> PSS
        "botan_key_size",  # "AES-256/GCM" -> 256 (bits)
        "botan_hash",  # "HMAC(SHA-256)", "PSS(SHA-256)" -> SHA-256
        "botan_curve",  # "secp384r1" -> P-384
        "botan_key_bits",  # create_private_key's params "3072" -> 3072
        "botan_key_curve",  # create_private_key's params "secp384r1" -> P-384
        # Qt 6 (dossier 0031); params/qt_decode.py: enum numbers derived from Qt's headers
        "qt_hash",  # QCryptographicHash::Algorithm (4 -> SHA-256)
        "qt_ssl_protocol",  # QSsl::SslProtocol (7 -> TLS 1.2, TLS 1.3)
        "qt_key_algorithm",  # QSsl::KeyAlgorithm (1 -> RSA)
        # JVM (dossier 0023); params/jvm_decode.py
        "jca_algorithm",  # "AES/GCM/NoPadding" -> AES (the JCA's own name)
        "jca_mode",  # "AES/GCM/NoPadding" -> GCM
        "jca_padding",  # "AES/CBC/PKCS5Padding" -> PKCS7; "SHA256withRSA" -> PKCS1v15
        "jca_hash",  # "HmacSHA256", "PBKDF2WithHmacSHA1", "SHA256withRSA" -> the hash
        "jca_hash_static",  # an enum constant (getstatic) named like jca_hash reads: its hash
        "static_jca_mode",  # an enum constant wrapping a transformation (generated table)
        "static_jca_padding",  # ... its padding
        "jose_alg_static",  # a JOSE algorithm constant (JWSAlgorithm.RS256) -> as jose_alg
        "tink_algorithm",  # a Tink template name / Predefined constant -> its algorithm
        "tink_key_size",  # a Tink template name / Predefined constant -> its key_size
        "tink_mode",  # a Tink template name / Predefined constant -> its mode
        "tink_padding",  # a Tink template name / Predefined constant -> its padding
        "tink_hash_algorithm",  # a Tink template name / Predefined constant -> its hash_algorithm
        "tink_curve",  # a Tink template name / Predefined constant -> its curve
        "tink_tag_size",  # a Tink template name / Predefined constant -> its tag_size
        "tink_nonce_size",  # a Tink template name / Predefined constant -> its nonce_size
        "tink_salt_size",  # a Tink template name / Predefined constant -> its salt_size
        "jca_curve",  # "secp256r1" -> P-256
        "jca_tls_protocol",  # "TLSv1.3" -> TLS 1.3
        "jca_cipher_suites",  # JSSE suite names, as written
        "jca_mode_name",  # a bare mode token ("GCM": Android KeyProperties)
        "jca_padding_name",  # a bare padding token ("PKCS7Padding", "PSS")
        "jca_hash_name",  # a bare digest name ("SHA-256")
        "xmldsig_algorithm",  # an XML-DSig algorithm URI -> RSA-SHA256
        "xmldsig_digest",  # an XML-DSig / xmlenc URI -> its hash (SHA-256)
        # .NET (dossier 0023); params/dotnet_decode.py
        "dotnet_hash_name",  # HashAlgorithmName.SHA256 -> SHA-256
        "dotnet_curve",  # ECCurve.NamedCurves.nistP256 -> P-256
        "dotnet_cipher_mode",  # CipherMode (1 -> CBC)
        "dotnet_padding_mode",  # PaddingMode (2 -> PKCS7)
        "dotnet_rsa_padding",  # RSAEncryptionPadding / RSASignaturePadding -> PKCS1v15, OAEP, PSS
        "dotnet_oaep_hash",  # RSAEncryptionPadding.OaepSHA256 -> SHA-256
        "dotnet_tls_protocols",  # SslProtocols / SecurityProtocolType flags -> TLS 1.x
        "dotnet_length",  # a count or a byte[]'s length
        "dotnet_algorithm_name",  # a CryptoConfig name -> algorithm
        # Python (dossier 0024); params/python_decode.py. Values from python/facts.py:
        # {"int"}, {"str"}, {"len"} (a bytes constant), {"name": "Crypto.Cipher.AES.MODE_GCM"}
        # (a dotted constant), {"call": "...hashes.SHA256"} (an object a call made).
        "py_int",  # an int constant
        "py_len",  # a bytes constant's length
        "py_symbol",  # a dotted constant -> what it stands for (the KB's constants table)
        "py_hash",  # "sha256", hashlib.sha256, hashes.SHA256(), Crypto.Hash.SHA256 -> SHA-256
        "py_curve",  # "P-256", "secp256r1", ec.SECP256R1() -> P-256
        "py_mode",  # AES.MODE_GCM, modes.GCM(...) -> GCM
        "py_object",  # an object a call made -> that call's rule's algorithm (algorithms.AES)
        "py_tls",  # ssl.TLSVersion.TLSv1_2, ssl.PROTOCOL_TLSv1_2, SSL.TLS1_2_VERSION -> TLS 1.2
        "jose_alg",  # a JOSE "alg" name (RS256, ES384, HS256, EdDSA, RSA-OAEP-256) -> algorithm
        # JavaScript (params/js_decode.py, dossier 0034)
        "node_openssl_name",  # a cipher / digest name Node hands OpenSSL ("aes-256-gcm")
        "node_sign_digest",  # createSign("RSA-SHA256") -> SHA-256
        "node_key_type",  # generateKeyPair("rsa-pss") -> RSA-PSS
        "node_rsa_padding",  # crypto.constants.RSA_PKCS1_OAEP_PADDING -> OAEP
        "node_curve",  # "prime256v1" -> P-256
        "node_cipher_list",  # a TLS cipher string
        "node_groups_list",  # a TLS groups / ecdhCurve string
        "webcrypto_name",  # a WebCrypto algorithm name ("AES-GCM", "RSASSA-PKCS1-v1_5")
        "words_bytes",  # crypto-js sizes in 32-bit words -> bytes
        "crypto_js_hasher",  # CryptoJS.algo.SHA256 -> SHA-256
        "forge_md",  # forge.md.sha256.create() / "sha256" -> SHA-256
        "forge_cipher",  # node-forge "AES-GCM" / "3DES-CBC"
        "jose_crv",  # a JOSE "crv" (P-256, Ed25519, X25519)
        "js_argon2_type",  # node-argon2 type: argon2.argon2id or 0/1/2 -> Argon2d/i/id
        # PHP (params/php_decode.py, dossier 0034)
        "php_key_type",  # OPENSSL_KEYTYPE_RSA -> RSA
        "php_rsa_padding",  # OPENSSL_PKCS1_OAEP_PADDING -> OAEP
        "php_openssl_algo",  # OPENSSL_ALGO_SHA256 / "sha256" -> SHA-256
        "php_password_algo",  # PASSWORD_ARGON2ID -> Argon2id
        "php_sodium_limit",  # SODIUM_CRYPTO_PWHASH_OPSLIMIT_* -> libsodium's value
        "php_sodium_alg",  # SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13 -> Argon2id
        "phpseclib_rsa_padding",  # RSA::ENCRYPTION_OAEP -> OAEP (its docblock)
        "phpseclib_mode",  # new AES('gcm') -> GCM
        # Ruby (params/ruby_decode.py, dossier 0034)
        "ruby_digest",  # "SHA256", OpenSSL::Digest.new("SHA256"), Digest::SHA256 -> SHA-256
        "ruby_tls_version",  # :TLS1_2 / OpenSSL::SSL::TLS1_2_VERSION -> TLS 1.2
        "ruby_rsa_padding",  # OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING -> OAEP
        "oqs_mechanism",  # a liboqs mechanism name ("ML-KEM-768") -> as written
        "py_name",  # a library's own algorithm name ("bcrypt", key_type="RSA") -> as written
    }
)

# What the call does to the algorithm (CycloneDX cryptoFunctions, lower case).
OPERATIONS = frozenset(
    {
        "keygen",
        "encrypt",
        "decrypt",
        "sign",
        "verify",
        "encapsulate",
        "decapsulate",
        "key-agreement",
        "derive",
        "digest",
        "mac",
        "generate",  # random bytes
        "config",  # a protocol configuration, not an operation
        "",
    }
)


@dataclass(frozen=True)
class ParamSpec:
    """One argument that carries a parameter.

    `arg` is the position in the Go function's own signature, 1-based; 0 is a method's
    receiver. A generic function's hidden dictionary argument is not counted (apply.py skips it).
    """

    arg: int
    field: str
    decode: str = "int"
    unit: str = ""
    # Python (dossier 0024): the parameter's name. A call that passed it by keyword is read
    # there first (`kwargs`), else at position `arg`; `arg = -1` is keyword-only.
    keyword: str = ""
    # A parameter computed from two arguments (dossier 0026: scrypt's N, r, p from libsodium's
    # opslimit and memlimit): the other argument's values reach the decoder as {"with": value}.
    with_arg: int = 0


@dataclass(frozen=True)
class StructFieldSpec:
    """One field of a configuration struct that carries a parameter (`tls.Config.MinVersion`)."""

    name: str
    field: str
    decode: str


@dataclass(frozen=True)
class Link:
    """An argument whose value is another rule's result (`rsa.SignPSS`'s key is a `GenerateKey`).

    Informational: it says where a parameter that is not at this call may be found."""

    arg: int
    rules: tuple[str, ...]


@dataclass(frozen=True)
class Condition:
    """A rule applies only where argument `arg` is this constant: the rule for one macro over
    a shared ctrl function (`EVP_PKEY_CTX_ctrl(ctx, EVP_PKEY_RSA, ..., <ctrl code>, bits, NULL)`).

    The argument must have exactly this one value; a call whose value is unknown or one of
    several does not match, so a condition never attributes a call to the wrong macro."""

    arg: int
    value: int | str


@dataclass(frozen=True)
class Rule:
    """One API, one meaning.

    `symbols` are Go linker names (`crypto/rsa.GenerateKey`, `crypto/ecdh.(*PrivateKey).ECDH`).
    `symbol_globs` match implementations of an interface method, whose concrete types are
    unexported (`crypto/ecdh.(*).GenerateKey` matches `crypto/ecdh.(*x25519Curve).GenerateKey`).
    `struct` names a configuration type instead of a function: its fields are read where a value
    of that type is built. `since` is the first Go release with the API, from the API listing.
    """

    id: str
    origin: str
    algorithm: str = ""
    kind: str = ""
    operation: str = ""
    symbols: tuple[str, ...] = ()
    symbol_globs: tuple[str, ...] = ()
    # Unexported functions a thin exported wrapper inlines into (`ed25519.Sign` -> `ed25519.sign`):
    # what a binary calls once Go has inlined the wrapper. Not in Go's API, so not validated
    # against it; release-specific, so each one says why in `note`.
    unexported_symbols: tuple[str, ...] = ()
    struct: str = ""
    implies: tuple[
        tuple[str, str], ...
    ] = ()  # (field, value) the call states by itself: GCM, P-256
    # (field, unit) for an implied size (libsodium, dossier 0026: crypto_aead_xchacha20poly1305_
    # ietf_* is a 256-bit key and a 24-byte nonce): the value is then a number in that unit.
    implies_units: tuple[tuple[str, str], ...] = ()
    params: tuple[ParamSpec, ...] = ()
    struct_fields: tuple[StructFieldSpec, ...] = ()
    links: tuple[Link, ...] = ()
    when: tuple[Condition, ...] = ()
    # Only for code with this pointer size (4: 32-bit, 8: 64-bit); 0: any. A call's arguments
    # after a 64-bit parameter are misplaced by Ghidra in 32-bit stdcall code (dossier 0021).
    pointer_size: int = 0
    # Only for a binary that imports one of these library release families (dossier 0022:
    # `mbedtls-3.6`, from its sonames); empty: any. Where one holds, it takes precedence over
    # the unscoped rules for the same function.
    library_abi: tuple[str, ...] = ()
    # The overload's parameter count (managed code: `Cipher.getInstance(String)` vs
    # `(String, Provider)`); -1: any. A call with another count is not this rule's.
    arity: int = -1
    context_kind: str = ""  # PQCA's context tag (RSA, ECDH, KEM, TLS ...), kept for review
    extends: str = ""  # add this rule's params/fields/implies to the rule with that id
    replaces: str = ""
    disabled: bool = False
    note: str = ""
    since: str = ""
