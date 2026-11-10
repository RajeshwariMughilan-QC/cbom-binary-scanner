"""Starter detection profiles (architecture doc §17).

`SHA_256` was added so N3's YARA rules come from profile data.

Big-integer constants are algebraic expressions (`2**255 - 19`) or computed
by derivation functions, never transcribed hex. Constants not yet verified
(secp384r1 `b`; ML-KEM/ML-DSA zeta tables) are omitted; see
docs/x1-knowledge-base.md and the backlog note at the end of this file.
"""

from __future__ import annotations

from cbom_binary_scanner._internal.x1.capa_constants_generated import (
    ENCRYPT_DATA_USING_BLOWFISH_KS0_SBOX1,
    ENCRYPT_DATA_USING_BLOWFISH_KS1_SBOX2,
    ENCRYPT_DATA_USING_BLOWFISH_KS2_SBOX3,
    ENCRYPT_DATA_USING_BLOWFISH_KS3_SBOX4,
    ENCRYPT_DATA_USING_BLOWFISH_PS,
    ENCRYPT_DATA_USING_CAMELLIA_CALCCRYPTO_SBOX,
    ENCRYPT_DATA_USING_DES_SP1,
    ENCRYPT_DATA_USING_DES_SP2,
    ENCRYPT_DATA_USING_DES_SP3,
    ENCRYPT_DATA_USING_DES_SP4,
    ENCRYPT_DATA_USING_DES_SP5,
    ENCRYPT_DATA_USING_DES_SP6,
    ENCRYPT_DATA_USING_DES_SP7,
    ENCRYPT_DATA_USING_DES_SP8,
)
from cbom_binary_scanner._internal.x1.cipher_tables_generated import (
    ARIA_SB2,
    CAST5_S_TABLE0,
    CAST5_S_TABLE1,
    CAST5_S_TABLE2,
    CAST5_S_TABLE3,
    SM4_SBOX,
)
from cbom_binary_scanner._internal.x1.derivations import (
    SALSA20_SIGMA,
    SALSA20_TAU,
    SHA1_INITIAL_HASH,
    compute_aes_sbox,
    compute_keccak_round_constants,
    compute_md5_t_table,
    compute_ml_dsa_ntt_zetas,
    compute_ml_kem_ntt_zetas,
    compute_sha224_initial_words,
    compute_sha256_initial_hash,
    compute_sha256_round_constants,
    compute_sha384_initial_hash,
    compute_sha512_initial_hash,
    compute_sha512_round_constants,
    compute_sha512t_initial_words,
    rows_doubled,
)
from cbom_binary_scanner._internal.x1.des_tables_generated import (
    DES_SBOXES_FIPS46_3,
    DES_SPTRANS_OPENSSL_LE,
)
from cbom_binary_scanner._internal.x1.primitive_tables_generated import (
    ARIA_KEY_CONSTANTS_BE,
    ARIA_KEY_CONSTANTS_WORDS_LE,
    ARIA_S1_WORDS,
    ARIA_S2_WORDS,
    ARIA_X1_WORDS,
    ARIA_X2,
    ARIA_X2_WORDS,
    BLAKE2_SIGMA,
    CAMELLIA_SIGMA_BE,
    CAMELLIA_SIGMA_LE,
    GOST_PI,
    GOST_PI_INVERSE,
    GOSTR3411_CRYPTOPRO_SBOX,
    GOSTR3411_TEST_NIBBLES,
    GOSTR3411_TEST_SBOX,
    RC2_PITABLE,
    SEED_S0,
    SEED_S1,
    SEED_SS0_LE,
    SEED_SS1_LE,
    SEED_SS2_LE,
    SEED_SS3_LE,
    SM3_IV_LE,
    WHIRLPOOL_C0_LE,
    WHIRLPOOL_C0_ROWS_X2,
)
from cbom_binary_scanner._internal.x1.schema import (
    BigIntegerConstant,
    DetectionProfile,
    FixedByteMarker,
    QuantumRisk,
)

# --- Elliptic curves -----------------------------------------------------

CURVE25519_PRIME = 2**255 - 19  # RFC 7748 §4.1

CURVE25519 = DetectionProfile(
    registry_ref="curve25519",
    family="montgomery-curve",
    quantum_risk=QuantumRisk.BROKEN,
    symbols=("X25519", "crypto_scalarmult_curve25519", "curve25519_donna"),
    oids=("1.3.101.110",),  # RFC 8410 §3 — id-X25519
    big_integer_constants=(
        BigIntegerConstant("p", CURVE25519_PRIME, is_modulus=True),
        # a24 = (486662 - 2) / 4 (RFC 7748 §4.1) — the Montgomery curve
        # coefficient constant, small and appears in nearly every
        # implementation regardless of field-element representation.
        BigIntegerConstant("a24", (486662 - 2) // 4),
    ),
    fixed_byte_markers=(),
    sources=("RFC 7748 §4.1 (field prime, curve coefficient)",),
)

ED25519 = DetectionProfile(
    registry_ref="ed25519",
    family="twisted-edwards-curve",
    quantum_risk=QuantumRisk.BROKEN,
    symbols=("ED25519_sign", "ed25519_sign", "crypto_sign_ed25519"),
    oids=("1.3.101.112",),  # RFC 8410 §3 — id-Ed25519
    # Same underlying field prime as Curve25519 (RFC 8032 §5.1) — the two
    # profiles are kept distinct because they're different algorithm
    # identities (signature vs. key agreement) despite sharing a field.
    big_integer_constants=(BigIntegerConstant("p", CURVE25519_PRIME, is_modulus=True),),
    fixed_byte_markers=(),
    sources=("RFC 8032 §5.1 (field prime, shared with Curve25519)",),
)

SECP256R1_PRIME = 2**256 - 2**224 + 2**192 + 2**96 - 1  # FIPS 186-4 D.1.2.3
# Verified against the FIPS 186-4 published generator point (Gx, Gy) via
# the curve equation y^2 = x^3 - 3x + b (mod p) rather than trusted as a
# bare transcription — see tests/_internal/x1/test_profiles.py.
SECP256R1_B = int("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)

SECP256R1 = DetectionProfile(
    registry_ref="secp256r1",
    family="weierstrass-curve",
    quantum_risk=QuantumRisk.BROKEN,
    symbols=("EC_KEY_new_by_curve_name", "prime256v1"),
    oids=("1.2.840.10045.3.1.7",),  # SEC 2 / RFC 5480 — prime256v1 / NIST P-256
    big_integer_constants=(
        BigIntegerConstant("p", SECP256R1_PRIME, is_modulus=True),
        BigIntegerConstant("b", SECP256R1_B),
    ),
    fixed_byte_markers=(),
    sources=(
        "FIPS 186-4 Appendix D.1.2.3 (field prime)",
        "FIPS 186-4 D.1.2.3 curve coefficient b, verified against the "
        "published generator point rather than transcribed alone",
    ),
)

SECP384R1_PRIME = 2**384 - 2**128 - 2**96 + 2**32 - 1  # FIPS 186-4 D.1.2.4

SECP384R1 = DetectionProfile(
    registry_ref="secp384r1",
    family="weierstrass-curve",
    quantum_risk=QuantumRisk.BROKEN,
    symbols=("EC_KEY_new_by_curve_name", "secp384r1"),
    oids=("1.3.132.0.34",),  # SEC 2 — secp384r1 / NIST P-384
    big_integer_constants=(BigIntegerConstant("p", SECP384R1_PRIME, is_modulus=True),),
    fixed_byte_markers=(),
    sources=(
        "FIPS 186-4 Appendix D.1.2.4 (field prime, formula-derived)",
        "Curve coefficient b intentionally omitted — could not be verified "
        "independently within this pass; see docs/x1-knowledge-base.md backlog",
    ),
)

SECP256K1_PRIME = 2**256 - 2**32 - 977  # SEC 2 §2.4.1

SECP256K1 = DetectionProfile(
    registry_ref="secp256k1",
    family="weierstrass-curve",
    quantum_risk=QuantumRisk.BROKEN,
    symbols=("EC_KEY_new_by_curve_name", "secp256k1"),
    oids=("1.3.132.0.10",),  # SEC 2 — secp256k1
    big_integer_constants=(BigIntegerConstant("p", SECP256K1_PRIME, is_modulus=True),),
    fixed_byte_markers=(),
    sources=("SEC 2 §2.4.1 (field prime)",),
)

SECP521R1_PRIME = 2**521 - 1  # FIPS 186-4 Appendix D.1.2.5 — a Mersenne prime

SECP521R1 = DetectionProfile(
    registry_ref="secp521r1",
    family="weierstrass-curve",
    quantum_risk=QuantumRisk.BROKEN,
    symbols=("EC_KEY_new_by_curve_name", "secp521r1"),
    oids=("1.3.132.0.35",),  # RFC 5480 §2.1.1.1 / SEC 2 — secp521r1 / NIST P-521
    big_integer_constants=(BigIntegerConstant("p", SECP521R1_PRIME, is_modulus=True),),
    fixed_byte_markers=(),
    sources=(
        "FIPS 186-4 Appendix D.1.2.5 (field prime, formula-derived; a well-known "
        "Mersenne prime, independently confirmed prime by Miller-Rabin — see "
        "tests/_internal/x1/test_profiles.py)",
        "Curve coefficient b intentionally omitted — same unverified-within-this-pass "
        "limitation as secp384r1's b; see docs/x1-knowledge-base.md backlog",
    ),
)

# RFC 7748 §4.2 — the "Goldilocks" prime, shared by both X448 (key agreement)
# and Ed448 (signatures) below, the same "distinct profiles, shared field"
# relationship Curve25519/Ed25519 already establish above.
CURVE448_PRIME = 2**448 - 2**224 - 1

X448_A24 = (156326 - 2) // 4  # RFC 7748 §5 — A=156326 for curve448, a24=(A-2)/4=39081

X448 = DetectionProfile(
    registry_ref="x448",
    family="montgomery-curve",
    quantum_risk=QuantumRisk.BROKEN,
    symbols=("X448", "crypto_scalarmult_curve448"),
    oids=("1.3.101.111",),  # RFC 8410 §3 — id-X448
    big_integer_constants=(
        BigIntegerConstant("p", CURVE448_PRIME, is_modulus=True),
        BigIntegerConstant("a24", X448_A24),
    ),
    fixed_byte_markers=(),
    sources=("RFC 7748 §4.2/§5 (field prime, curve coefficient a24=39081)",),
)

# RFC 8032 §5.2 — Ed448 uses an *untwisted* Edwards curve (a=1), unlike
# Ed25519's twisted form (a=-1); d = -39081 mod p, the same 39081 magnitude
# as X448's a24 above by the RFC's own birational-equivalence construction
# between the Montgomery and Edwards forms of the same underlying curve.
ED448_D = (CURVE448_PRIME - 39081) % CURVE448_PRIME

ED448 = DetectionProfile(
    registry_ref="ed448",
    family="edwards-curve",
    quantum_risk=QuantumRisk.BROKEN,
    symbols=("ED448_sign", "ed448_sign", "crypto_sign_ed448"),
    oids=("1.3.101.113",),  # RFC 8410 §3 — id-Ed448
    big_integer_constants=(
        BigIntegerConstant("p", CURVE448_PRIME, is_modulus=True),
        BigIntegerConstant("d", ED448_D),
    ),
    fixed_byte_markers=(),
    sources=("RFC 8032 §5.2 (field prime shared with X448 per RFC 7748 §4.2; d = -39081 mod p)",),
)

# --- RSA -------------------------------------------------------------------

RSA = DetectionProfile(
    registry_ref="rsa",
    family="rsa",
    quantum_risk=QuantumRisk.BROKEN,
    symbols=(
        "RSA_generate_key_ex",
        "rsa_generate_key",
        "botan_privkey_create_rsa",
        "botan_privkey_load_rsa",
        "rsa_encrypt_key_ex",
        "rsa_decrypt_key_ex",
    ),
    oids=("1.2.840.113549.1.1.1",),  # RFC 8017 A.1 — rsaEncryption
    big_integer_constants=(),  # the modulus is per-key, not a fixed constant
    fixed_byte_markers=(
        # PKCS#1 v1.5 DigestInfo prefix for SHA-256 (RFC 8017 §9.2, Note 1) —
        # a fixed ASN.1 DER byte sequence by definition, not a mathematical
        # value with multiple storage representations, so nothing to
        # materialize. RSA has no other fixed constant; e=0x10001 alone is
        # too common a value to use as a marker (handoff doc §7.4).
        FixedByteMarker(
            "digestinfo_sha256_prefix",
            bytes.fromhex("3031300d060960864801650304020105000420"),
        ),
    ),
    sources=("RFC 8017 (rsaEncryption OID, DigestInfo prefix)",),
)

RSA_PSS = DetectionProfile(
    registry_ref="rsa-pss",
    family="rsa",
    quantum_risk=QuantumRisk.BROKEN,
    # Real, exported OpenSSL libcrypto symbols (confirmed against the
    # current openssl/openssl include/openssl/rsa.h) — distinct from plain
    # RSA's PKCS#1 v1.5 call sites, so a real, separately-attributable
    # operation identity, not a family collapsed into bare "rsa".
    symbols=("RSA_padding_add_PKCS1_PSS", "RSA_verify_PKCS1_PSS"),
    oids=("1.2.840.113549.1.1.10",),  # RFC 8017 Appendix A.2.3 — id-RSASSA-PSS
    big_integer_constants=(),
    # No DigestInfo-style fixed byte marker applies — that ASN.1 prefix is
    # specific to PKCS#1 v1.5 padding (RSA's own profile above); PSS's
    # padding is randomized (a per-signature salt), so there is no fixed
    # byte sequence to cite here.
    fixed_byte_markers=(),
    sources=(
        "RFC 8017 Appendix A.2.3 (id-RSASSA-PSS OID); symbols confirmed against "
        "openssl/openssl's current include/openssl/rsa.h",
    ),
)

RSA_OAEP = DetectionProfile(
    registry_ref="rsa-oaep",
    family="rsa",
    quantum_risk=QuantumRisk.BROKEN,
    symbols=("RSA_padding_add_PKCS1_OAEP", "RSA_padding_check_PKCS1_OAEP"),
    oids=("1.2.840.113549.1.1.7",),  # RFC 8017 Appendix A.2.1 — id-RSAES-OAEP
    big_integer_constants=(),
    fixed_byte_markers=(),
    sources=(
        "RFC 8017 Appendix A.2.1 (id-RSAES-OAEP OID); symbols confirmed against "
        "openssl/openssl's current include/openssl/rsa.h",
    ),
)

# --- Diffie-Hellman ----------------------------------------------------

DH_MODP_GROUP14_PRIME = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)  # RFC 3526 §3 — verified prime and (p-1)/2 also prime (safe-prime
# structure required of a MODP group) via Miller-Rabin — see
# tests/_internal/x1/test_profiles.py.

DH_MODP_GROUP14 = DetectionProfile(
    registry_ref="modp-group-14",
    family="finite-field-diffie-hellman",
    quantum_risk=QuantumRisk.BROKEN,
    symbols=("DH_get_2048_256", "EVP_PKEY_CTX_set_dh_nid"),
    # RFC 8017 A.3 — dhKeyAgreement (generic; RFC 3526 groups have no per-group OID)
    oids=("1.2.840.113549.1.3.1",),
    big_integer_constants=(BigIntegerConstant("p", DH_MODP_GROUP14_PRIME, is_modulus=True),),
    fixed_byte_markers=(),
    sources=("RFC 3526 §3 (2048-bit MODP Group 14 prime)",),
)

# RFC 3526 §5 — 4096-bit MODP Group 16. Unlike group 14 above (hand-typed
# hex, no closed algebraic form given by the RFC), OpenSSL's own source
# (crypto/bn/bn_dh.c) cites a genuine closed-form construction for this
# prime: 2^4096 - 2^4032 - 1 + 2^64 * (floor(2^3966 * pi) + 240904). This
# value was independently computed from that formula (via a from-scratch
# Chudnovsky-algorithm pi computation, not a library's pi constant) rather
# than transcribed from any single hex listing, and cross-checked against
# OpenSSL's own compiled-in limb values at both ends of the number — see
# tests/_internal/x1/test_profiles.py.
DH_MODP_GROUP16_PRIME = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD12"
    "9024E088A67CC74020BBEA63B139B22514A08798E3404DDEF"
    "9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E48"
    "5B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE38"
    "6BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007"
    "CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D"
    "23DCA3AD961C62F356208552BB9ED529077096966D670C354"
    "E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C"
    "180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF69"
    "55817183995497CEA956AE515D2261898FA051015728E5A8A"
    "AAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458D"
    "BEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB09"
    "33D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0"
    "864D87602733EC86A64521F2B18177B200CBBE117577A615D"
    "6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108"
    "E4B82D120A92108011A723C12A787E6D788719A10BDBA5B26"
    "99C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8D"
    "BBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99"
    "B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81"
    "BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FF"
    "B7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF",
    16,
)

DH_MODP_GROUP16 = DetectionProfile(
    registry_ref="modp-group-16",
    family="finite-field-diffie-hellman",
    quantum_risk=QuantumRisk.BROKEN,
    symbols=("DH_get_4096_256", "EVP_PKEY_CTX_set_dh_nid"),
    oids=("1.2.840.113549.1.3.1",),  # RFC 8017 A.3 — dhKeyAgreement (generic, as group 14)
    big_integer_constants=(BigIntegerConstant("p", DH_MODP_GROUP16_PRIME, is_modulus=True),),
    fixed_byte_markers=(),
    sources=(
        "RFC 3526 §5 (4096-bit MODP Group 16); prime computed algebraically from "
        "OpenSSL's own cited closed-form construction rather than transcribed, "
        "cross-checked against OpenSSL's compiled-in limb values",
    ),
)

# --- AES-256 / SHA-256 (symmetric baseline — proves the schema handles the
# *easy* case, and is now the actual source N3 generates its YARA rules from
# — see native/constants.py). Nothing to materialize as a big integer (no
# field prime); the S-box/initial-hash bytes are exact fixed constants.

# The S-box belongs to AES itself, not to any key size or mode: AES-128,
# AES-192 and AES-256 share it byte for byte, and so does every mode built on
# them. It therefore hangs off this family-level profile, and the sized
# profiles below carry only what genuinely distinguishes them (their own OIDs
# and API entry points). Attributing an S-box hit to "aes-256-gcm", as this
# profile did before the legacy-algorithm pass, claimed a key size and an AEAD
# mode from a constant that proves neither — the same over-specification the
# family/specific type split exists to prevent.
AES = DetectionProfile(
    registry_ref="aes",
    family="spn-block-cipher",
    # The weakest standard instantiation, because a bare S-box match cannot
    # tell us the key size: AES-128 is NIST category 1. Reporting the family at
    # AES-256's level would overstate what was found.
    quantum_risk=QuantumRisk.WEAKENED_LOW,
    symbols=(
        "AES_set_encrypt_key",
        "aes_encrypt",
        "mbedtls_aes_setkey_enc",
        "wc_AesSetKey",
        "EVP_aes_128_cbc",
        "AES_cbc_encrypt",
        "aes_desc",
        "aes_enc_desc",
    ),
    oids=(),  # every AES OID names a specific key size and mode — see below
    big_integer_constants=(),
    fixed_byte_markers=(FixedByteMarker("sbox", compute_aes_sbox()),),
    # Symbols extended by the Phase C corpus harvest (scripts/harvest_symbol
    sources=(
        "Symbols extended by the Phase C corpus harvest "
        "(scripts/harvest_symbols.py): every added name was observed in a "
        "real built artifact before being claimed, and its source-agreement "
        "label is recorded in that harvest's output",
        "S-box derived algebraically (GF(2^8) multiplicative inverse + FIPS 197 "
        "affine transform) in x1/derivations.py — never hand-typed hex",
        "FIPS 197 §5.1.1 (the S-box is identical across all three key sizes)",
    ),
)

AES_256 = DetectionProfile(
    registry_ref="aes-256-gcm",
    family="spn-block-cipher",
    quantum_risk=QuantumRisk.RESISTANT,  # architecture §12: AES-256 -> level 4-5
    symbols=("EVP_aes_256_gcm",),
    oids=("2.16.840.1.101.3.4.1.46",),  # NIST CSOR arc — aes256-GCM
    big_integer_constants=(),
    fixed_byte_markers=(),  # the S-box is on the AES family profile above
    sources=(
        "NIST CSOR OID arc (id-aes256-GCM), verified against the vendored "
        "OpenSSL objects.txt snapshot",
    ),
)

AES_128 = DetectionProfile(
    registry_ref="aes-128-gcm",
    family="spn-block-cipher",
    quantum_risk=QuantumRisk.WEAKENED_LOW,  # architecture §12: AES-128 -> level 1
    symbols=("EVP_aes_128_gcm",),
    oids=("2.16.840.1.101.3.4.1.6",),  # NIST CSOR arc — aes128-GCM
    big_integer_constants=(),
    fixed_byte_markers=(),
    sources=(
        "NIST CSOR OID arc (id-aes128-GCM), verified against the vendored "
        "OpenSSL objects.txt snapshot",
    ),
)

AES_192 = DetectionProfile(
    registry_ref="aes-192-gcm",
    family="spn-block-cipher",
    quantum_risk=QuantumRisk.WEAKENED,  # architecture §12: AES-192 -> level 3
    symbols=("EVP_aes_192_gcm",),
    oids=("2.16.840.1.101.3.4.1.26",),  # NIST CSOR arc — aes192-GCM
    big_integer_constants=(),
    fixed_byte_markers=(),
    sources=(
        "NIST CSOR OID arc (id-aes192-GCM), verified against the vendored "
        "OpenSSL objects.txt snapshot",
    ),
)

SHA_256 = DetectionProfile(
    registry_ref="sha-256",
    family="merkle-damgard-hash",
    quantum_risk=QuantumRisk.WEAKENED,  # architecture §12: SHA-256 -> level 1-2
    symbols=(
        "SHA256_Init",
        "sha256_process",
        "EVP_sha256",
        "crypto_hash_sha256",
        "mbedtls_sha256",
        "wc_InitSha256",
    ),
    oids=("2.16.840.1.101.3.4.2.1",),  # NIST CSOR arc — id-sha256
    big_integer_constants=(),
    fixed_byte_markers=(FixedByteMarker("initial_hash", compute_sha256_initial_hash()),),
    # Symbols extended by the Phase C corpus harvest (scripts/harvest_symbol
    sources=(
        "Symbols extended by the Phase C corpus harvest "
        "(scripts/harvest_symbols.py): every added name was observed in a "
        "real built artifact before being claimed, and its source-agreement "
        "label is recorded in that harvest's output",
        "NIST CSOR OID arc",
        "Initial hash values derived algebraically per FIPS 180-4 §5.3.3 "
        "(first 32 bits of the fractional part of sqrt of the first 8 primes) "
        "in x1/derivations.py — never hand-typed hex",
    ),
)

SHA_1 = DetectionProfile(
    registry_ref="sha-1",
    family="merkle-damgard-hash",
    quantum_risk=QuantumRisk.BROKEN,  # architecture §12: SHA-1 -> already broken classically
    symbols=(
        "SHA1_Init",
        "sha1_block_data_order",
        "EVP_sha1",
        "mbedtls_sha1",
        "sha1_desc",
        "mbedtls_sha1_clone",
        "mbedtls_internal_sha1_process",
    ),
    oids=("1.3.14.3.2.26",),  # RFC 3279 §2.1.3 — OIW arc, id-sha1 (not NIST CSOR)
    big_integer_constants=(),
    fixed_byte_markers=(FixedByteMarker("initial_hash", SHA1_INITIAL_HASH),),
    # Symbols extended by the Phase C corpus harvest (scripts/harvest_symbol
    sources=(
        "Symbols extended by the Phase C corpus harvest "
        "(scripts/harvest_symbols.py): every added name was observed in a "
        "real built artifact before being claimed, and its source-agreement "
        "label is recorded in that harvest's output",
        "RFC 3279 §2.1.3 (id-sha1 OID)",
        "Initial hash values are FIPS 180-4 §5.3.1's five *fixed* words "
        "(not formula-derived, unlike SHA-2) — cross-checked against "
        "RFC 3174 §6.1, which defines the identical algorithm independently",
        "OID confirmed present in real corpus/build/openssl's libcrypto.a via "
        "N2 OID scanning. The 'initial_hash' constant marker, unlike SHA-256/"
        "384/512's, did NOT hit in either corpus/build/openssl or "
        "corpus/build/boringssl's libcrypto.a — a real, honestly-reported "
        "negative result (SHA-1's 5-word IV is small enough that real "
        "compilers plausibly emit it as immediate loads rather than a "
        "static table, unlike the larger SHA-2 IVs), not silently hidden",
    ),
)

SHA_384 = DetectionProfile(
    registry_ref="sha-384",
    family="merkle-damgard-hash",
    quantum_risk=QuantumRisk.RESISTANT_HIGH,  # architecture §12: SHA-384 -> level 4-5
    symbols=(
        "SHA384_Init",
        "sha512_block_data_order",
        "EVP_sha384",
        "sha384_desc",
        "sha384_done",
    ),
    oids=("2.16.840.1.101.3.4.2.2",),  # NIST CSOR arc — id-sha384
    big_integer_constants=(),
    fixed_byte_markers=(FixedByteMarker("initial_hash", compute_sha384_initial_hash()),),
    sources=(
        "NIST CSOR OID arc",
        "Initial hash values derived algebraically per FIPS 180-4 §5.3.4 "
        "(first 64 bits of the fractional part of sqrt of the 9th-16th primes) "
        "in x1/derivations.py — never hand-typed hex",
    ),
)


def _le_words(words: tuple[int, ...], width: int) -> bytes:
    # Little-endian native words: the layout every corpus build that carries
    # these IVs uses (OpenSSL, Botan, libgcrypt, Nettle, LibTomCrypt, Crypto++).
    return b"".join(word.to_bytes(width, "little") for word in words)


_TRUNCATED_SHA2_SOURCES = (
    "NIST CSOR OID arc",
    "Initial hash values derived per FIPS 180-4 §5.3.2 (SHA-224: low 32 bits of the "
    "SHA-384 IV words) and §5.3.6 (SHA-512/t IV generation function) in "
    "x1/derivations.py — never hand-typed hex; known-answer checked against hashlib",
)

SHA_224 = DetectionProfile(
    registry_ref="sha-224",
    family="merkle-damgard-hash",
    quantum_risk=QuantumRisk.WEAKENED,
    symbols=("SHA224_Init", "EVP_sha224"),
    oids=("2.16.840.1.101.3.4.2.4",),  # id-sha224
    big_integer_constants=(),
    fixed_byte_markers=(
        FixedByteMarker("initial_hash", _le_words(compute_sha224_initial_words(), 4)),
    ),
    sources=_TRUNCATED_SHA2_SOURCES,
)

SHA_512_224 = DetectionProfile(
    registry_ref="sha-512-224",
    family="merkle-damgard-hash",
    quantum_risk=QuantumRisk.WEAKENED,
    symbols=("EVP_sha512_224",),
    oids=("2.16.840.1.101.3.4.2.5",),  # id-sha512-224
    big_integer_constants=(),
    fixed_byte_markers=(
        FixedByteMarker("initial_hash", _le_words(compute_sha512t_initial_words(224), 8)),
    ),
    sources=_TRUNCATED_SHA2_SOURCES,
)

SHA_512_256 = DetectionProfile(
    registry_ref="sha-512-256",
    family="merkle-damgard-hash",
    quantum_risk=QuantumRisk.WEAKENED,
    symbols=("EVP_sha512_256",),
    oids=("2.16.840.1.101.3.4.2.6",),  # id-sha512-256
    big_integer_constants=(),
    fixed_byte_markers=(
        FixedByteMarker("initial_hash", _le_words(compute_sha512t_initial_words(256), 8)),
    ),
    sources=_TRUNCATED_SHA2_SOURCES,
)

SHA_512 = DetectionProfile(
    registry_ref="sha-512",
    family="merkle-damgard-hash",
    quantum_risk=QuantumRisk.RESISTANT_HIGH,  # architecture §12: SHA-512 -> level 4-5
    symbols=(
        "SHA512_Init",
        "sha512_block_data_order",
        "EVP_sha512",
        "crypto_hash_sha512",
        "mbedtls_sha512",
        "wc_InitSha512",
    ),
    oids=("2.16.840.1.101.3.4.2.3",),  # NIST CSOR arc — id-sha512
    big_integer_constants=(),
    fixed_byte_markers=(FixedByteMarker("initial_hash", compute_sha512_initial_hash()),),
    # Symbols extended by the Phase C corpus harvest (scripts/harvest_symbol
    sources=(
        "Symbols extended by the Phase C corpus harvest "
        "(scripts/harvest_symbols.py): every added name was observed in a "
        "real built artifact before being claimed, and its source-agreement "
        "label is recorded in that harvest's output",
        "NIST CSOR OID arc",
        "Initial hash values derived algebraically per FIPS 180-4 §5.3.5 "
        "(first 64 bits of the fractional part of sqrt of the first 8 primes — "
        "the *same* primes SHA-256 uses, confirmed by the upper 32 bits of "
        "each word matching SHA-256's IV exactly) in x1/derivations.py — "
        "never hand-typed hex",
    ),
)

# The SHA-2 round-constant tables, at compression-function level — the same
# reasoning as KECCAK_F1600 below. An optimising compiler turns the IV words
# into instruction immediates, so the IV markers above miss -O2 builds; K is a
# data table the compression loop indexes and survives. But K{256} is shared
# with SHA-224 and K{512} with SHA-384 and SHA-512/t, so a match proves the
# compression function and no particular output length.
SHA256_COMPRESSION = DetectionProfile(
    registry_ref="sha256-compression",
    family="merkle-damgard-compression",
    # Reports the weakest standard instantiation (SHA-224), as KECCAK_F1600 does.
    quantum_risk=QuantumRisk.WEAKENED,
    symbols=(),
    oids=(),  # a compression function is not itself a registered algorithm
    big_integer_constants=(),
    fixed_byte_markers=(
        FixedByteMarker("round_constants", compute_sha256_round_constants()),
        FixedByteMarker(
            "round_constants_rows_doubled", rows_doubled(compute_sha256_round_constants())
        ),
    ),
    sources=(
        "FIPS 180-4 §4.2.2 — K{256}, the first 32 bits of the fractional parts of "
        "the cube roots of the first 64 primes, derived in x1/derivations.py and "
        "checked against the standard's published first and last words",
        "Corpus round-trip (little-endian): present in OpenSSL 3.3.2, mbedTLS, "
        "wolfSSL, libsodium (stripped and unstripped) and Botan 2.19.5",
    ),
    component_of=("sha-224", "sha-256"),  # FIPS 180-4 sections 6.2, 6.3
)

SHA512_COMPRESSION = DetectionProfile(
    registry_ref="sha512-compression",
    family="merkle-damgard-compression",
    quantum_risk=QuantumRisk.WEAKENED,  # weakest instantiation: SHA-512/224
    symbols=(),
    oids=(),
    big_integer_constants=(),
    fixed_byte_markers=(
        FixedByteMarker("round_constants", compute_sha512_round_constants()),
        FixedByteMarker(
            "round_constants_rows_doubled", rows_doubled(compute_sha512_round_constants())
        ),
    ),
    sources=(
        "FIPS 180-4 §4.2.3 — K{512}, the first 64 bits of the fractional parts of "
        "the cube roots of the first 80 primes, derived in x1/derivations.py and "
        "checked against the standard's published first and last words",
        "Corpus round-trip (little-endian): present in BoringSSL, LibTomCrypt, "
        "mbedTLS, wolfSSL, libsodium (stripped and unstripped) and the Go 1.23 "
        "toolchain",
    ),
    # FIPS 180-4 sections 6.4-6.7.
    component_of=("sha-384", "sha-512", "sha-512/224", "sha-512/256"),
)

CHACHA20_POLY1305 = DetectionProfile(
    registry_ref="chacha20-poly1305",
    family="stream-cipher-aead",
    quantum_risk=QuantumRisk.RESISTANT_HIGH,  # 256-bit key, same bucket as AES-256
    symbols=(
        "EVP_chacha20_poly1305",
        "ChaCha20_ctr32",
        "EVP_chacha20",
        "mbedtls_chacha20_crypt",
        "crypto_aead_chacha20poly1305_encrypt",
        "wc_ChaCha20Poly1305_Encrypt",
    ),
    # No widely-recognized ASN.1/PKIX OID exists for this AEAD construction
    # (confirmed: IANA's AEAD-algorithm registry at iana.org/assignments/
    # aead-parameters uses its own small-integer numbering, not ASN.1 OIDs —
    # AEAD_CHACHA20_POLY1305 is numeric ID 29 there, not a dotted OID) —
    # leaving this empty is the honest choice, not an invented value.
    oids=(),
    big_integer_constants=(),
    # No marker of its own: the block-function constant is SALSA20_FAMILY's —
    # it proves the ChaCha/Salsa20 core and says nothing about Poly1305.
    fixed_byte_markers=(),
    # Symbols extended by the Phase C corpus harvest (scripts/harvest_symbol
    sources=(
        "Symbols extended by the Phase C corpus harvest "
        "(scripts/harvest_symbols.py): every added name was observed in a "
        "real built artifact before being claimed, and its source-agreement "
        "label is recorded in that harvest's output",
        "IANA AEAD-parameters registry confirms no ASN.1 OID exists for "
        "this construction (numeric ID 29 there is a different, non-OID "
        "numbering scheme) — oids intentionally left empty",
    ),
)

SALSA20_FAMILY = DetectionProfile(
    registry_ref="salsa20-family",
    family="arx-stream-cipher-core",
    # The weakest member a constant match could be: Salsa20/ChaCha with a
    # 128-bit key (the `expand 16-byte k` variant), still beyond Grover.
    quantum_risk=QuantumRisk.RESISTANT_HIGH,
    symbols=(),
    oids=(),
    big_integer_constants=(),
    # The words every Salsa20 and ChaCha block starts from: sigma for a 32-byte
    # key, tau for a 16-byte one. ChaCha is defined as a Salsa20 variant and
    # keeps both, so a match proves the family core and no particular member —
    # whether ChaCha or Salsa20, raw or inside an AEAD.
    fixed_byte_markers=(
        FixedByteMarker("sigma", SALSA20_SIGMA),
        FixedByteMarker("tau", SALSA20_TAU),
    ),
    sources=(
        "D. J. Bernstein, 'Salsa20 specification' (2005), section 10, the "
        "Salsa20 expansion function: sigma = 'expand 32-byte k', tau = "
        "'expand 16-byte k'",
        "D. J. Bernstein, 'ChaCha, a variant of Salsa20' (2008), section 2: "
        "ChaCha keeps Salsa20's constants",
        "RFC 8439 section 2.3: the four constant words 0x61707865 0x3320646e "
        "0x79622d32 0x6b206574, which decode to the sigma bytes",
    ),
    component_of=(
        "salsa20",
        "xsalsa20",
        "xsalsa20-poly1305",
        "chacha20",
        "xchacha20",
        "chacha20-poly1305",
        "xchacha20-poly1305",
    ),
)

# --- Post-quantum ----------------------------------------------------------

# Scalar NTT parameters only — verified algebraically (see
# tests/_internal/x1/test_profiles.py): q is prime, qinv = q^-1 mod 2^16
# exactly, R = 2^16 mod q exactly, matching the pqcrystals-kyber reference
# implementation's QINV/parameters. The full 128-entry bit-reversed zeta
# table is NOT included — generating it correctly requires matching the
# reference implementation's exact bit-reversal and Montgomery-domain
# convention, which needs cross-validation against PQClean/pqcrystals
# source this pass didn't have time to do rigorously; see the backlog note
# at the bottom of this file rather than shipping a possibly-wrong table.
ML_KEM_768_Q = 3329
ML_KEM_768_QINV = pow(ML_KEM_768_Q, -1, 65536)  # 62209, matches reference QINV
ML_KEM_768_R = (1 << 16) % ML_KEM_768_Q  # 2285, matches reference MONT constant

ML_KEM_768 = DetectionProfile(
    registry_ref="ml-kem-768",
    family="module-lattice-kem",
    quantum_risk=QuantumRisk.RESISTANT,  # FIPS 203 category 3
    symbols=("PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair", "ml_kem_768_keygen"),
    oids=("2.16.840.1.101.3.4.4.2",),
    big_integer_constants=(
        BigIntegerConstant("q", ML_KEM_768_Q),
        BigIntegerConstant("qinv_mod_2_16", ML_KEM_768_QINV),
        BigIntegerConstant("r_mod_q", ML_KEM_768_R),
    ),
    fixed_byte_markers=(),
    sources=(
        "FIPS 203 (q = 3329)",
        "qinv/R derived algebraically as q^-1 mod 2^16 and 2^16 mod q respectively, "
        "confirmed to match the pqcrystals-kyber reference implementation's "
        "published QINV=62209 and MONT=2285 constants",
    ),
)

# FIPS 203 defines a single ring Z_q[X]/(X^256+1) with q=3329 shared by
# *every* ML-KEM parameter set (512/768/1024) — only the module rank k (and
# other structural parameters, not the scalars below) differ per set. So
# ML-KEM-512/1024 reuse ML_KEM_768's already-verified q/qinv/R directly
# rather than re-deriving the same math a second and third time; only each
# parameter set's own real, separately-assigned OID differs.
ML_KEM_512 = DetectionProfile(
    registry_ref="ml-kem-512",
    family="module-lattice-kem",
    quantum_risk=QuantumRisk.RESISTANT,  # FIPS 203 category 1
    symbols=("PQCLEAN_MLKEM512_CLEAN_crypto_kem_keypair", "ml_kem_512_keygen"),
    oids=("2.16.840.1.101.3.4.4.1",),  # NIST CSOR kems arc — id-alg-ml-kem-512
    big_integer_constants=(
        BigIntegerConstant("q", ML_KEM_768_Q),
        BigIntegerConstant("qinv_mod_2_16", ML_KEM_768_QINV),
        BigIntegerConstant("r_mod_q", ML_KEM_768_R),
    ),
    fixed_byte_markers=(),
    sources=(
        "FIPS 203 (q = 3329, shared across every ML-KEM parameter set — see "
        "ML_KEM_768's own sources for how q/qinv/R were verified)",
        "NIST CSOR kems arc — id-alg-ml-kem-512",
    ),
)

ML_KEM_1024 = DetectionProfile(
    registry_ref="ml-kem-1024",
    family="module-lattice-kem",
    quantum_risk=QuantumRisk.RESISTANT,  # FIPS 203 category 5
    symbols=("PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair", "ml_kem_1024_keygen"),
    oids=("2.16.840.1.101.3.4.4.3",),  # NIST CSOR kems arc — id-alg-ml-kem-1024
    big_integer_constants=(
        BigIntegerConstant("q", ML_KEM_768_Q),
        BigIntegerConstant("qinv_mod_2_16", ML_KEM_768_QINV),
        BigIntegerConstant("r_mod_q", ML_KEM_768_R),
    ),
    fixed_byte_markers=(),
    sources=(
        "FIPS 203 (q = 3329, shared across every ML-KEM parameter set)",
        "NIST CSOR kems arc — id-alg-ml-kem-1024",
    ),
)

ML_DSA_65_Q = 2**23 - 2**13 + 1  # FIPS 204 — 8380417
ML_DSA_65_ZETA = 1753  # primitive 512th root of unity mod q, verified below

ML_DSA_65 = DetectionProfile(
    registry_ref="ml-dsa-65",
    family="module-lattice-signature",
    quantum_risk=QuantumRisk.RESISTANT,  # FIPS 204 category 3
    symbols=("PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair", "ml_dsa_65_keygen"),
    oids=("2.16.840.1.101.3.4.3.18",),
    big_integer_constants=(
        BigIntegerConstant("q", ML_DSA_65_Q),
        BigIntegerConstant("zeta", ML_DSA_65_ZETA),
    ),
    fixed_byte_markers=(),
    sources=(
        "FIPS 204 (q = 2^23 - 2^13 + 1 = 8380417)",
        "zeta=1753 verified as a primitive 512th root of unity mod q "
        "(zeta^256 ≡ -1, zeta^512 ≡ 1 mod q) rather than trusted from "
        "memory alone — see tests/_internal/x1/test_profiles.py",
    ),
)

# FIPS 204 defines a single ring Z_q[X]/(X^256+1) with q=8380417 shared by
# every ML-DSA parameter set (44/65/87) — same reasoning as
# ML_KEM_512/1024 above, reusing ML_DSA_65's already-verified q/zeta.
ML_DSA_44 = DetectionProfile(
    registry_ref="ml-dsa-44",
    family="module-lattice-signature",
    quantum_risk=QuantumRisk.RESISTANT,  # FIPS 204 category 2
    symbols=("PQCLEAN_MLDSA44_CLEAN_crypto_sign_keypair", "ml_dsa_44_keygen"),
    oids=("2.16.840.1.101.3.4.3.17",),  # NIST CSOR sigAlgs arc — id-ml-dsa-44
    big_integer_constants=(
        BigIntegerConstant("q", ML_DSA_65_Q),
        BigIntegerConstant("zeta", ML_DSA_65_ZETA),
    ),
    fixed_byte_markers=(),
    sources=(
        "FIPS 204 (q = 8380417, shared across every ML-DSA parameter set — "
        "see ML_DSA_65's own sources for how q/zeta were verified)",
        "NIST CSOR sigAlgs arc — id-ml-dsa-44",
    ),
)

ML_DSA_87 = DetectionProfile(
    registry_ref="ml-dsa-87",
    family="module-lattice-signature",
    quantum_risk=QuantumRisk.RESISTANT,  # FIPS 204 category 5
    symbols=("PQCLEAN_MLDSA87_CLEAN_crypto_sign_keypair", "ml_dsa_87_keygen"),
    oids=("2.16.840.1.101.3.4.3.19",),  # NIST CSOR sigAlgs arc — id-ml-dsa-87
    big_integer_constants=(
        BigIntegerConstant("q", ML_DSA_65_Q),
        BigIntegerConstant("zeta", ML_DSA_65_ZETA),
    ),
    fixed_byte_markers=(),
    sources=(
        "FIPS 204 (q = 8380417, shared across every ML-DSA parameter set)",
        "NIST CSOR sigAlgs arc — id-ml-dsa-87",
    ),
)

# FIPS 205 defines 12 real parameter-set variants (SHA2/SHAKE x 128/192/256
# x s/f). Only one representative profile is added here — the smallest/most
# common, SHA2-128s — per the same "don't build for breadth you haven't
# scoped" reasoning ADR 0004/0005/0007 already apply elsewhere; the other 11
# are a real, tracked follow-up (docs/x1-knowledge-base.md), not silently
# dropped. Unlike ML-KEM/ML-DSA, SLH-DSA is a hash-based (Merkle-tree/WOTS+)
# signature scheme with no field prime to cite — big_integer_constants=()
# is the correct, precedented shape here (RSA's profile already establishes
# it), not a gap.
SLH_DSA_SHA2_128S = DetectionProfile(
    registry_ref="slh-dsa-sha2-128s",
    family="hash-based-signature",
    quantum_risk=QuantumRisk.RESISTANT,  # FIPS 205 category 1
    symbols=("PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_keypair",),
    oids=("2.16.840.1.101.3.4.3.20",),  # NIST CSOR sigAlgs arc — id-slh-dsa-sha2-128s
    big_integer_constants=(),
    fixed_byte_markers=(),
    sources=(
        "NIST CSOR sigAlgs arc — id-slh-dsa-sha2-128s (sigAlgs 20, immediately "
        "following ML-DSA-44/65/87's sigAlgs 17/18/19)",
        "Symbol confirmed against PQClean's real crypto_sign/sphincs-sha2-128s-simple/clean/api.h",
        "OID confirmed present via real corpus round-trip against a genuinely "
        "compiled OpenSSL 3.5.8 libcrypto.a (tests/fixtures/native/"
        "libcrypto_openssl_3_5_8_x86_64.a — built specifically for this, since "
        "corpus/build/openssl's own 3.3.2 fixture predates OpenSSL's SLH-DSA "
        "support, added in 3.5.0; see test_oid_scanner.py's module docstring "
        "for exactly how this fixture was produced)",
    ),
)

SLH_DSA_SHA2_256S = DetectionProfile(
    registry_ref="slh-dsa-sha2-256s",
    family="hash-based-signature",
    quantum_risk=QuantumRisk.RESISTANT,
    symbols=("PQCLEAN_SPHINCSSHA2256SSIMPLE_CLEAN_crypto_sign_keypair",),
    oids=("2.16.840.1.101.3.4.3.24",),  # NIST CSOR sigAlgs arc — id-slh-dsa-sha2-256s
    big_integer_constants=(),
    fixed_byte_markers=(),
    sources=(
        "NIST CSOR sigAlgs arc — id-slh-dsa-sha2-256s (sigAlgs 24); matches "
        "vendor/openssl-objects/2026-09-09/objects.txt",
        "Symbol confirmed against PQClean's real crypto_sign/sphincs-sha2-256s-simple/clean/api.h",
        "OID confirmed present in tests/fixtures/native/libcrypto_openssl_3_5_8_x86_64.a",
    ),
)

SLH_DSA_SHAKE_128S = DetectionProfile(
    registry_ref="slh-dsa-shake-128s",
    family="hash-based-signature",
    quantum_risk=QuantumRisk.RESISTANT,
    symbols=("PQCLEAN_SPHINCSSHAKE128SSIMPLE_CLEAN_crypto_sign_keypair",),
    oids=("2.16.840.1.101.3.4.3.26",),  # NIST CSOR sigAlgs arc — id-slh-dsa-shake-128s
    big_integer_constants=(),
    fixed_byte_markers=(),
    sources=(
        "NIST CSOR sigAlgs arc — id-slh-dsa-shake-128s (sigAlgs 26); matches "
        "vendor/openssl-objects/2026-09-09/objects.txt",
        "Symbol confirmed against PQClean's real crypto_sign/sphincs-shake-128s-simple/clean/api.h",
        "OID confirmed present in tests/fixtures/native/libcrypto_openssl_3_5_8_x86_64.a",
    ),
)

SLH_DSA_SHAKE_256S = DetectionProfile(
    registry_ref="slh-dsa-shake-256s",
    family="hash-based-signature",
    quantum_risk=QuantumRisk.RESISTANT,
    symbols=("PQCLEAN_SPHINCSSHAKE256SSIMPLE_CLEAN_crypto_sign_keypair",),
    oids=("2.16.840.1.101.3.4.3.30",),  # NIST CSOR sigAlgs arc — id-slh-dsa-shake-256s
    big_integer_constants=(),
    fixed_byte_markers=(),
    sources=(
        "NIST CSOR sigAlgs arc — id-slh-dsa-shake-256s (sigAlgs 30); matches "
        "vendor/openssl-objects/2026-09-09/objects.txt",
        "Symbol confirmed against PQClean's real crypto_sign/sphincs-shake-256s-simple/clean/api.h",
        "OID confirmed present in tests/fixtures/native/libcrypto_openssl_3_5_8_x86_64.a",
    ),
)

# Hybrid TLS key exchange has no OID: it is a TLS supported-group code point
# (4588), and implementations carry the registry's name for it verbatim in
# their group tables. Detected by that literal, never by an invented OID.
X25519MLKEM768 = DetectionProfile(
    registry_ref="x25519-mlkem768",
    family="hybrid-pqc-kem",
    quantum_risk=QuantumRisk.RESISTANT,
    symbols=(),
    oids=(),
    big_integer_constants=(),
    fixed_byte_markers=(FixedByteMarker("tls-group-name", b"X25519MLKEM768"),),
    sources=(
        "IANA TLS Supported Groups registry, value 4588 'X25519MLKEM768' "
        "(vendor/iana-tls-parameters/2026-09-09/tls-parameters-8.csv)",
        "Literal confirmed present in corpus/build/nss (NSS 3.127 libnss3.so) and "
        "corpus/build/boringssl libcrypto.a; absent from OpenSSL 3.3.2 and Go 1.23 "
        "(which predate it — Go 1.23 carries the draft X25519Kyber768Draft00)",
    ),
)

# --- Legacy and weak algorithms (gap-closure: the set a CBOM most needs to
# flag). `crypto_registry.py` could already *classify* MD5, DES, 3DES, RC4 and
# Blowfish as broken or classically weak, while no profile existed to *find*
# any of them — a scanner naming a risk it cannot detect. These close that
# gap, and each states honestly whether it has a constant to match on or only
# an OID and API entry points.

MD5 = DetectionProfile(
    registry_ref="md5",
    family="merkle-damgard-hash",
    quantum_risk=QuantumRisk.BROKEN,  # collision-broken classically since 2004
    # Every symbol here was confirmed present in a real corpus artifact, not
    # assumed: `md5_block_data_order` was in this list until a corpus check
    # showed it appears in nothing (OpenSSL and BoringSSL both name the
    # assembly entry point `md5_block_asm_data_order`).
    symbols=(
        "MD5_Init",
        "MD5_Update",
        "md5_block_asm_data_order",
        "EVP_md5",
        "mbedtls_md5_update",
        "wc_Md5Update",
        "wc_InitMd5",
        "MD5_Final",
        "md5_desc",
        "mbedtls_md5",
    ),
    oids=("1.2.840.113549.2.5",),  # RSADSI digestAlgorithm arc — md5
    big_integer_constants=(),
    fixed_byte_markers=(FixedByteMarker("t_table", compute_md5_t_table()),),
    # Symbols extended by the Phase C corpus harvest (scripts/harvest_symbol
    sources=(
        "Symbols extended by the Phase C corpus harvest "
        "(scripts/harvest_symbols.py): every added name was observed in a "
        "real built artifact before being claimed, and its source-agreement "
        "label is recorded in that harvest's output",
        "RFC 1321 §3.4 — T[i] = floor(2^32 * abs(sin(i))), computed in "
        "x1/derivations.py, never transcribed",
        "Verified end to end: a full MD5 built from this table reproduces "
        "hashlib.md5 digests (tests/_internal/x1/test_legacy_derivations.py)",
        "OID resolved from the vendored OpenSSL objects.txt snapshot",
        "Measured negative, reported rather than hidden: this table matched NO "
        "artifact in the Phase 0 corpus, though MD5 itself is plainly present "
        "(MD5_Init and EVP_md5 both appear). OpenSSL emits the T constants as "
        "immediates inside its round macros — T[1] occurs as an isolated 4-byte "
        "value while T[1]+T[2] never appear adjacent — so there is no table to "
        "match. Same phenomenon already documented for SHA-1's IV. Detection of "
        "MD5 in such builds runs through the API symbols above, not this marker",
    ),
)

KECCAK_F1600 = DetectionProfile(
    registry_ref="keccak-f1600",
    family="sponge-permutation",
    # The permutation itself has no security level; this reports the weakest
    # standard instantiation built on it (SHA3-224/SHAKE128), because a round
    # constant match cannot say which variant is present.
    quantum_risk=QuantumRisk.WEAKENED,
    symbols=("KeccakF1600", "SHA3_absorb", "keccak_f1600"),  # OpenSSL, OpenSSL, mbedTLS
    oids=(),  # the permutation is not itself a registered algorithm
    big_integer_constants=(),
    fixed_byte_markers=(FixedByteMarker("round_constants", compute_keccak_round_constants()),),
    sources=(
        "FIPS 202 §3.2.5 — the 24 round constants derived from the LFSR rc(t), "
        "computed in x1/derivations.py, never transcribed",
        "Verified end to end: a full Keccak-f[1600] built from these constants "
        "reproduces hashlib.sha3_256 digests",
        "Deliberately permutation-level: SHA3-224/256/384/512, SHAKE128 and "
        "SHAKE256 share these constants byte for byte, so a match proves "
        "Keccak-f[1600] and nothing finer",
        "NIST SP 800-185: cSHAKE and KMAC are built on the same permutation",
    ),
    # FIPS 202 sections 6.1-6.2 and SP 800-185; `sha-3` and `shake` are the
    # family names producers use when they cannot see the output length.
    component_of=(
        "sha3-224",
        "sha3-256",
        "sha3-384",
        "sha3-512",
        "sha-3",
        "shake128",
        "shake256",
        "shake",
        "cshake128",
        "cshake256",
        "kmac128",
        "kmac256",
    ),
)

SHA3_256 = DetectionProfile(
    registry_ref="sha3-256",
    family="sponge-hash",
    quantum_risk=QuantumRisk.WEAKENED,  # Grover halves preimage resistance, as SHA-256
    symbols=(
        "EVP_sha3_256",
        "sha3_256_desc",
        "sha3_256_init",
    ),
    oids=("2.16.840.1.101.3.4.2.8",),  # NIST CSOR arc — sha3-256
    big_integer_constants=(),
    fixed_byte_markers=(),  # round constants live on KECCAK_F1600, shared by every variant
    sources=("NIST CSOR OID arc, verified against the vendored OpenSSL objects.txt",),
)

SHA3_512 = DetectionProfile(
    registry_ref="sha3-512",
    family="sponge-hash",
    quantum_risk=QuantumRisk.RESISTANT_HIGH,
    symbols=(
        "EVP_sha3_512",
        "sha3_512_desc",
        "sha3_512_init",
    ),
    oids=("2.16.840.1.101.3.4.2.10",),  # NIST CSOR arc — sha3-512
    big_integer_constants=(),
    fixed_byte_markers=(),
    sources=("NIST CSOR OID arc, verified against the vendored OpenSSL objects.txt",),
)

SHAKE_128 = DetectionProfile(
    registry_ref="shake-128",
    family="extendable-output-function",
    quantum_risk=QuantumRisk.WEAKENED,
    symbols=(
        "EVP_shake128",
        "ossl_der_oid_id_shake128",
    ),
    oids=("2.16.840.1.101.3.4.2.11",),  # NIST CSOR arc — shake128
    big_integer_constants=(),
    fixed_byte_markers=(),
    sources=("NIST CSOR OID arc, verified against the vendored OpenSSL objects.txt",),
)

SHAKE_256 = DetectionProfile(
    registry_ref="shake-256",
    family="extendable-output-function",
    quantum_risk=QuantumRisk.RESISTANT,
    symbols=(
        "EVP_shake256",
        "ossl_der_oid_id_shake256",
    ),
    oids=("2.16.840.1.101.3.4.2.12",),  # NIST CSOR arc — shake256
    big_integer_constants=(),
    fixed_byte_markers=(),
    sources=("NIST CSOR OID arc, verified against the vendored OpenSSL objects.txt",),
)

RC4 = DetectionProfile(
    registry_ref="rc4",
    family="stream-cipher",
    quantum_risk=QuantumRisk.BROKEN,  # classically broken; prohibited in TLS by RFC 7465
    symbols=(
        "RC4_set_key",
        "RC4_options",
        "EVP_rc4",
        "rc4_desc",
        "EVP_rc4_40",
    ),
    oids=("1.2.840.113549.3.4",),  # RSADSI encryptionAlgorithm arc — rc4
    big_integer_constants=(),
    # RC4 genuinely has no constants: the KSA initialises its state to the
    # identity permutation 0..255, and an ascending byte run is far too common
    # to be a signature. Recorded so an empty marker set reads as a fact about
    # RC4 rather than an oversight.
    fixed_byte_markers=(),
    sources=(
        "RFC 7465 (prohibiting RC4 in TLS); OID resolved from the vendored "
        "OpenSSL objects.txt snapshot",
        "No fixed constants exist to match: the KSA builds S from 0..255",
    ),
)

DES = DetectionProfile(
    registry_ref="des",
    family="feistel-block-cipher",
    quantum_risk=QuantumRisk.BROKEN,  # 56-bit key — brute-forced in public since 1998
    symbols=(
        "DES_encrypt1",
        "DES_encrypt2",
        "DES_ecb_encrypt",
        "EVP_des_cbc",
        "mbedtls_des_crypt_cbc",
    ),
    oids=(),  # DES OIDs name modes (des-cbc, des-ede3-cbc), not the bare core
    big_integer_constants=(),
    # Implementation-specific markers, deliberately: what a binary holds is
    # whatever table its DES core computes from. C cores embed the S-box
    # composed with the P permutation, and OpenSSL publishes exactly that
    # composed table (`DES_SPtrans`) under Apache-2.0; its 2,048 bytes were
    # found verbatim in both OpenSSL and BoringSSL builds, so a hit proves an
    # OpenSSL-family DES core. Go's crypto/des is the other shape: it keeps
    # FIPS 46-3's S-boxes as published and builds its fast table at init, so
    # every gc or gccgo binary linking DES holds those 512 bytes (none of the
    # 84 C-only corpus artifacts did).
    # Two implementation families, named separately on purpose: a hit says
    # *whose* DES core is present, which is a stronger and more useful claim
    # than a bare "DES". The mbedTLS tables close a negative this profile
    # previously had to state — mbedTLS keeps its own SB1..SB8, does not
    # match OpenSSL's table, and so was reachable only through symbols.
    # Imported from capa (Apache-2.0) rather than re-derived, and confirmed
    # in the corpus's own mbedTLS builds before being added.
    fixed_byte_markers=(
        FixedByteMarker("sbox_fips46_3", DES_SBOXES_FIPS46_3),
        FixedByteMarker("sptrans_openssl", DES_SPTRANS_OPENSSL_LE),
        FixedByteMarker("sp1_mbedtls", ENCRYPT_DATA_USING_DES_SP1),
        FixedByteMarker("sp2_mbedtls", ENCRYPT_DATA_USING_DES_SP2),
        FixedByteMarker("sp3_mbedtls", ENCRYPT_DATA_USING_DES_SP3),
        FixedByteMarker("sp4_mbedtls", ENCRYPT_DATA_USING_DES_SP4),
        FixedByteMarker("sp5_mbedtls", ENCRYPT_DATA_USING_DES_SP5),
        FixedByteMarker("sp6_mbedtls", ENCRYPT_DATA_USING_DES_SP6),
        FixedByteMarker("sp7_mbedtls", ENCRYPT_DATA_USING_DES_SP7),
        FixedByteMarker("sp8_mbedtls", ENCRYPT_DATA_USING_DES_SP8),
    ),
    # Symbols extended by the Phase C corpus harvest (scripts/harvest_symbol
    sources=(
        "Symbols extended by the Phase C corpus harvest "
        "(scripts/harvest_symbols.py): every added name was observed in a "
        "real built artifact before being claimed, and its source-agreement "
        "label is recorded in that harvest's output",
        "OpenSSL crypto/des/spr.h (Apache-2.0), vendored and generated into "
        "x1/des_tables_generated.py — never hand-transcribed",
        "Measured 2026-09-09: the 2,048-byte table appears verbatim and "
        "little-endian in OpenSSL and BoringSSL corpus builds; DES's raw "
        "FIPS 46-3 S-boxes appear in none of those 84 C artifacts",
        "FIPS 46-3 S-boxes from Go's crypto/des const.go (BSD-3-Clause), "
        "generated into x1/des_tables_generated.py only after DES on that "
        "file's tables passes all 470 NIST SP 800-17 ECB known answers (CAVP "
        "KAT_TDES); measured present in gccgo 13 static builds linking "
        "crypto/tls (2026-10-23, experiment_optimization_do)",
        "Partially corroborated against FIPS 46-3: 3 of the 8 tables reproduce "
        "the P-placed S-box outputs under a fixed rotation, computed in the "
        "tests from S-boxes independently verified by DES known-answer tests. "
        "The other 5 use OpenSSL's own index/word packing, which this project "
        "has not reproduced — recorded rather than glossed over",
        "This marker is OpenSSL-family-specific: mbedTLS keeps its own SB1..SB8 "
        "tables and does NOT match (measured), so its DES is detected by symbols",
    ),
)

TRIPLE_DES = DetectionProfile(
    registry_ref="des-ede3-cbc",
    family="feistel-block-cipher",
    quantum_risk=QuantumRisk.BROKEN,  # 112-bit effective; SP 800-131A disallowed since 2023
    symbols=("DES_ede3_cbc_encrypt", "DES_set_key_unchecked", "EVP_des_ede3_cbc"),
    oids=("1.2.840.113549.3.7",),  # RSADSI encryptionAlgorithm arc — des-ede3-cbc
    big_integer_constants=(),
    # No constant marker, and this is a measured decision rather than a gap:
    # searching all 84 Phase 0 corpus artifacts for DES's raw FIPS 46-3 S-box
    # bytes found them in *nothing*. Implementations do not store the published
    # tables — they store preprocessed forms that fold the S-box lookup together
    # with the P permutation (OpenSSL's `DES_SPtrans`, an 8x64 table of 32-bit
    # words; mbedTLS's own `SB1..SB8`). A marker built from FIPS 46-3 would
    # therefore never fire, which is worse than having none: an empty result
    # reads as "no DES here".
    #
    # Doing this properly means deriving a *per-library* preprocessed table
    # (S-boxes composed with P, in that library's word order) — a different and
    # larger job than transcribing a standard constant, and one that commits us
    # to a specific implementation. Until then 3DES is detected through the API
    # symbols above, each verified present in real OpenSSL and BoringSSL builds.
    fixed_byte_markers=(),
    sources=(
        "NIST SP 800-131A Rev. 2 (3DES disallowed for encryption after 2023)",
        "OID resolved from the vendored OpenSSL objects.txt snapshot",
        "Measured 2026-09-09: DES's raw FIPS 46-3 S-boxes appear in 0 of 84 "
        "corpus artifacts, so a constant marker built from them could never "
        "fire; implementations embed preprocessed tables (OpenSSL DES_SPtrans, "
        "mbedTLS SB1..SB8) instead",
        "The composed OpenSSL table IS shipped, on the `des` core profile above "
        "— 3DES is three DES operations, so a core hit plus these EDE3 symbols "
        "is what identifies it",
    ),
)

BLOWFISH = DetectionProfile(
    registry_ref="blowfish",
    family="feistel-block-cipher",
    quantum_risk=QuantumRisk.WEAKENED_LOW,  # 64-bit block — Sweet32 (CVE-2016-2183)
    symbols=("BF_set_key", "BF_cbc_encrypt", "EVP_bf_cbc"),
    oids=("1.3.6.1.4.1.3029.1.2",),  # bf-cbc, per the vendored objects.txt
    big_integer_constants=(),
    # The marker this profile spent several phases recording as "worth
    # building, simply not scheduled". Closed by import rather than by
    # derivation: capa publishes the P-array and the four S-boxes under
    # Apache-2.0, and they were confirmed present in the corpus's OpenSSL
    # builds before being added here. The earlier measurement that the table
    # appears little-endian only still stands and is what these bytes are.
    fixed_byte_markers=(
        FixedByteMarker("p_array", ENCRYPT_DATA_USING_BLOWFISH_PS),
        FixedByteMarker("sbox1", ENCRYPT_DATA_USING_BLOWFISH_KS0_SBOX1),
        FixedByteMarker("sbox2", ENCRYPT_DATA_USING_BLOWFISH_KS1_SBOX2),
        FixedByteMarker("sbox3", ENCRYPT_DATA_USING_BLOWFISH_KS2_SBOX3),
        FixedByteMarker("sbox4", ENCRYPT_DATA_USING_BLOWFISH_KS3_SBOX4),
    ),
    sources=(
        "Schneier, 'Description of a New Variable-Length Key, 64-Bit Block "
        "Cipher (Blowfish)', 1993 — P-array and S-boxes are pi's hex digits",
        "OID resolved from the vendored OpenSSL objects.txt snapshot",
        "Measured 2026-09-09: pi table found (little-endian words) in Botan, "
        "LibTomCrypt and OpenSSL corpus builds; big-endian order absent. The "
        "constant marker is deferred by scheduling, not by any obstacle",
    ),
)


# --- Module-lattice family profiles -----------------------------------------
#
# FIPS 203 and FIPS 204 each define **one** ring, shared by every parameter
# set in the scheme: ML-KEM-512/768/1024 all use q=3329, and ML-DSA-44/65/87
# all use q=8380417. The NTT zetas table is therefore byte-identical across
# an entire scheme, and a match cannot say which parameter set is present.
#
# So the marker hangs off a family-level profile, exactly as the AES S-box
# does after that constant was found mis-attributed to `aes-256-gcm` — a
# table shared by three parameter sets claiming one of them is the same
# over-specification in a different costume. The sized profiles keep their
# own OIDs and symbols, which *can* distinguish a parameter set.

ML_KEM = DetectionProfile(
    registry_ref="ml-kem",
    family="module-lattice-kem",
    # The weakest standard instantiation: ML-KEM-512 is FIPS 203 category 1.
    # Reporting the family at ML-KEM-1024's level would overstate a match
    # that cannot tell the three apart — same rule as the AES family profile.
    quantum_risk=QuantumRisk.RESISTANT,
    symbols=(),  # every real ML-KEM symbol names its parameter set
    oids=(),  # likewise: each parameter set has its own CSOR registration
    big_integer_constants=(),
    fixed_byte_markers=(FixedByteMarker("ntt_zetas", compute_ml_kem_ntt_zetas()),),
    sources=(
        "FIPS 203 §2.3 — q=3329 and zeta=17 shared by every ML-KEM parameter set",
        "table derived in x1/derivations.py as zeta^brv7(i) mod q, never transcribed",
        "storage convention (plain residues, u16 LE) established by corpus "
        "measurement: 17 artifacts hit, while the Montgomery/signed form the "
        "pqcrystals reference source declares hits none",
    ),
)

ML_DSA = DetectionProfile(
    registry_ref="ml-dsa",
    family="module-lattice-signature",
    quantum_risk=QuantumRisk.RESISTANT,  # ML-DSA-44 is FIPS 204 category 2
    symbols=(),
    oids=(),
    big_integer_constants=(),
    fixed_byte_markers=(FixedByteMarker("ntt_zetas", compute_ml_dsa_ntt_zetas()),),
    sources=(
        "FIPS 204 §2.3 — q=8380417 and zeta=1753 shared by every ML-DSA parameter set",
        "table derived in x1/derivations.py as zeta^brv8(i) * 2^32 mod q",
        "storage convention (Montgomery residues, *unsigned* u32 LE) established by "
        "corpus measurement, and deliberately different from ML-KEM's: 17 artifacts "
        "hit, while the signed form hits none",
    ),
)

CAMELLIA = DetectionProfile(
    registry_ref="camellia",
    family="feistel-block-cipher",
    # RFC 3713's Camellia matches AES's key sizes and security claims and is
    # not broken; 128-bit is the weakest standard instantiation, so the same
    # rule the AES family profile follows applies — report the floor, because
    # an S-box match cannot tell the three key sizes apart.
    quantum_risk=QuantumRisk.WEAKENED_LOW,
    # Confirmed present in the corpus before being claimed: the OpenSSL pair in
    # openssl builds, the mbedTLS pair in mbedtls builds. A fifth candidate
    # (`camellia_setup128`) was dropped because it appears in nothing here —
    # plausible-looking symbols are guesses until measured.
    symbols=(
        "EVP_camellia_128_cbc",
        "Camellia_EncryptBlock",
        "mbedtls_camellia_setkey_enc",
        "mbedtls_camellia_crypt_cbc",
        "camellia_desc",
        "Camellia_DecryptBlock",
        "mbedtls_camellia_crypt_ctr",
    ),
    oids=("1.2.392.200011.61.1.1.1.2",),  # NTT arc, camellia128-cbc
    big_integer_constants=(),
    # Imported from capa (Apache-2.0) and confirmed in the corpus's mbedTLS
    # builds. Camellia had no profile at all before this, so the whole
    # algorithm was undetectable despite being in two corpus libraries.
    # The S-box is the capa import. Sigma1..Sigma6 are the key-schedule
    # constants of RFC 3713, equal to the square-root derivation the RFC
    # states and verified by a Camellia built on them (dossier 0007); OpenSSL
    # and libgcrypt store them little-endian, mbedTLS big-endian. OpenSSL keeps
    # its S-box as 32-bit words, so Sigma is what reaches its stripped builds.
    fixed_byte_markers=(
        FixedByteMarker("sbox", ENCRYPT_DATA_USING_CAMELLIA_CALCCRYPTO_SBOX),
        FixedByteMarker("sigma_le", CAMELLIA_SIGMA_LE),
        FixedByteMarker("sigma_be", CAMELLIA_SIGMA_BE),
    ),
    sources=(
        "RFC 3713 (Camellia specification); OID resolved from the vendored "
        "OpenSSL objects.txt snapshot, never typed from memory",
        "S-box imported from capa rule 'encrypt data using Camellia' "
        "(mandiant/capa-rules, Apache-2.0), vendored and generated into "
        "x1/capa_constants_generated.py",
        "Measured 2026-09-26: the 256-byte S-box appears in mbedTLS corpus "
        "builds; all four symbols confirmed in openssl/mbedtls artifacts",
    ),
)

# ---------------------------------------------------------------------------
# Profiles added from the X3 evaluation harness's miss list (2026-09-26).
#
# The harness derives ground truth from unstripped symbol tables and measures
# detection against the stripped twin. Its first full run put corpus recall at
# 48.7% unstripped / 38.8% stripped, and the miss list showed why: nine of the
# seventeen most-missed algorithms had **no profile at all**. The gap was not a
# detection-technique problem, it was an empty catalogue, which is exactly the
# thing a recall number surfaces and a baseline diff cannot.
#
# Every symbol below was taken from `scripts/harvest_symbols.py` reading the
# real corpus -- not written from memory -- and each appears in at least one
# built artifact. Bare, very short spellings (`X25519`, `MD4`) are omitted even
# where they are real exports, because `api_markers` matches a symbol as an
# ASCII substring and a short one matches too much.
#
# Every OID was resolved against `vendor/openssl-objects/2026-09-09/objects.txt`
# by expanding its symbolic prefix chain (`rsadsi` = 1.2.840.113549,
# `pkcs5` = rsadsi 1 5). Where no OID could be verified, the tuple is empty and
# says so rather than carrying a plausible guess.
# ---------------------------------------------------------------------------

HKDF = DetectionProfile(
    registry_ref="hkdf",
    family="kdf",
    # Grover halves the brute-force margin on the underlying PRF; HKDF itself
    # is not a Shor target.
    quantum_risk=QuantumRisk.WEAKENED,
    symbols=(
        "mbedtls_hkdf_expand",
        "mbedtls_hkdf_extract",
        "wc_HKDF_Expand",
        "hkdf_expand",
        "hkdf_extract",
        "EVP_PKEY_CTX_set1_hkdf_key",
        "EVP_PKEY_CTX_set1_hkdf_salt",
        "crypto_kdf_hkdf_sha256_extract",
    ),
    # RFC 5869 defines no algorithm OID of its own; the CMS id-alg-hkdf-*
    # arcs identify a KDF *with* a hash and are not this profile's identity.
    oids=(),
    big_integer_constants=(),
    # HKDF is HMAC applied twice. It contributes no constant of its own, and
    # the salt/info are caller-supplied. Recorded so the empty tuples read as
    # a fact about HKDF rather than an omission.
    fixed_byte_markers=(),
    sources=(
        "RFC 5869; symbols confirmed present in the mbedTLS, wolfSSL, "
        "libtomcrypt, OpenSSL, BoringSSL and libsodium corpus builds",
    ),
)

PBKDF2 = DetectionProfile(
    registry_ref="pbkdf2",
    family="kdf",
    quantum_risk=QuantumRisk.WEAKENED,
    symbols=(
        "PKCS5_PBKDF2_HMAC",
        "PKCS5_pbkdf2_set",
        "mbedtls_pkcs5_pbkdf2_hmac",
        "wc_PBKDF2",
        "escrypt_PBKDF2_SHA256",
    ),
    oids=("1.2.840.113549.1.5.12",),  # pkcs5 12 : PBKDF2
    big_integer_constants=(),
    fixed_byte_markers=(),
    sources=(
        "RFC 8018 (PKCS#5 v2.1); OID resolved from the vendored OpenSSL "
        "objects.txt snapshot (pkcs5 12)",
    ),
)

SCRYPT = DetectionProfile(
    registry_ref="scrypt",
    family="kdf",
    quantum_risk=QuantumRisk.WEAKENED,
    symbols=(
        "EVP_PBE_scrypt",
        "EVP_PKEY_CTX_set1_scrypt_salt",
        "botan_scrypt",
    ),
    oids=("1.3.6.1.4.1.11591.4.11",),  # id-scrypt
    big_integer_constants=(),
    fixed_byte_markers=(),
    sources=("RFC 7914; OID resolved from the vendored OpenSSL objects.txt snapshot (id-scrypt)",),
)

ECDH = DetectionProfile(
    registry_ref="ecdh",
    family="elliptic-curve-key-agreement",
    quantum_risk=QuantumRisk.BROKEN,  # Shor
    symbols=(
        "ECDH_compute_key",
        "mbedtls_ecdh_compute_shared",
        "mbedtls_ecdh_calc_secret",
        "botan_privkey_create_ecdh",
        "EVP_PKEY_CTX_get0_ecdh_kdf_ukm",
    ),
    # id-ecPublicKey identifies a key type shared with ECDSA, so it cannot
    # distinguish agreement from signature and is deliberately not claimed here.
    oids=(),
    big_integer_constants=(),
    # The curve parameters are the constants, and they belong to the curve
    # profiles (secp256r1, curve25519, ...). Duplicating them here would make
    # one table hit read as two independent findings.
    fixed_byte_markers=(),
    sources=(
        "SEC 1 / NIST SP 800-56A; symbols confirmed present in the OpenSSL, "
        "BoringSSL, mbedTLS and Botan corpus builds",
    ),
)

ECDSA = DetectionProfile(
    registry_ref="ecdsa",
    family="elliptic-curve-signature",
    quantum_risk=QuantumRisk.BROKEN,  # Shor
    symbols=(
        "ECDSA_SIG_get0_r",
        "ECDSA_do_sign",
        "ECDSA_do_verify",
        "mbedtls_ecdsa_der_to_raw",
        "mbedtls_ecdsa_can_do",
        "botan_privkey_create_ecdsa",
    ),
    oids=(),  # see ECDH: id-ecPublicKey is shared between the two
    big_integer_constants=(),
    fixed_byte_markers=(),
    sources=(
        "FIPS 186-5 / SEC 1; symbols confirmed present in the OpenSSL, "
        "BoringSSL, mbedTLS and Botan corpus builds",
    ),
)

X25519 = DetectionProfile(
    registry_ref="x25519",
    family="montgomery-curve",
    quantum_risk=QuantumRisk.BROKEN,  # Shor
    symbols=(
        "EVP_pkey_x25519",
        "ossl_der_oid_id_X25519",
        "botan_privkey_load_x25519",
        "EVP_hpke_x25519_hkdf_sha256",
    ),
    oids=("1.3.101.110",),  # X25519
    big_integer_constants=(),
    # The field prime and a24 live on the `curve25519` profile; X25519 is the
    # key-agreement function over that curve, and repeating its constants
    # would double-count one table.
    fixed_byte_markers=(),
    sources=("RFC 7748; OID resolved from the vendored OpenSSL objects.txt snapshot (X25519)",),
)

MD4 = DetectionProfile(
    registry_ref="md4",
    family="merkle-damgard-hash",
    quantum_risk=QuantumRisk.BROKEN,  # collision-broken classically since 2004
    symbols=(
        "MD4_Final",
        "MD4_Update",
        "EVP_md4",
        "md4_done",
        "md4_init",
    ),
    oids=("1.2.840.113549.2.4",),  # rsadsi 2 4 : MD4
    big_integer_constants=(),
    # MD4 shares MD5's initialisation vector, so an IV marker would be
    # ambiguous between the two. Left out deliberately; the symbols carry it.
    fixed_byte_markers=(),
    sources=("RFC 1320; OID resolved from the vendored OpenSSL objects.txt snapshot (rsadsi 2 4)",),
)

RC2 = DetectionProfile(
    registry_ref="rc2",
    family="feistel-block-cipher",
    quantum_risk=QuantumRisk.BROKEN,  # 40- and 64-bit export key sizes
    symbols=(
        "EVP_rc2_cbc",
        "EVP_rc2_40_cbc",
        "EVP_rc2_64_cbc",
        "rc2_ecb_decrypt",
        "rc2_desc",
    ),
    oids=("1.2.840.113549.3.2",),  # rsadsi 3 2 : RC2-CBC
    big_integer_constants=(),
    # PITABLE parsed from RFC 2268 and verified by running an RC2 built on it
    # against pycryptodomex (dossier 0007); present in OpenSSL, BoringSSL,
    # libgcrypt, nettle, LibreSSL, aws-lc, Crypto++ and LibTomCrypt builds.
    fixed_byte_markers=(FixedByteMarker("pitable", RC2_PITABLE),),
    sources=(
        "RFC 2268; OID resolved from the vendored OpenSSL objects.txt snapshot (rsadsi 3 2)",
        "PITABLE parsed from the vendored RFC 2268, behavioural KAT in test_primitive_tables.py",
    ),
)

WHIRLPOOL = DetectionProfile(
    registry_ref="whirlpool",
    family="merkle-damgard-hash",
    quantum_risk=QuantumRisk.WEAKENED,  # 512-bit digest; Grover only
    symbols=(
        "EVP_whirlpool",
        "WHIRLPOOL_BitUpdate",
        "WHIRLPOOL_Final",
        "whirlpool_done",
        "whirlpool_desc",
    ),
    oids=("1.0.10118.3.0.55",),  # iso 0 10118 3 0 55 : whirlpool
    big_integer_constants=(),
    # The round table C0, built from ISO/IEC 10118-3's mini-boxes by
    # scripts/generate_primitive_tables.py and checked against digests from an
    # independent implementation (dossier 0007). Two layouts: Botan,
    # LibTomCrypt, libgcrypt and Crypto++ store one little-endian word per
    # entry; OpenSSL stores each 8-byte row twice.
    fixed_byte_markers=(
        FixedByteMarker("c0_le", WHIRLPOOL_C0_LE),
        FixedByteMarker("c0_rows_x2", WHIRLPOOL_C0_ROWS_X2),
    ),
    sources=(
        "ISO/IEC 10118-3; OID resolved from the vendored OpenSSL objects.txt "
        "snapshot (iso 0 10118 3 0 55)",
        "C0 derived from the standard's mini-boxes; behavioural KAT against OpenSSL digests",
    ),
)


# ---------------------------------------------------------------------------
# Second batch from the X3 miss list. Same standard: symbols read out of the
# real corpus by `scripts/harvest_symbols.py`, OIDs resolved by expanding the
# symbolic prefix chains in `vendor/openssl-objects/2026-09-09/objects.txt`
# (iso 1 / member-body 1.2 / ISO-US 1.2.840 / X9-57 1.2.840.10040 /
# X9cm 1.2.840.10040.4 / kisa 1.2.410.200004).
# ---------------------------------------------------------------------------

DSA = DetectionProfile(
    registry_ref="dsa",
    family="finite-field-signature",
    quantum_risk=QuantumRisk.BROKEN,  # Shor
    # wolfSSL's `DecodeECC_DSA_Sig` and the `BEGIN_DSA_PRIV` PEM banner both
    # contain "DSA" and neither is classical DSA -- the first is ECDSA
    # signature decoding, the second a file header. Excluded deliberately.
    symbols=(
        "DSA_SIG_get0",
        "DSA_SIG_marshal",
        "DSA_do_sign",
        "botan_privkey_create_dsa",
        "dsa_encrypt_key",
        "dsa_decrypt_key",
    ),
    oids=("1.2.840.10040.4.1",),  # X9cm 1 : DSA : dsaEncryption
    big_integer_constants=(),
    # DSA's parameters (p, q, g) are per-key, not fixed by the standard, so
    # there is no constant to carry. Recorded as a fact about DSA.
    fixed_byte_markers=(),
    sources=("FIPS 186-4; OID resolved from the vendored OpenSSL objects.txt snapshot (X9cm 1)",),
)

CAST5 = DetectionProfile(
    registry_ref="cast5",
    family="feistel-block-cipher",
    quantum_risk=QuantumRisk.WEAKENED,  # 64-bit block; no practical key break
    symbols=(
        "CAST_S_table0",
        "CAST_S_table1",
        "cast5_ecb_encrypt",
        "cast5_desc",
    ),
    oids=("1.2.840.113533.7.66.10",),  # ISO-US 113533 7 66 10 : CAST5-CBC
    big_integer_constants=(),
    # CAST5's eight 256-entry S-boxes would be strong markers, but they are
    # published as tables rather than derivable, and transcribing 8 KiB of hex
    # was not independently verified in this pass. OpenSSL exports them as
    # `CAST_S_table0..3`, which the symbols above already reach.
    fixed_byte_markers=(
        FixedByteMarker("s_table0", CAST5_S_TABLE0),
        FixedByteMarker("s_table1", CAST5_S_TABLE1),
        FixedByteMarker("s_table2", CAST5_S_TABLE2),
        FixedByteMarker("s_table3", CAST5_S_TABLE3),
    ),
    sources=(
        "RFC 2144; OID resolved from the vendored OpenSSL objects.txt "
        "snapshot (ISO-US 113533 7 66 10)",
    ),
)

ARIA = DetectionProfile(
    registry_ref="aria",
    family="spn-block-cipher",
    quantum_risk=QuantumRisk.WEAKENED,
    symbols=(
        "mbedtls_aria_crypt_cbc",
        "mbedtls_aria_crypt_ctr",
        "mbedtls_aria_setkey_enc",
        "EVP_aria_128_cbc",
        "EVP_aria_256_gcm",
    ),
    # The `aria` arc is not a named entry in the vendored objects.txt snapshot,
    # so no OID could be resolved by the same chain-expansion the other
    # profiles use. Left empty rather than carrying an unverified value.
    oids=(),
    big_integer_constants=(),
    # ARIA's S-boxes S1/S2/X1/X2 are real and OpenSSL emits them as file-local
    # tables -- Phase L3 resolves `ossl_aria_encrypt` as their user. Adding
    # them as markers needs the derivation verified first.
    # S2 (bytes) and X2 are not AES tables; S1/X1 as bytes are AES's S-box and
    # its inverse and are deliberately absent (generate_primitive_tables.py).
    # OpenSSL, Botan, libgcrypt and Crypto++ index four 1 KiB tables of 32-bit
    # words; the key constants C1..C3 are the first 384 fractional bits of 1/pi.
    fixed_byte_markers=(
        FixedByteMarker("s2", ARIA_SB2),
        FixedByteMarker("x2", ARIA_X2),
        FixedByteMarker("s1_words", ARIA_S1_WORDS),
        FixedByteMarker("s2_words", ARIA_S2_WORDS),
        FixedByteMarker("x1_words", ARIA_X1_WORDS),
        FixedByteMarker("x2_words", ARIA_X2_WORDS),
        FixedByteMarker("key_constants_be", ARIA_KEY_CONSTANTS_BE),
        FixedByteMarker("key_constants_words_le", ARIA_KEY_CONSTANTS_WORDS_LE),
    ),
    sources=("RFC 5794; symbols confirmed present in the mbedTLS and OpenSSL corpus builds",),
)

RIPEMD160 = DetectionProfile(
    registry_ref="ripemd-160",
    family="merkle-damgard-hash",
    quantum_risk=QuantumRisk.WEAKENED,  # 160-bit digest; no practical break
    symbols=(
        "EVP_ripemd160",
        "RIPEMD160_Final",
        "RIPEMD160_Init",
        "mbedtls_ripemd160_finish",
        "mbedtls_ripemd160_clone",
    ),
    oids=("1.3.36.3.2.1",),  # literal in objects.txt : RIPEMD160
    big_integer_constants=(),
    # RIPEMD-160 shares MD4's five-word initialisation vector, so an IV marker
    # would not distinguish them. Left out; the symbols carry the identity.
    fixed_byte_markers=(),
    sources=("ISO/IEC 10118-3; OID read directly from the vendored OpenSSL objects.txt snapshot",),
)

ARGON2 = DetectionProfile(
    registry_ref="argon2",
    family="kdf",
    quantum_risk=QuantumRisk.WEAKENED,
    symbols=(
        "argon2_fill_memory_blocks",
        "argon2_encode_string",
        "argon2_decode_string",
        "argon2_ctx",
    ),
    # Not present in the vendored objects.txt snapshot.
    oids=(),
    big_integer_constants=(),
    fixed_byte_markers=(),
    sources=("RFC 9106; symbols confirmed present in the libsodium corpus builds",),
)

SEED = DetectionProfile(
    registry_ref="seed",
    family="feistel-block-cipher",
    quantum_risk=QuantumRisk.WEAKENED,
    # The X3 harness is what established this profile is needed *and* that the
    # algorithm is real here: `seed` is an ordinary English word, and an
    # earlier attribution rule read `mbedtls_ctr_drbg_seed` as this cipher.
    # Requiring a cipher mode adjacent to the token left exactly these, which
    # are the genuine SEED cipher in OpenSSL.
    symbols=(
        "EVP_seed_cbc",
        "EVP_seed_ecb",
        "EVP_seed_cfb128",
        "EVP_seed_ofb",
    ),
    oids=("1.2.410.200004.1.4",),  # kisa 1 4 : SEED-CBC
    big_integer_constants=(),
    # S0/S1 parsed from RFC 4269 (Botan, Crypto++) and the four SS-boxes
    # derived from them (OpenSSL, LibTomCrypt, libgcrypt, Botan); a SEED built on the SS-boxes
    # reproduces `cryptography`'s SEED (dossier 0007).
    fixed_byte_markers=(
        FixedByteMarker("s0", SEED_S0),
        FixedByteMarker("s1", SEED_S1),
        FixedByteMarker("ss0_le", SEED_SS0_LE),
        FixedByteMarker("ss1_le", SEED_SS1_LE),
        FixedByteMarker("ss2_le", SEED_SS2_LE),
        FixedByteMarker("ss3_le", SEED_SS3_LE),
    ),
    sources=(
        "RFC 4269; OID resolved from the vendored OpenSSL objects.txt snapshot (kisa 1 4)",
        "S0/S1 parsed from the vendored RFC 4269, SS-boxes derived per its section 2.2",
    ),
)


# ---------------------------------------------------------------------------
# Third batch from the X3 miss list. `nist_hashalgs` resolves to
# 2.16.840.1.101.3.4.2, cross-checked against the existing shake-256 profile
# (objects.txt gives `shake256 : nist_hashalgs 12`, and that profile already
# carries 2.16.840.1.101.3.4.2.12). SM4's chain is
# member-body 156 -> ISO-CN -> oscca 10197 -> sm-scheme 1 -> 104 2.
# ---------------------------------------------------------------------------

SHA3_224 = DetectionProfile(
    registry_ref="sha3-224",
    family="sponge-hash",
    quantum_risk=QuantumRisk.WEAKENED,
    symbols=("EVP_sha3_224", "sha3_224_desc", "sha3_224_init"),
    oids=("2.16.840.1.101.3.4.2.7",),  # nist_hashalgs 7
    big_integer_constants=(),
    # The Keccak-f[1600] round constants are shared by every SHA-3 and SHAKE
    # variant, so they identify the permutation and not this digest size --
    # they belong to the `keccak-f1600` profile, which already carries them.
    fixed_byte_markers=(),
    sources=("FIPS 202; OID from the vendored objects.txt (nist_hashalgs 7)",),
)

SHA3_384 = DetectionProfile(
    registry_ref="sha3-384",
    family="sponge-hash",
    quantum_risk=QuantumRisk.WEAKENED,
    symbols=("EVP_sha3_384", "sha3_384_desc", "sha3_384_init"),
    oids=("2.16.840.1.101.3.4.2.9",),  # nist_hashalgs 9
    big_integer_constants=(),
    fixed_byte_markers=(),
    sources=("FIPS 202; OID from the vendored objects.txt (nist_hashalgs 9)",),
)

SM4 = DetectionProfile(
    registry_ref="sm4",
    family="spn-block-cipher",
    quantum_risk=QuantumRisk.WEAKENED,
    symbols=("EVP_sm4_cbc", "EVP_sm4_cfb128", "EVP_sm4_ecb"),
    oids=("1.2.156.10197.1.104.2",),  # sm-scheme 104 2 : SM4-CBC
    big_integer_constants=(),
    # SM4's S-box is a published 256-byte table and would be a strong marker,
    # but it was not independently derived in this pass, so it is omitted
    # rather than transcribed -- the standard this module holds itself to.
    fixed_byte_markers=(FixedByteMarker("sbox", SM4_SBOX),),
    sources=("GB/T 32907-2016 / RFC 8998; OID from the vendored objects.txt",),
)

IDEA = DetectionProfile(
    registry_ref="idea",
    family="feistel-block-cipher",  # Lai-Massey, closest of the families in use
    quantum_risk=QuantumRisk.WEAKENED,  # 64-bit block; patent-era, now rare
    # IDEA_* are OpenSSL's own exports; `Botan::IDEA` is the qualified class name
    # api_markers reads out of Botan's Itanium-mangled symbols (`_ZN5Botan4IDEA...`).
    symbols=(
        "EVP_idea_cbc",
        "EVP_idea_cfb",
        "EVP_idea_ecb",
        "IDEA_set_encrypt_key",
        "IDEA_encrypt",
        "Botan::IDEA",
    ),
    oids=("1.3.6.1.4.1.188.7.1.1.2",),  # literal in objects.txt : IDEA-CBC
    big_integer_constants=(),
    # IDEA derives its subkeys by rotation and has no fixed table at all.
    fixed_byte_markers=(),
    sources=("Lai-Massey / RFC 3058; OID read directly from objects.txt",),
)


# ---------------------------------------------------------------------------
# W5 (dossier 0007): primitives whose identity is a constant table. Every table
# below is parsed from a vendored specification by
# scripts/generate_primitive_tables.py and required to occur in a corpus build.
# ---------------------------------------------------------------------------

SM3 = DetectionProfile(
    registry_ref="sm3",
    family="merkle-damgard-hash",
    quantum_risk=QuantumRisk.WEAKENED,  # 256-bit digest; Grover only
    # EVP_sm3 and the ossl_sm3_* functions are OpenSSL's, read from its archive.
    symbols=("EVP_sm3", "ossl_sm3_init", "ossl_sm3_update", "ossl_sm3_final"),
    oids=("1.2.156.10197.1.401",),  # sm-scheme 401 : SM3
    big_integer_constants=(),
    # The initial value is parsed from draft-sca-cfrg-sm3-02; an SM3 built on
    # it reproduces hashlib's sm3. Stored as little-endian words in OpenSSL,
    # Botan, libgcrypt, Crypto++ and nettle builds.
    fixed_byte_markers=(FixedByteMarker("iv_le", SM3_IV_LE),),
    sources=(
        "GB/T 32905-2016 / draft-sca-cfrg-sm3-02 section 4.1; OID from the vendored objects.txt",
        "IV parsed from the vendored draft, behavioural KAT against hashlib.sm3",
    ),
)

GOST28147 = DetectionProfile(
    registry_ref="gost28147",
    family="feistel-block-cipher",
    quantum_risk=QuantumRisk.WEAKENED,  # 64-bit block, 256-bit key
    symbols=("Botan::GOST_28147_89",),  # qualified class name in libbotan symbols
    oids=(),
    big_integer_constants=(),
    # RFC 4357's GostR3411-94 parameter sets are the S-boxes of the 28147-89
    # block cipher the R 34.11-94 hash is built from, so any binary carrying
    # one carries the cipher. Packed (Botan) and nibble-per-byte (Crypto++)
    # layouts; the 28147-89 CryptoPro-A..D sets occur in no corpus build and
    # are not emitted.
    fixed_byte_markers=(
        FixedByteMarker("r3411_cryptopro_sbox", GOSTR3411_CRYPTOPRO_SBOX),
        FixedByteMarker("r3411_test_sbox", GOSTR3411_TEST_SBOX),
        FixedByteMarker("r3411_test_nibbles", GOSTR3411_TEST_NIBBLES),
    ),
    sources=("RFC 4357 section 11.2, parsed and checked against the RFC's own K matrix",),
)

KUZNYECHIK = DetectionProfile(
    registry_ref="kuznyechik",
    family="spn-block-cipher",
    quantum_risk=QuantumRisk.WEAKENED,  # 128-bit block, 256-bit key
    symbols=("Botan::Kuznyechik",),  # qualified class name in libbotan symbols
    oids=(),
    big_integer_constants=(),
    # The inverse of pi' is used only by decryption, so unlike pi' it separates
    # Kuznyechik from Streebog (which has no inverse substitution).
    fixed_byte_markers=(FixedByteMarker("pi_inverse", GOST_PI_INVERSE),),
    sources=("RFC 7801 (GOST R 34.12-2015), pi' parsed and inverted; present in Botan and GnuTLS",),
)

GOST_SUBSTITUTION = DetectionProfile(
    registry_ref="gost-pi",
    family="substitution-box",
    # Shared by Streebog and Kuznyechik, as with KECCAK_F1600: the weaker is
    # reported because a match cannot say which of the two it is.
    quantum_risk=QuantumRisk.WEAKENED,
    symbols=(),
    oids=(),
    big_integer_constants=(),
    fixed_byte_markers=(FixedByteMarker("pi", GOST_PI),),
    sources=(
        "RFC 7801 and RFC 6986 print the same 256-byte pi'; shared at primitive level, "
        "so a match proves the GOST R 34.12/34.11-2012 substitution and nothing finer",
    ),
)

BLAKE2_COMPRESSION = DetectionProfile(
    registry_ref="blake2-compression",
    family="arx-compression",
    # Weakest standard instantiation, as SHA256_COMPRESSION does: the SIGMA
    # schedule is shared by BLAKE2b and BLAKE2s and says which neither is.
    quantum_risk=QuantumRisk.WEAKENED,
    symbols=(),
    oids=(),
    big_integer_constants=(),
    # BLAKE2b's IV is SHA-512's and BLAKE2s's is SHA-256's (RFC 7693 2.6), so
    # only SIGMA identifies BLAKE2; native/constants.py uses it to stop a lone
    # IV match reporting SHA-2.
    fixed_byte_markers=(FixedByteMarker("sigma", BLAKE2_SIGMA),),
    sources=(
        "RFC 7693 section 2.7, parsed; BLAKE2b/2s built on it reproduce hashlib",
        "Present in libsodium, BoringSSL, aws-lc, Botan and LibTomCrypt builds",
    ),
    component_of=("blake2b", "blake2s"),  # RFC 7693 sections 2.1, 3.2
)


ALL_PROFILES: tuple[DetectionProfile, ...] = (
    SM3,
    GOST28147,
    KUZNYECHIK,
    GOST_SUBSTITUTION,
    BLAKE2_COMPRESSION,
    SHA3_224,
    SHA3_384,
    SM4,
    IDEA,
    DSA,
    CAST5,
    ARIA,
    RIPEMD160,
    ARGON2,
    SEED,
    HKDF,
    PBKDF2,
    SCRYPT,
    ECDH,
    ECDSA,
    X25519,
    MD4,
    RC2,
    WHIRLPOOL,
    CURVE25519,
    ED25519,
    SECP256R1,
    SECP384R1,
    SECP256K1,
    SECP521R1,
    X448,
    ED448,
    RSA,
    RSA_PSS,
    RSA_OAEP,
    DH_MODP_GROUP14,
    DH_MODP_GROUP16,
    AES_256,
    SHA_256,
    SHA_1,
    SHA_384,
    SHA_224,
    SHA_512_224,
    SHA_512_256,
    SHA_512,
    SHA256_COMPRESSION,
    SHA512_COMPRESSION,
    CHACHA20_POLY1305,
    SALSA20_FAMILY,
    ML_KEM_768,
    ML_KEM_512,
    ML_KEM_1024,
    ML_DSA_65,
    ML_DSA_44,
    ML_DSA_87,
    SLH_DSA_SHA2_128S,
    SLH_DSA_SHA2_256S,
    SLH_DSA_SHAKE_128S,
    SLH_DSA_SHAKE_256S,
    X25519MLKEM768,
    ML_KEM,
    ML_DSA,
    AES,
    DES,
    AES_128,
    AES_192,
    MD5,
    KECCAK_F1600,
    SHA3_256,
    SHA3_512,
    SHAKE_128,
    SHAKE_256,
    RC4,
    TRIPLE_DES,
    BLOWFISH,
    CAMELLIA,
)
