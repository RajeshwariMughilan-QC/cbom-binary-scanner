"""Maps a library's own self-listing vocabulary (macro names, object-file stems, function-name groups) to benchmark vocabulary names.

The raw listing is the library describing itself; this file only *spells* those items in the benchmark's vocabulary.  Items that have no
vocabulary equivalent stay unmapped and are simply not scored (a tool reporting them is neutral, not wrong).  Where a macro names a mode
that works with several ciphers (GCM_C, CCM_C) the AES instance is listed, because AES is enabled in every build here.
"""
import re

MBEDTLS = {
    "AES_C": ["AES"], "ARIA_C": ["ARIA"], "CAMELLIA_C": ["Camellia"], "CHACHA20_C": ["ChaCha20"], "CHACHAPOLY_C": ["ChaCha20-Poly1305"], "POLY1305_C": ["Poly1305"],
    "DES_C": ["DES", "3DES"], "GCM_C": ["AES-GCM"], "CCM_C": ["AES-CCM"], "NIST_KW_C": ["AES-KW"], "CMAC_C": ["CMAC"], "MD5_C": ["MD5"], "MD4_C": ["MD4"], "MD2_C": ["MD2"],
    "SHA1_C": ["SHA-1"], "SHA224_C": ["SHA-224"], "SHA256_C": ["SHA-256"], "SHA384_C": ["SHA-384"], "SHA512_C": ["SHA-512"], "SHA3_C": ["SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"],
    "RIPEMD160_C": ["RIPEMD-160"], "HKDF_C": ["HKDF"], "PKCS5_C": ["PBKDF2"], "RSA_C": ["RSA"], "ECDSA_C": ["ECDSA"], "ECDH_C": ["ECDH"], "DHM_C": ["DH"],
    "CTR_DRBG_C": ["CTR-DRBG"], "HMAC_DRBG_C": ["HMAC-DRBG"], "XTEA_C": [],
    "ECP_DP_SECP192R1_ENABLED": ["secp192r1"], "ECP_DP_SECP224R1_ENABLED": ["secp224r1"], "ECP_DP_SECP256R1_ENABLED": ["secp256r1"], "ECP_DP_SECP384R1_ENABLED": ["secp384r1"],
    "ECP_DP_SECP521R1_ENABLED": ["secp521r1"], "ECP_DP_SECP256K1_ENABLED": ["secp256k1"], "ECP_DP_BP256R1_ENABLED": ["brainpoolP256r1"], "ECP_DP_BP384R1_ENABLED": ["brainpoolP384r1"],
    "ECP_DP_BP512R1_ENABLED": ["brainpoolP512r1"], "ECP_DP_CURVE25519_ENABLED": ["Curve25519", "X25519"], "ECP_DP_CURVE448_ENABLED": ["Curve448", "X448"],
}
BOTAN = {
    "AES": ["AES"], "ARIA": ["ARIA"], "BLAKE2B": ["BLAKE2b"], "BLAKE2S": ["BLAKE2s"], "BLOWFISH": ["Blowfish"], "CAMELLIA": ["Camellia"], "CAST_128": ["CAST5"], "IDEA": ["IDEA"], "SEED": ["SEED"], "SM4": ["SM4"],
    "TWOFISH": ["Twofish"], "SERPENT": ["Serpent"], "GOST_28147_89": ["GOST28147-89"], "KUZNYECHIK": ["Kuznyechik"], "DES": ["DES", "3DES"], "RC4": ["RC4"], "CHACHA": ["ChaCha20"], "SALSA20": ["Salsa20"],
    "AEAD_CHACHA20_POLY1305": ["ChaCha20-Poly1305"], "AEAD_GCM": ["AES-GCM"], "AEAD_CCM": ["AES-CCM"], "AEAD_OCB": ["AES-OCB"], "AEAD_SIV": ["AES-SIV"], "XTS": ["AES-XTS"], "NIST_KEYWRAP": ["AES-KW"], "KEYWRAP": ["AES-KW"],
    "MD4": ["MD4"], "MD5": ["MD5"], "SHA1": ["SHA-1"], "SHA2_32": ["SHA-224", "SHA-256"], "SHA2_64": ["SHA-384", "SHA-512", "SHA-512/256"], "SHA3": ["SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512"],
    "SHAKE": ["SHAKE128", "SHAKE256"], "RIPEMD_160": ["RIPEMD-160"], "WHIRLPOOL": ["Whirlpool"], "SM3": ["SM3"], "STREEBOG": ["Streebog-256", "Streebog-512"], "GOST_34_11": ["GOST-R-34.11-94"], "KECCAK": ["Keccak"],
    "HMAC": ["HMAC"], "CMAC": ["CMAC"], "GMAC": ["GMAC"], "POLY1305": ["Poly1305"], "SIPHASH": ["SipHash"], "PBKDF2": ["PBKDF2"], "HKDF": ["HKDF"], "SCRYPT": ["scrypt"], "ARGON2": ["Argon2i", "Argon2d", "Argon2id"],
    "BCRYPT": ["bcrypt"], "SP800_108": ["KBKDF"], "RSA": ["RSA"], "DSA": ["DSA"], "DIFFIE_HELLMAN": ["DH"], "ECDSA": ["ECDSA"], "ECDH": ["ECDH"], "ED25519": ["Ed25519"], "X25519": ["X25519"], "ED448": ["Ed448"], "X448": ["X448"],
    "SM2": ["SM2"], "KYBER": ["Kyber-512", "Kyber-768", "Kyber-1024"], "DILITHIUM": ["Dilithium2", "Dilithium3", "Dilithium5"], "SPHINCS_PLUS_COMMON": ["SLH-DSA"], "FRODOKEM": ["FrodoKEM"], "CLASSICMCELIECE": ["Classic-McEliece"],
    "HMAC_DRBG": ["HMAC-DRBG"], "AUTO_RNG": [], "ECC_PUBLIC_KEY_CRYPTO": [], "BCRYPT_PBKDF": ["bcrypt"],
}
CRYPTOPP = {
    "rijndael": ["AES"], "3way": [], "aria": ["ARIA"], "blake2": ["BLAKE2b", "BLAKE2s"], "blowfish": ["Blowfish"], "camellia": ["Camellia"], "cast": ["CAST5"], "chacha": ["ChaCha20"], "salsa": ["Salsa20"], "des": ["DES", "3DES"],
    "idea": ["IDEA"], "rc2": ["RC2"], "arc4": ["RC4"], "seed": ["SEED"], "sm4": ["SM4"], "sm3": ["SM3"], "serpent": ["Serpent"], "twofish": ["Twofish"], "gost": ["GOST28147-89"], "md2": ["MD2"], "md4": ["MD4"], "md5": ["MD5"],
    "sha": ["SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512"], "sha3": ["SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256"], "keccak": ["Keccak"], "ripemd": ["RIPEMD-160"], "whirlpool": ["Whirlpool"],
    "poly1305": ["Poly1305"], "siphash": [], "hmac": ["HMAC"], "cmac": ["CMAC"], "gcm": ["AES-GCM"], "ccm": ["AES-CCM"], "xts": ["AES-XTS"], "scrypt": ["scrypt"], "pwdbased": ["PBKDF2"], "hkdf": ["HKDF"], "rsa": ["RSA"], "dsa": ["DSA"],
    "dh": ["DH"], "eccrypto": ["ECDSA", "ECDH"], "xed25519": ["Ed25519", "X25519"], "ed25519": ["Ed25519"], "sosemanuk": [], "tiger": ["Tiger"], "kalyna": [], "lea": [], "simon": [], "speck": [], "threefish": [], "skipjack": [],
}
LIBTOMCRYPT = {
    "aes": ["AES"], "twofish": ["Twofish"], "blowfish": ["Blowfish"], "des": ["DES", "3DES"], "cast5": ["CAST5"], "rc2": ["RC2"], "camellia": ["Camellia"], "kseed": ["SEED"], "md2": ["MD2"], "md4": ["MD4"], "md5": ["MD5"], "sha1": ["SHA-1"],
    "sha2": ["SHA-224", "SHA-256", "SHA-384", "SHA-512"], "sha3": ["SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256"], "rmd160": ["RIPEMD-160"], "rmd128": ["RIPEMD-128"], "rmd256": ["RIPEMD-256"], "whirl": ["Whirlpool"],
    "tiger": ["Tiger"], "blake2b": ["BLAKE2b"], "blake2s": ["BLAKE2s"], "chacha": ["ChaCha20"], "chacha20poly1305": ["ChaCha20-Poly1305"], "salsa20": ["Salsa20"], "rc4": ["RC4"], "poly1305": ["Poly1305"], "hmac": ["HMAC"],
    "omac": ["CMAC"], "pmac": [], "gcm": ["AES-GCM"], "ccm": ["AES-CCM"], "ocb": ["AES-OCB"], "ocb3": ["AES-OCB"], "pkcs_5": ["PBKDF2"], "hkdf": ["HKDF"], "rsa": ["RSA"], "dsa": ["DSA"], "dh": ["DH"], "ecc": ["ECDSA", "ECDH"],
    "ed25519": ["Ed25519"], "x25519": ["X25519"], "sober128": [], "sosemanuk": [], "rc5": [], "rc6": [], "safer": [], "xtea": [], "noekeon": [], "skipjack": [], "anubis": [], "khazad": [], "multi2": [], "kasumi": [],
}
SODIUM = {
    "crypto_aead_chacha20poly1305": ["ChaCha20-Poly1305"], "crypto_aead_xchacha20poly1305": ["XChaCha20-Poly1305"], "crypto_aead_aes256gcm": ["AES-256-GCM"], "crypto_auth_hmacsha256": ["HMAC"], "crypto_auth_hmacsha512": ["HMAC"],
    "crypto_generichash_blake2b": ["BLAKE2b"], "crypto_hash_sha256": ["SHA-256"], "crypto_hash_sha512": ["SHA-512"], "crypto_kdf_blake2b": ["BLAKE2b"], "crypto_onetimeauth_poly1305": ["Poly1305"], "crypto_pwhash_argon2i": ["Argon2i"],
    "crypto_pwhash_argon2id": ["Argon2id"], "crypto_pwhash_scryptsalsa208sha256": ["scrypt"], "crypto_scalarmult_curve25519": ["X25519"], "crypto_scalarmult": ["X25519"], "crypto_secretbox_xsalsa20poly1305": ["XSalsa20-Poly1305"],
    "crypto_shorthash_siphash24": ["SipHash"], "crypto_sign_ed25519": ["Ed25519"], "crypto_stream_chacha20": ["ChaCha20"], "crypto_stream_salsa20": ["Salsa20"], "crypto_stream_xchacha20": ["XChaCha20"], "crypto_stream_xsalsa20": ["Salsa20"],
    "crypto_box_curve25519xsalsa20poly1305": ["X25519", "XSalsa20-Poly1305"], "crypto_core_hchacha20": ["ChaCha20"], "crypto_core_salsa20": ["Salsa20"], "crypto_secretstream_xchacha20poly1305": ["XChaCha20-Poly1305"],
    "crypto_secretbox_xchacha20poly1305": ["XChaCha20-Poly1305"], "crypto_kdf_hkdf_sha256": ["HKDF"], "crypto_kdf_hkdf_sha512": ["HKDF"], "crypto_core_ed25519": ["Ed25519"],
}
MONOCYPHER = {"crypto_aead": ["XChaCha20-Poly1305"], "crypto_blake2b": ["BLAKE2b"], "crypto_argon2": ["Argon2id", "Argon2i", "Argon2d"], "crypto_chacha20": ["ChaCha20", "XChaCha20"], "crypto_poly1305": ["Poly1305"], "crypto_eddsa": ["EdDSA"],
              "crypto_x25519": ["X25519"], "crypto_sha512": ["SHA-512"], "crypto_ed25519": ["Ed25519"], "crypto_hmac_sha512": ["HMAC"]}
NETTLE = {"arctwo": ["RC2"], "arctwo40": ["RC2"], "chacha_poly1305": ["ChaCha20-Poly1305"], "cmac_aes128": ["CMAC"], "cmac_aes256": ["CMAC"], "cmac_des3": ["CMAC"], "eax_aes128": [], "gosthash94": ["GOST-R-34.11-94"], "gosthash94cp": ["GOST-R-34.11-94"],
          "gcm_aes128": ["AES-128-GCM"], "gcm_aes192": ["AES-192-GCM"], "gcm_aes256": ["AES-256-GCM"], "gcm_camellia128": ["Camellia-128-GCM"], "gcm_camellia256": ["Camellia-256-GCM"], "gcm_sm4": ["SM4-GCM"]}
BEARSSL = {"bearssl_aead": ["ChaCha20-Poly1305", "AES-GCM", "AES-CCM"], "bearssl_block": ["AES", "DES", "3DES", "ChaCha20"], "bearssl_ec": ["ECDSA", "ECDH", "secp256r1", "secp384r1", "secp521r1", "Curve25519", "X25519"],
           "bearssl_hash": ["MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512"], "bearssl_hmac": ["HMAC"], "bearssl_kdf": ["HKDF"], "bearssl_rsa": ["RSA"], "bearssl_rand": ["HMAC-DRBG"], "bearssl_prf": ["TLS-PRF"]}
LIBGCRYPT_RE = [(re.compile(r"^(AES|CAMELLIA|ARIA|SERPENT|TWOFISH|SEED|SM4|BLOWFISH)(\d+)?$", re.I), None), (re.compile(r"^CMAC_(\w+)$"), "CMAC"), (re.compile(r"^GMAC_(\w+)$"), "GMAC"), (re.compile(r"^(?:HMAC_)?(BLAKE2[BS])_(\d+)$"), "BLAKE2"),
                (re.compile(r"^HMAC_(\w+)$"), "HMAC")]


def normalise(libdir, names):
    """names: raw self-listing items; returns a list of benchmark-vocabulary spellings"""
    out = []
    fam = libdir.rsplit("-", 1)[0]
    for n in names:
        if fam == "mbedtls":
            k = re.sub(r"^MBEDTLS_", "", n)
            out += MBEDTLS.get(k, [])
        elif fam == "botan":
            k = re.sub(r"^BOTAN_HAS_", "", n)
            out += BOTAN.get(k, [])
        elif fam == "cryptopp":
            out += CRYPTOPP.get(n.split("_")[0] if n.split("_")[0] in CRYPTOPP else n, [])
        elif fam == "libtomcrypt":
            stem = n.split("_")[0]
            out += LIBTOMCRYPT.get(n, LIBTOMCRYPT.get(stem, []))
        elif fam == "libsodium":
            out += SODIUM.get(n, [])
        elif fam == "monocypher":
            m = re.match(r"(crypto_[a-z0-9]+)", n)
            out += MONOCYPHER.get(m.group(1) if m else n, [])
        elif fam == "nettle":
            out += NETTLE.get(n, [n])
        elif fam == "bearssl":
            out += BEARSSL.get(n, [])
        elif fam == "libgcrypt":
            m = re.match(r"^(SERPENT|CAMELLIA|AES|ARIA)(\d+)$", n)
            if m:
                out.append(f"{m.group(1)}-{m.group(2)}" if m.group(1) in ("AES", "CAMELLIA", "ARIA") else m.group(1))
            elif n.startswith("CMAC_"):
                out.append("CMAC")
            elif n.startswith("GMAC_"):
                out.append("GMAC")
            elif n.startswith("HMAC_"):
                out += ["HMAC"] + ([n[5:].replace("_", "-")] if n[5:] else [])
            elif n.startswith(("BLAKE2B", "BLAKE2S")):
                out.append(n[:7].replace("BLAKE2B", "BLAKE2b").replace("BLAKE2S", "BLAKE2s"))
            elif n in ("RFC2268_128", "RFC2268_40"):
                out.append("RC2")
            elif n == "SALSA20R12":
                out.append("Salsa20")
            elif n.startswith("STRIBOG"):
                out.append("Streebog-" + n[7:])
            elif n.startswith("GOSTR3411"):
                out.append("GOST-R-34.11-94")
            elif n.startswith("GOST28147"):
                out.append("GOST28147-89")
            elif n == "ELG":
                out.append("ElGamal")
            else:
                out.append(n)
        elif fam == "liboqs":
            if n.startswith("Classic-McEliece"):
                out.append("Classic-McEliece")
            elif n.startswith("FrodoKEM") or n.startswith("eFrodoKEM"):
                out.append("FrodoKEM")
            elif n.startswith("BIKE"):
                out.append("BIKE")
            elif n.startswith("Falcon-padded"):
                out.append("Falcon-" + n.rsplit("-", 1)[1])
            elif n.startswith("sntrup"):
                out.append("NTRU")
            elif re.match(r"^SPHINCS\+-(SHA2|SHAKE)-(128|192|256)[sf]-simple$", n):
                m = re.match(r"^SPHINCS\+-(SHA2|SHAKE)-(\d+)([sf])-simple$", n)
                out.append(f"SLH-DSA-{m.group(1)}-{m.group(2)}{m.group(3)}")
            elif n.endswith("-ipd"):
                pass
            else:
                out.append(n)
        else:
            out.append(n)
    return out
