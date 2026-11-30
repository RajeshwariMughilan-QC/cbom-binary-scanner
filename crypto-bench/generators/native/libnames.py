"""Map a library's self-listing items (macros, object stems, function groups) to vocabulary names.

Unmapped items are not scored. Modes usable with several ciphers (GCM_C,
CCM_C) map to the AES instance, since AES is in every build.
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
    # added 2026-10-19
    "ECP_DP_SECP192K1_ENABLED": ["secp192k1"], "ECP_DP_SECP224K1_ENABLED": ["secp224k1"], "LMS_C": ["LMS"], "ECJPAKE_C": ["EC-JPAKE"],
    "AESNI_C": ["AES"], "AESCE_C": ["AES"], "PADLOCK_C": ["AES"],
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
    # added 2026-10-19; modes follow the AES convention of AEAD_GCM above
    "ML_KEM": ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"], "ML_DSA": ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"], "HSS_LMS": ["LMS"], "XMSS_RFC8391": ["XMSS"],
    "SLH_DSA_WITH_SHA2": ["SLH-DSA"], "SLH_DSA_WITH_SHAKE": ["SLH-DSA"], "ELGAMAL": ["ElGamal"], "KMAC": ["KMAC"], "AEAD_EAX": ["AES-EAX"], "NOEKEON": ["Noekeon"],
    "LION": ["Lion"], "ECGDSA": ["ECGDSA"], "ECKCDSA": ["ECKCDSA"], "GOST_34_10_2001": ["GOST-R-34.10-2001"], "GOST_34_10_2012": ["GOST-R-34.10-2012"],
    "CSHAKE_XOF": ["cSHAKE128", "cSHAKE256"], "SHAKE_XOF": ["SHAKE128", "SHAKE256"], "CURVE_25519": ["Curve25519", "X25519"], "DLIES": ["DLIES"], "ECIES": ["ECIES"],
    "EME_OAEP": ["RSA-OAEP"], "EME_PKCS1": ["RSA-PKCS1"], "EMSA_PKCS1": ["RSA-PKCS1"], "EMSA_PSSR": ["RSA-PSS"], "PBKDF_BCRYPT": ["bcrypt"], "PKCS5_PBES2": ["PBKDF2"],
    "MODE_CBC": ["AES-CBC"], "MODE_CFB": ["AES-CFB"], "MODE_XTS": ["AES-XTS"], "OFB": ["AES-OFB"], "CTR_BE": ["AES-CTR"], "RFC3394_KEYWRAP": ["AES-KW"],
    "SHACAL2": ["SHACAL-2"], "SKEIN_512": ["Skein-512"], "THREEFISH_512": ["Threefish"], "SRP6": ["SRP"], "SP800_56C": ["SSKDF"], "TLS_V12_PRF": ["TLS-PRF"],
    "PCURVES_BRAINPOOL256R1": ["brainpoolP256r1"], "PCURVES_BRAINPOOL384R1": ["brainpoolP384r1"], "PCURVES_BRAINPOOL512R1": ["brainpoolP512r1"],
    "PCURVES_FRP256V1": ["FRP256v1"], "PCURVES_SECP192R1": ["secp192r1"], "PCURVES_SECP224R1": ["secp224r1"], "PCURVES_SECP256K1": ["secp256k1"],
    "PCURVES_SECP256R1": ["secp256r1"], "PCURVES_SECP384R1": ["secp384r1"], "PCURVES_SECP521R1": ["secp521r1"], "PCURVES_SM2P256V1": ["SM2"],
    "AES_ARMV8": ["AES"], "AES_VPERM": ["AES"], "CHACHA_SIMD32": ["ChaCha20"], "NOEKEON_SIMD": ["Noekeon"], "SERPENT_SIMD": ["Serpent"], "SHA1_ARMV8": ["SHA-1"],
    "SHA2_32_ARMV8": ["SHA-224", "SHA-256"], "SHA2_64_ARMV8": ["SHA-384", "SHA-512"], "SHACAL2_ARMV8": ["SHACAL-2"], "SHACAL2_SIMD": ["SHACAL-2"], "SM4_ARMV8": ["SM4"],
    "BLAKE2BMAC": ["BLAKE2b"], "CHACHA_RNG": ["ChaCha20"],
}
CRYPTOPP = {
    "rijndael": ["AES"], "3way": [], "aria": ["ARIA"], "blake2": ["BLAKE2b", "BLAKE2s"], "blowfish": ["Blowfish"], "camellia": ["Camellia"], "cast": ["CAST5"], "chacha": ["ChaCha20"], "salsa": ["Salsa20"], "des": ["DES", "3DES"],
    "idea": ["IDEA"], "rc2": ["RC2"], "arc4": ["RC4"], "seed": ["SEED"], "sm4": ["SM4"], "sm3": ["SM3"], "serpent": ["Serpent"], "twofish": ["Twofish"], "gost": ["GOST28147-89"], "md2": ["MD2"], "md4": ["MD4"], "md5": ["MD5"],
    "sha": ["SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512"], "sha3": ["SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256"], "keccak": ["Keccak"], "ripemd": ["RIPEMD-160"], "whirlpool": ["Whirlpool"],
    "poly1305": ["Poly1305"], "siphash": [], "hmac": ["HMAC"], "cmac": ["CMAC"], "gcm": ["AES-GCM"], "ccm": ["AES-CCM"], "xts": ["AES-XTS"], "scrypt": ["scrypt"], "pwdbased": ["PBKDF2"], "hkdf": ["HKDF"], "rsa": ["RSA"], "dsa": ["DSA"],
    "dh": ["DH"], "eccrypto": ["ECDSA", "ECDH"], "xed25519": ["Ed25519", "X25519"], "ed25519": ["Ed25519"], "sosemanuk": ["Sosemanuk"], "tiger": ["Tiger"], "kalyna": ["Kalyna"], "lea": ["LEA"],
    "simon": ["SIMON"], "speck": ["SPECK"], "threefish": ["Threefish"], "skipjack": ["Skipjack"],
    # object files whose algorithm the vocabulary gained on 2026-10-19; tables/helpers name the algorithm they serve
    "mars": ["MARS"], "marss": ["MARS"], "wake": ["WAKE"], "vmac": ["VMAC"], "square": ["Square"], "squaretb": ["Square"], "shark": ["SHARK"], "sharkbox": ["SHARK"],
    "siphash": ["SipHash"], "chachapoly": ["ChaCha20-Poly1305"], "elgamal": ["ElGamal"], "hc128": ["HC-128"], "hc256": ["HC-256"], "rc5": ["RC5"], "rc6": ["RC6"],
    "safer": ["SAFER"], "shacal2": ["SHACAL-2"], "shake": ["SHAKE128", "SHAKE256"], "tea": ["TEA", "XTEA"], "rabbit": ["Rabbit"], "seal": ["SEAL"], "panama": ["Panama"],
    "cham": ["CHAM"], "hight": ["HIGHT"], "simeck": ["SIMECK"], "lsh256": ["LSH-256"], "lsh512": ["LSH-512"], "luc": ["LUC"], "esign": ["ESIGN"], "rabin": ["Rabin"],
    "rw": ["Rabin-Williams"], "xtr": ["XTR"], "xtrcrypt": ["XTR"], "mqv": ["MQV"], "blumshub": ["Blum-Blum-Shub"], "ttmac": ["TTMAC"], "eax": ["AES-EAX"], "dh2": ["DH"],
    "whrlpool": ["Whirlpool"], "tigertab": ["Tiger"], "dessp": ["DES"], "bfinit": ["Blowfish"], "rdtables": ["AES"], "kalynatab": ["Kalyna"], "ariatab": ["ARIA"],
    "casts": ["CAST5"], "donna": ["X25519", "Ed25519"], "tweetnacl": ["X25519", "Ed25519", "XSalsa20-Poly1305"], "osrng": ["OS-RNG"],
}
LIBTOMCRYPT = {
    "aes": ["AES"], "twofish": ["Twofish"], "blowfish": ["Blowfish"], "des": ["DES", "3DES"], "cast5": ["CAST5"], "rc2": ["RC2"], "camellia": ["Camellia"], "kseed": ["SEED"], "md2": ["MD2"], "md4": ["MD4"], "md5": ["MD5"], "sha1": ["SHA-1"],
    "sha2": ["SHA-224", "SHA-256", "SHA-384", "SHA-512"], "sha3": ["SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256"], "rmd160": ["RIPEMD-160"], "rmd128": ["RIPEMD-128"], "rmd256": ["RIPEMD-256"], "whirl": ["Whirlpool"],
    "tiger": ["Tiger"], "blake2b": ["BLAKE2b"], "blake2s": ["BLAKE2s"], "chacha": ["ChaCha20"], "chacha20poly1305": ["ChaCha20-Poly1305"], "salsa20": ["Salsa20"], "rc4": ["RC4"], "poly1305": ["Poly1305"], "hmac": ["HMAC"],
    "omac": ["CMAC"], "pmac": [], "gcm": ["AES-GCM"], "ccm": ["AES-CCM"], "ocb": ["AES-OCB"], "ocb3": ["AES-OCB"], "pkcs_5": ["PBKDF2"], "hkdf": ["HKDF"], "rsa": ["RSA"], "dsa": ["DSA"], "dh": ["DH"], "ecc": ["ECDSA", "ECDH"],
    "ed25519": ["Ed25519"], "x25519": ["X25519"], "sober128": ["SOBER-128"], "sosemanuk": ["Sosemanuk"], "rc5": ["RC5"], "rc6": ["RC6"], "safer": ["SAFER"], "saferp": ["SAFER"],
    "xtea": ["XTEA"], "noekeon": ["Noekeon"], "skipjack": ["Skipjack"], "anubis": ["Anubis"], "khazad": ["Khazad"], "multi2": ["MULTI2"], "kasumi": ["KASUMI"],
    # added 2026-10-19: per-size SHA-2 objects and primitives the old table dropped
    "sha224": ["SHA-224"], "sha256": ["SHA-256"], "sha384": ["SHA-384"], "sha512": ["SHA-512"], "sha512_224": ["SHA-512/224"], "sha512_256": ["SHA-512/256"],
    "rmd320": ["RIPEMD-320"], "pmac": ["PMAC"], "pelican": ["Pelican-MAC"], "xcbc": ["XCBC-MAC"], "f9": ["KASUMI-f9"], "eax": ["AES-EAX"], "xts": ["AES-XTS"],
    "fortuna": ["Fortuna"], "yarrow": ["Yarrow"], "chacha20": ["ChaCha20"],
}
SODIUM = {
    "crypto_aead_chacha20poly1305": ["ChaCha20-Poly1305"], "crypto_aead_xchacha20poly1305": ["XChaCha20-Poly1305"], "crypto_aead_aes256gcm": ["AES-256-GCM"], "crypto_auth_hmacsha256": ["HMAC"], "crypto_auth_hmacsha512": ["HMAC"],
    "crypto_generichash_blake2b": ["BLAKE2b"], "crypto_hash_sha256": ["SHA-256"], "crypto_hash_sha512": ["SHA-512"], "crypto_kdf_blake2b": ["BLAKE2b"], "crypto_onetimeauth_poly1305": ["Poly1305"], "crypto_pwhash_argon2i": ["Argon2i"],
    "crypto_pwhash_argon2id": ["Argon2id"], "crypto_pwhash_scryptsalsa208sha256": ["scrypt"], "crypto_scalarmult_curve25519": ["X25519"], "crypto_scalarmult": ["X25519"], "crypto_secretbox_xsalsa20poly1305": ["XSalsa20-Poly1305"],
    "crypto_shorthash_siphash24": ["SipHash"], "crypto_sign_ed25519": ["Ed25519"], "crypto_stream_chacha20": ["ChaCha20"], "crypto_stream_salsa20": ["Salsa20"], "crypto_stream_xchacha20": ["XChaCha20"], "crypto_stream_xsalsa20": ["Salsa20"],
    "crypto_box_curve25519xsalsa20poly1305": ["X25519", "XSalsa20-Poly1305"], "crypto_core_hchacha20": ["ChaCha20"], "crypto_core_salsa20": ["Salsa20"], "crypto_secretstream_xchacha20poly1305": ["XChaCha20-Poly1305"],
    "crypto_secretbox_xchacha20poly1305": ["XChaCha20-Poly1305"], "crypto_kdf_hkdf_sha256": ["HKDF"], "crypto_kdf_hkdf_sha512": ["HKDF"], "crypto_core_ed25519": ["Ed25519"],
    # added 2026-10-19; generic APIs name their documented default primitive
    "crypto_aead_aegis128l": ["AEGIS-128L"], "crypto_aead_aegis256": ["AEGIS-256"], "crypto_auth_hmacsha512256": ["HMAC"], "crypto_auth": ["HMAC"],
    "crypto_box": ["X25519", "XSalsa20-Poly1305"], "crypto_box_curve25519xchacha20poly1305": ["X25519", "XChaCha20-Poly1305"], "crypto_core_hsalsa20": ["Salsa20"],
    "crypto_core_ristretto255": ["Ristretto255"], "crypto_scalarmult_ristretto255": ["Ristretto255"], "crypto_core_salsa2012": ["Salsa20"], "crypto_core_salsa208": ["Salsa20"],
    "crypto_stream_salsa2012": ["Salsa20"], "crypto_stream_salsa208": ["Salsa20"], "crypto_generichash": ["BLAKE2b"], "crypto_hash": ["SHA-512"], "crypto_kdf": ["BLAKE2b"],
    "crypto_kx": ["X25519", "BLAKE2b"], "crypto_onetimeauth": ["Poly1305"], "crypto_pwhash": ["Argon2id"], "crypto_scalarmult_ed25519": ["Ed25519"],
    "crypto_secretbox": ["XSalsa20-Poly1305"], "crypto_shorthash": ["SipHash"], "crypto_sign": ["Ed25519"], "crypto_sign_edwards25519sha512batch": ["Ed25519"],
    "crypto_stream": ["Salsa20"], "crypto_verify_16": [], "crypto_verify_32": [], "crypto_verify_64": [],
}
MONOCYPHER = {"crypto_aead": ["XChaCha20-Poly1305"], "crypto_blake2b": ["BLAKE2b"], "crypto_argon2": ["Argon2id", "Argon2i", "Argon2d"], "crypto_chacha20": ["ChaCha20", "XChaCha20"], "crypto_poly1305": ["Poly1305"], "crypto_eddsa": ["EdDSA"],
              "crypto_x25519": ["X25519"], "crypto_sha512": ["SHA-512"], "crypto_ed25519": ["Ed25519"], "crypto_hmac_sha512": ["HMAC"],
              "crypto_lock": ["XChaCha20-Poly1305"], "crypto_elligator": [], "crypto_verify16": [], "crypto_verify32": [], "crypto_verify64": [], "crypto_wipe": []}
NETTLE = {"arctwo": ["RC2"], "arctwo40": ["RC2"], "chacha_poly1305": ["ChaCha20-Poly1305"], "cmac_aes128": ["CMAC"], "cmac_aes256": ["CMAC"], "cmac_des3": ["CMAC"], "eax_aes128": ["AES-EAX"], "gosthash94": ["GOST-R-34.11-94"], "gosthash94cp": ["GOST-R-34.11-94"],
          "gcm_aes128": ["AES-128-GCM"], "gcm_aes192": ["AES-192-GCM"], "gcm_aes256": ["AES-256-GCM"], "gcm_camellia128": ["Camellia-128-GCM"], "gcm_camellia256": ["Camellia-256-GCM"], "gcm_sm4": ["SM4-GCM"]}
BEARSSL = {"bearssl_aead": ["ChaCha20-Poly1305", "AES-GCM", "AES-CCM"], "bearssl_block": ["AES", "DES", "3DES", "ChaCha20"], "bearssl_ec": ["ECDSA", "ECDH", "secp256r1", "secp384r1", "secp521r1", "Curve25519", "X25519"],
           "bearssl_hash": ["MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512"], "bearssl_hmac": ["HMAC"], "bearssl_kdf": ["HKDF"], "bearssl_rsa": ["RSA"], "bearssl_rand": ["HMAC-DRBG"], "bearssl_prf": ["TLS-PRF"]}
LIBGCRYPT_RE = [(re.compile(r"^(AES|CAMELLIA|ARIA|SERPENT|TWOFISH|SEED|SM4|BLOWFISH)(\d+)?$", re.I), None), (re.compile(r"^CMAC_(\w+)$"), "CMAC"), (re.compile(r"^GMAC_(\w+)$"), "GMAC"), (re.compile(r"^(?:HMAC_)?(BLAKE2[BS])_(\d+)$"), "BLAKE2"),
                (re.compile(r"^HMAC_(\w+)$"), "HMAC")]


def _lookup(table, key, raw):
    """Vocabulary names for one listed item.

    Unknown items return `unlisted:<raw>`; `programs.names_to_canon` records
    them in ground_truth/unmapped_library_names.json. An explicit `[]` means
    "deliberately no algorithm"."""
    return table[key] if key in table else [f"unlisted:{raw}"]


def normalise(libdir, names):
    """names: raw self-listing items; returns a list of benchmark-vocabulary spellings"""
    out = []
    fam = libdir.rsplit("-", 1)[0]
    for n in names:
        if fam == "mbedtls":
            k = re.sub(r"^MBEDTLS_", "", n)
            out += _lookup(MBEDTLS, k, n)
        elif fam == "botan":
            k = re.sub(r"^BOTAN_HAS_", "", n)
            out += _lookup(BOTAN, k, n)
        elif fam == "cryptopp":
            out += _lookup(CRYPTOPP, n.split("_")[0] if n.split("_")[0] in CRYPTOPP else n, n)
        elif fam == "libtomcrypt":
            stem = n.split("_")[0]
            out += _lookup(LIBTOMCRYPT, n if n in LIBTOMCRYPT else stem, n)
        elif fam == "libsodium":
            out += _lookup(SODIUM, n, n)
        elif fam == "monocypher":
            m = re.match(r"(crypto_[a-z0-9]+)", n)
            out += _lookup(MONOCYPHER, m.group(1) if m else n, n)
        elif fam == "nettle":
            out += NETTLE.get(n, [n])
        elif fam == "bearssl":
            out += _lookup(BEARSSL, n, n)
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
