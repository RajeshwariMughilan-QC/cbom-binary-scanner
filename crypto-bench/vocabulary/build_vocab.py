"""Generates algorithms.yaml (the canonical vocabulary, spec section 6) from compact tables.

Run:  python vocabulary/build_vocab.py
Record fields: id, family, algorithm (level-2 identity), primitive, params (level-3 attributes), aliases.
Names are spelled by people, not copied from any detection tool's rule set (spec rule 6).
"""
import sys
from pathlib import Path
import yaml

R = {}
V2 = True   # the listing additions below are part of the one answer key (DECISIONS D17)


def rec(id, family, primitive, aliases=(), algorithm=None, kind="crypto", **params):
    assert id not in R, id
    R[id] = dict(id=id, family=family, algorithm=algorithm or id, primitive=primitive, kind=kind,
                 params=params, aliases=list(aliases))


MODES = ["ECB", "CBC", "CFB", "OFB", "CTR", "GCM", "CCM", "XTS", "OCB", "SIV", "KW", "GCM-SIV"]


def laddered(fam, sizes, modes):
    rec(fam, fam, "block-cipher", [])
    for m in modes:
        rec(f"{fam}-{m}", fam, "block-cipher", [], algorithm=fam, mode=m)
    for b in sizes:
        rec(f"{fam}-{b}", fam, "block-cipher", [], key_bits=b)
        for m in modes:
            rec(f"{fam}-{b}-{m}", fam, "block-cipher", [], algorithm=f"{fam}-{b}", key_bits=b, mode=m)


laddered("AES", [128, 192, 256], MODES)
R["AES"]["aliases"] += ["Rijndael", "rijndael-128", "BCRYPT_AES_ALGORITHM", "AES-Rijndael", "AESManaged", "AesCryptoServiceProvider"]
R["AES-128"]["aliases"] += ["CALG_AES_128"]
R["AES-192"]["aliases"] += ["CALG_AES_192"]
R["AES-256"]["aliases"] += ["CALG_AES_256"]
laddered("Camellia", [128, 192, 256], ["ECB", "CBC", "CFB", "OFB", "CTR", "GCM"])
laddered("ARIA", [128, 192, 256], ["ECB", "CBC", "CFB", "OFB", "CTR", "GCM", "CCM"])
SIMPLE_BLOCK = [
    ("DES", ["BCRYPT_DES_ALGORITHM", "CALG_DES", "DESCryptoServiceProvider"]),
    ("3DES", ["TDEA", "TripleDES", "Triple-DES", "DESede", "DES-EDE3", "DES-EDE3-CBC", "DES3", "CALG_3DES", "BCRYPT_3DES_ALGORITHM", "TripleDESCryptoServiceProvider", "DES-EDE"]),
    ("Blowfish", ["BF", "BF-CBC", "BF-ECB"]),
    ("Twofish", []),
    ("Serpent", []),
    ("SEED", []),
    ("SM4", []),
    ("CAST5", ["CAST", "CAST-128", "CAST128", "CAST-cbc"]),
    ("IDEA", []),
    ("RC2", ["RC2-40", "RC2-64", "CALG_RC2", "BCRYPT_RC2_ALGORITHM", "RC2CryptoServiceProvider"]),
    ("GOST28147-89", ["GOST89", "GOST-28147-89", "gost28147", "GOST 28147"]),
    ("Kuznyechik", ["Grasshopper", "GOST-R-34.12-2015", "kuznechik"]),
]
for fam, al in SIMPLE_BLOCK:
    rec(fam, fam, "block-cipher", al)
    for m in ["ECB", "CBC", "CFB", "OFB", "CTR"]:
        rec(f"{fam}-{m}", fam, "block-cipher", [], algorithm=fam, mode=m)
# ---- stream ciphers / AEAD ----
rec("RC4", "RC4", "stream-cipher", ["ARC4", "ARCFOUR", "RC4-40", "CALG_RC4", "BCRYPT_RC4_ALGORITHM", "RC4-HMAC"])
rec("ChaCha20", "ChaCha", "stream-cipher", ["ChaCha", "chacha20-ietf", "chacha-20"])
rec("XChaCha20", "ChaCha", "stream-cipher", ["xchacha", "xchacha-20"])
rec("Salsa20", "Salsa", "stream-cipher", ["salsa", "salsa-20", "XSalsa20", "salsa20-12", "HSalsa20"])
rec("Poly1305", "Poly1305", "mac", ["poly-1305"])
rec("ChaCha20-Poly1305", "ChaCha", "ae", ["chacha20poly1305", "ChaCha20-Poly1305-IETF", "ChaCha-Poly", "AEAD-ChaCha20-Poly1305", "CHACHA20_POLY1305"])
rec("XChaCha20-Poly1305", "ChaCha", "ae", ["xchacha20poly1305", "XChaCha20-Poly1305-IETF"])
rec("XSalsa20-Poly1305", "Salsa", "ae", ["secretbox", "crypto_secretbox_xsalsa20poly1305"])
# ---- hashes ----
HASHES = {
    "MD2": ("MD2", []), "MD4": ("MD4", []),
    "MD5": ("MD5", ["MD5CryptoServiceProvider", "CALG_MD5", "BCRYPT_MD5_ALGORITHM", "MD5-Digest"]),
    "SHA-1": ("SHA-1", ["SHA", "SHA1", "CALG_SHA1", "CALG_SHA", "BCRYPT_SHA1_ALGORITHM", "SHA1CryptoServiceProvider", "SHA1Managed"]),
    "SHA-224": ("SHA-2", []),
    "SHA-256": ("SHA-2", ["CALG_SHA_256", "BCRYPT_SHA256_ALGORITHM", "SHA256Managed", "SHA256CryptoServiceProvider"]),
    "SHA-384": ("SHA-2", ["CALG_SHA_384", "BCRYPT_SHA384_ALGORITHM"]),
    "SHA-512": ("SHA-2", ["CALG_SHA_512", "BCRYPT_SHA512_ALGORITHM", "SHA512Managed"]),
    "SHA-512/224": ("SHA-2", ["SHA512-224"]), "SHA-512/256": ("SHA-2", ["SHA512-256"]),
    "SHA3-224": ("SHA-3", []), "SHA3-256": ("SHA-3", []), "SHA3-384": ("SHA-3", []), "SHA3-512": ("SHA-3", []),
    "SHAKE128": ("SHA-3", ["SHAKE-128"]), "SHAKE256": ("SHA-3", ["SHAKE-256"]),
    "cSHAKE128": ("SHA-3", []), "cSHAKE256": ("SHA-3", []),
    "Keccak-256": ("SHA-3", ["keccak256"]), "Keccak": ("SHA-3", ["keccak-f1600", "Keccak-f"]),
    "BLAKE2b": ("BLAKE2", ["blake2b-512", "blake2b512"]), "BLAKE2s": ("BLAKE2", ["blake2s-256", "blake2s256"]),
    "BLAKE3": ("BLAKE3", []),
    "RIPEMD-160": ("RIPEMD", ["RIPEMD160", "RMD160"]), "RIPEMD-128": ("RIPEMD", ["RIPEMD128"]), "RIPEMD-256": ("RIPEMD", []),
    "Whirlpool": ("Whirlpool", ["WHIRLPOOL-512"]),
    "SM3": ("SM3", []),
    "Streebog-256": ("Streebog", ["GOST-R-34.11-2012-256", "md_gost12_256"]),
    "Streebog-512": ("Streebog", ["GOST-R-34.11-2012-512", "md_gost12_512"]),
    "GOST-R-34.11-94": ("GOST R 34.11-94", ["GOST94", "gostr3411-94", "md_gost94"]),
    "Tiger": ("Tiger", []), "SHA-0": ("SHA-0", []),
}
for h, (fam, al) in HASHES.items():
    rec(h, fam, "hash", al)
for fam, al in [("SHA-2", ["SHA2"]), ("SHA-3", ["SHA3"]), ("BLAKE2", []), ("RIPEMD", []), ("Streebog", ["GOST-R-34.11-2012"])]:
    rec(fam, fam, "hash", al)
# ---- MACs ----
rec("HMAC", "HMAC", "mac", ["HMAC-Hash"])
for h in ["MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA-512/256", "SHA3-256", "SHA3-512", "RIPEMD-160",
          "BLAKE2b", "BLAKE2s", "Whirlpool", "SM3", "Streebog-256", "Streebog-512", "MD4", "SHA3-224", "SHA3-384"]:
    rec(f"HMAC-{h}", "HMAC", "mac", [], algorithm="HMAC", hash=h)
rec("CMAC", "CMAC", "mac", ["AES-CMAC", "OMAC1", "CMAC-AES", "OMAC"])
rec("GMAC", "GMAC", "mac", ["AES-GMAC"])
rec("SipHash", "SipHash", "mac", ["SipHash-2-4", "SipHash24", "siphash-1-3", "SipHash-4-8"])
rec("KMAC", "KMAC", "mac", ["KMAC128", "KMAC256"])
# ---- KDFs / password hashing ----
rec("PBKDF2", "PBKDF2", "kdf", ["PBKDF2WithHmac", "PKCS5-PBKDF2", "pbkdf2_hmac", "PBKDF2-HMAC", "PKCS5_PBKDF2_HMAC", "PBES2", "Rfc2898DeriveBytes"])
for h in ["SHA-1", "SHA-256", "SHA-384", "SHA-512"]:
    rec(f"PBKDF2-HMAC-{h}", "PBKDF2", "kdf", [f"PBKDF2WithHmac{h.replace('-', '')}"], algorithm="PBKDF2", hash=h)
rec("PBKDF1", "PBKDF1", "kdf", ["PKCS5-PBKDF1", "PBEWithMD5AndDES"])
rec("HKDF", "HKDF", "kdf", ["HKDF-Extract", "HKDF-Expand", "hkdf-hmac"])
for h in ["SHA-256", "SHA-384", "SHA-512", "SHA-1"]:
    rec(f"HKDF-{h}", "HKDF", "kdf", [], algorithm="HKDF", hash=h)
rec("scrypt", "scrypt", "kdf", ["scrypt-kdf", "EVP_PBE_scrypt", "crypto_pwhash_scryptsalsa208sha256"])
rec("Argon2", "Argon2", "kdf", ["argon2-kdf"])
rec("Argon2i", "Argon2", "kdf", [])
rec("Argon2d", "Argon2", "kdf", [])
rec("Argon2id", "Argon2", "kdf", ["crypto_pwhash_argon2id"])
rec("bcrypt", "bcrypt", "kdf", ["bcrypt-pbkdf", "blowfish-crypt", "crypt-blowfish"])
rec("KBKDF", "KBKDF", "kdf", ["SP800-108", "SP-800-108", "KBKDF-HMAC", "KBKDF-CMAC", "NIST-SP800-108"])
rec("SSKDF", "SSKDF", "kdf", ["SP800-56C", "SSKDF-HASH"])
rec("X9.63-KDF", "X9.63-KDF", "kdf", ["ANSI-X9.63-KDF", "X963KDF"])
rec("TLS-PRF", "TLS-PRF", "kdf", ["TLS1-PRF", "tls12-prf", "TLS-1.2-PRF"])
rec("md5-crypt", "crypt", "kdf", ["MD5-crypt"])
rec("sha512-crypt", "crypt", "kdf", ["SHA512-crypt"])
rec("sha256-crypt", "crypt", "kdf", ["SHA256-crypt"])
# ---- public key ----
rec("RSA", "RSA", "pke", ["RSA-Encryption", "rsaEncryption", "RSAES", "BCRYPT_RSA_ALGORITHM", "RSACryptoServiceProvider", "CALG_RSA_KEYX", "CALG_RSA_SIGN", "RSASSA", "RSA-signature", "RSA-Public-Key"])
for b in [512, 1024, 1536, 2048, 3072, 4096, 7680, 8192, 15360]:
    rec(f"RSA-{b}", "RSA", "pke", [], algorithm="RSA", key_bits=b)
for pad, al in [
    ("PKCS1", ["PKCS1v15", "PKCS1-v1.5", "PKCS1Padding", "PKCS#1", "PKCS1-v1_5", "RSA-PKCS1-v1_5", "RSAES-PKCS1-v1_5", "RSASSA-PKCS1-v1_5"]),
    ("OAEP", ["RSA-OAEP", "RSAES-OAEP", "OAEPPadding", "OAEP-MGF1", "OAEPWithSHA-256AndMGF1Padding", "OAEPWithSHA-1AndMGF1Padding", "RSA_PKCS1_OAEP_PADDING"]),
    ("PSS", ["RSA-PSS", "RSASSA-PSS", "PSS-MGF1", "RSA_PKCS1_PSS_PADDING"]),
    ("NONE", ["RSA-raw", "RSA_NO_PADDING"]),
]:
    rec(f"RSA-{pad}", "RSA", "pke", al, algorithm="RSA", padding=pad)
    for b in [1024, 2048, 3072, 4096]:
        rec(f"RSA-{b}-{pad}", "RSA", "pke", [], algorithm="RSA", key_bits=b, padding=pad)
rec("DSA", "DSA", "signature", ["DSS", "BCRYPT_DSA_ALGORITHM", "DSACryptoServiceProvider", "CALG_DSS_SIGN", "id-dsa", "dsaEncryption"])
for b in [512, 1024, 2048, 3072]:
    rec(f"DSA-{b}", "DSA", "signature", [], algorithm="DSA", key_bits=b)
rec("DH", "DH", "key-agree", ["Diffie-Hellman", "DiffieHellman", "DHE", "FFDH", "BCRYPT_DH_ALGORITHM", "dhKeyAgreement", "MODP", "DHparams", "DH-params", "FFDHE"])
for b in [768, 1024, 1536, 2048, 3072, 4096, 6144, 8192]:
    rec(f"DH-{b}", "DH", "key-agree", [], algorithm="DH", key_bits=b)
for n in (2048, 3072, 4096, 6144, 8192):
    rec(f"DH-ffdhe{n}", "DH", "key-agree", [f"RFC7919-{n}", f"ffdhe{n}-group"], algorithm="DH", key_bits=n, group=f"ffdhe{n}")
for n in (768, 1024, 1536, 2048, 3072, 4096, 6144, 8192):
    rec(f"DH-modp{n}", "DH", "key-agree", [f"MODP-{n}", f"RFC3526-{n}", f"oakley-group-{n}"], algorithm="DH", key_bits=n, group=f"modp{n}")
rec("ElGamal", "ElGamal", "pke", ["El-Gamal"])
# ---- elliptic curves / EC schemes ----
CURVES = {
    "secp192r1": ["P-192", "prime192v1", "NIST-P-192"], "secp224r1": ["P-224", "NIST-P-224"],
    "secp256r1": ["P-256", "prime256v1", "NIST-P-256", "P256", "nistp256"],
    "secp384r1": ["P-384", "NIST-P-384", "P384", "nistp384"], "secp521r1": ["P-521", "NIST-P-521", "P521", "nistp521"],
    "secp256k1": ["K-256", "bitcoin-curve"],
    "brainpoolP256r1": ["brainpool-256", "bp256r1"], "brainpoolP384r1": ["brainpool-384", "bp384r1"], "brainpoolP512r1": ["brainpool-512", "bp512r1"],
    "Curve25519": ["curve-25519"], "Curve448": ["curve-448", "Goldilocks"],
    "SM2-curve": ["sm2p256v1", "SM2-P-256", "curveSM2"],
}
for c, al in CURVES.items():
    rec(c, "EC-curve", "curve", al)
EC_ALIASES = {
    "ECDSA": ["ES256", "ES384", "ES512", "BCRYPT_ECDSA_ALGORITHM", "ecdsa-with-SHA256", "ecPublicKey", "id-ecPublicKey", "EC", "ECDSAwithSHA256"],
    "ECDH": ["BCRYPT_ECDH_ALGORITHM", "ECDHE", "ECDH-ES"], "ECIES": [],
}
for ec, al in EC_ALIASES.items():
    rec(ec, ec, "signature" if ec == "ECDSA" else "key-agree", al)
    for c in ["secp256r1", "secp384r1", "secp521r1", "secp256k1", "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1", "secp224r1"]:
        rec(f"{ec}-{c}", ec, R[ec]["primitive"], [f"{ec}-{a}" for a in CURVES[c][:3]], algorithm=ec, curve=c)
rec("Ed25519", "EdDSA", "signature", ["EdDSA-25519", "ed25519-sha512", "crypto_sign_ed25519", "ssh-ed25519", "Ed25519ph", "Ed25519ctx"])
rec("Ed448", "EdDSA", "signature", ["EdDSA-448", "Ed448ph"])
rec("EdDSA", "EdDSA", "signature", ["Edwards-curve-DSA"])
rec("X25519", "XDH", "key-agree", ["curve25519-donna", "crypto_scalarmult_curve25519", "curve25519-sha256", "ECDH-X25519", "scalarmult25519"])
rec("X448", "XDH", "key-agree", ["ECDH-X448"])
rec("XDH", "XDH", "key-agree", [])
rec("SM2", "SM2", "signature", ["SM2-DSA", "SM2-PKE", "sm2-signature", "SM2-encryption"])
rec("ECC", "ECC", "pke", ["elliptic-curve", "Elliptic-Curve-Cryptography"])
# ---- post quantum ----
for n in (512, 768, 1024):
    rec(f"ML-KEM-{n}", "ML-KEM", "kem", [f"MLKEM{n}", f"ML-KEM{n}", f"FIPS203-{n}"])
    rec(f"Kyber-{n}", "ML-KEM", "kem", [f"Kyber{n}", f"CRYSTALS-Kyber-{n}", f"kyber-{n}-r3"])
rec("ML-KEM", "ML-KEM", "kem", ["MLKEM", "Kyber", "CRYSTALS-Kyber", "FIPS-203"])
for n in (44, 65, 87):
    rec(f"ML-DSA-{n}", "ML-DSA", "signature", [f"MLDSA{n}", f"ML-DSA{n}", f"FIPS204-{n}"])
for d in (2, 3, 5):
    rec(f"Dilithium{d}", "ML-DSA", "signature", [f"Dilithium-{d}", f"CRYSTALS-Dilithium{d}", f"Dilithium{d}-AES"])
rec("ML-DSA", "ML-DSA", "signature", ["MLDSA", "Dilithium", "CRYSTALS-Dilithium", "FIPS-204"])
rec("SLH-DSA", "SLH-DSA", "signature", ["SPHINCS+", "SPHINCSPlus", "SPHINCS", "FIPS-205", "SLHDSA"])
for h in ("SHA2", "SHAKE"):
    for n in (128, 192, 256):
        for v in ("s", "f"):
            rec(f"SLH-DSA-{h}-{n}{v}", "SLH-DSA", "signature", [f"SPHINCS+-{h}-{n}{v}-simple", f"SPHINCS+-{h}-{n}{v}"])
rec("Falcon", "Falcon", "signature", ["FN-DSA", "FN-DSA-Falcon"])
rec("Falcon-512", "Falcon", "signature", ["Falcon512", "FN-DSA-512"])
rec("Falcon-1024", "Falcon", "signature", ["Falcon1024", "FN-DSA-1024"])
rec("X25519MLKEM768", "ML-KEM", "kem", ["X25519Kyber768Draft00", "X25519-MLKEM768", "X25519Kyber768"])
rec("SecP256r1MLKEM768", "ML-KEM", "kem", ["p256_mlkem768"])
rec("FrodoKEM", "FrodoKEM", "kem", ["FrodoKEM-640-AES", "FrodoKEM-640-SHAKE", "FrodoKEM-976-AES", "FrodoKEM-1344-AES", "eFrodoKEM"])
rec("HQC", "HQC", "kem", ["HQC-128", "HQC-192", "HQC-256"])
rec("Classic-McEliece", "Classic-McEliece", "kem", ["McEliece", "mceliece348864", "mceliece6688128", "ClassicMcEliece"])
rec("XMSS", "XMSS", "signature", ["XMSS-SHA2_10_256", "XMSSMT"])
rec("LMS", "LMS", "signature", ["HSS-LMS", "LMS-SHA256", "HSS"])
rec("NTRU", "NTRU", "kem", ["NTRU-HPS", "sntrup761", "ntruprime", "NTRU-Prime", "Streamlined-NTRU-Prime"])
rec("BIKE", "BIKE", "kem", ["BIKE-L1"])
rec("SABER", "SABER", "kem", ["LightSaber", "FireSaber"])
# ---- RNG ----
rec("CTR-DRBG", "DRBG", "drbg", ["CTR_DRBG", "ctr_drbg_seed"])
rec("HMAC-DRBG", "DRBG", "drbg", ["HMAC_DRBG", "hmac_drbg_seed"])
rec("Hash-DRBG", "DRBG", "drbg", ["HASH_DRBG"])
rec("DRBG", "DRBG", "drbg", ["SP800-90A", "NIST-DRBG"])
rec("OS-RNG", "RNG", "rng", ["getrandom", "getentropy", "BCryptGenRandom", "/dev/urandom", "urandom", "arc4random", "arc4random_buf", "CryptGenRandom", "RtlGenRandom", "SecRandomCopyBytes", "RAND_bytes", "RAND_priv_bytes", "randombytes", "randombytes_buf", "csprng", "CSPRNG", "RNGCryptoServiceProvider", "RandomNumberGenerator", "crypto/rand", "crypto.randomBytes"])
rec("SecureRandom", "RNG", "rng", ["java.security.SecureRandom", "NativePRNG", "NativePRNGBlocking", "NativePRNGNonBlocking"])
rec("SHA1PRNG", "RNG", "rng", ["SHA-1-PRNG"])
rec("Fortuna", "RNG", "rng", [])
rec("Yarrow", "RNG", "rng", [])
rec("Mersenne-Twister", "RNG-weak", "rng", ["MT19937"], kind="noncrypto")
# ---- protocols ----
for p, al in [("SSLv2", []), ("SSLv3", ["SSL-3.0", "SSL3"]), ("TLS-1.0", ["TLSv1", "TLSv1.0", "TLS1.0"]), ("TLS-1.1", ["TLSv1.1", "TLS1.1"]),
              ("TLS-1.2", ["TLSv1.2", "TLS1.2"]), ("TLS-1.3", ["TLSv1.3", "TLS1.3"]), ("DTLS-1.0", ["DTLSv1", "DTLSv1.0"]),
              ("DTLS-1.2", ["DTLSv1.2"]), ("SSH-2", ["SSH2", "SSHv2", "SSH-2.0"]), ("SSH-1", ["SSHv1", "SSH-1.5"]),
              ("IPsec-IKEv2", ["IKEv2", "IKE"]), ("TLS", ["SSL", "SSL/TLS"]), ("DTLS", [])]:
    rec(p, "Protocol", "protocol", al)
# ---- formats ----
for f, al in [("X.509", ["x509", "X509Certificate", "certificate"]), ("PKCS#12", ["PKCS12", "pfx", "p12"]), ("JKS", ["Java-KeyStore", "JavaKeyStore"]),
              ("JCEKS", []), ("PKCS#8", ["PKCS8"]), ("OpenSSH-key", ["openssh-private-key"]), ("PuTTY-ppk", ["ppk"]), ("PGP-key", ["OpenPGP", "GPG"])]:
    rec(f, "Format", "format", al)
# ---- non-crypto look-alikes (decoys) ----
for n, al in [("CRC32", ["CRC-32", "crc32c", "CRC-32C", "crc32_table", "crc32b"]), ("CRC16", ["CRC-16", "crc16-ccitt"]),
              ("Adler-32", ["adler32"]), ("FNV", ["FNV-1a", "fnv1a", "FNV-1", "fnv-32", "fnv-64"]),
              ("MurmurHash", ["murmur3", "MurmurHash3", "murmur2"]), ("xxHash", ["xxh32", "xxh64", "XXH3"]),
              ("CityHash", ["cityhash64"]), ("Jenkins-hash", ["lookup3", "jhash"]), ("djb2", ["djb-hash"])]:
    rec(n, "non-crypto-hash", "checksum", al, kind="noncrypto")
rec("math-table", "math-table", "table", ["sine-table", "lookup-table", "random-table", "crc-table"], kind="noncrypto")

# ---- additions after the first full run (2026-10-12): standard algorithm names that tools reported and the tables
# lacked. Spelled from the defining standards, not copied from any tool's rule set; every tool benefits equally.
R["SM4"]["aliases"] += ["SMS4"]                                      # SMS4 = the original name of SM4 (GB/T 32907)
R["DH-ffdhe2048"]["aliases"] += ["ffdhe2048"]                        # RFC 7919 group names
R["DH-ffdhe3072"]["aliases"] += ["ffdhe3072"]
R["DH-ffdhe4096"]["aliases"] += ["ffdhe4096"]
R["DH-ffdhe6144"]["aliases"] += ["ffdhe6144"]
R["DH-ffdhe8192"]["aliases"] += ["ffdhe8192"]
for grp, bits in [(1, 768), (2, 1024), (5, 1536), (14, 2048), (15, 3072), (16, 4096), (17, 6144), (18, 8192)]:   # RFC 2409 / RFC 3526 group numbers
    R[f"DH-modp{bits}"]["aliases"] += [f"modp-group-{grp}", f"MODP-group-{grp}", f"modp{grp}"] if grp not in (1, 2, 5) else [f"modp-group-{grp}", f"MODP-group-{grp}"]
R["GOST-R-34.11-94"]["aliases"] += ["gostr3411"]
rec("RIPEMD-320", "RIPEMD", "hash", ["RIPEMD320"])
for n in (224, 384, 512):                                            # original Keccak (pre-FIPS 202 padding)
    rec(f"Keccak-{n}", "SHA-3", "hash", [f"keccak{n}"])
rec("SHAKE", "SHA-3", "hash", [])
R["BLAKE2"]["aliases"] += ["blake2-compression"]
for fam, al in [("DESX", ["DES-X"]), ("RC5", ["RC5-32"]), ("RC6", []), ("Skipjack", []), ("TEA", ["Tiny-Encryption-Algorithm"]),
                ("XTEA", ["XTEA-ECB"]), ("Noekeon", ["NOEKEON-ECB"]), ("Anubis", []), ("Khazad", []), ("KASUMI", ["KASUMI-ECB"]),
                ("MULTI2", []), ("SAFER", ["SAFER+", "SAFER-K64", "SAFER-SK128"]), ("CAST6", ["CAST-256"]), ("LEA", []),
                ("Threefish", []), ("SHACAL-2", ["shacal2"]), ("Lucifer", []), ("Crypton", [])]:
    rec(fam, fam, "block-cipher", al)
for fam, al in [("HC-128", ["hc128"]), ("HC-256", ["hc256"]), ("SOBER-128", ["sober128"]), ("Sosemanuk", []), ("A5/2", ["A5-2"]), ("A5/1", ["A5-1"])]:
    rec(fam, fam, "stream-cipher", al)
for n, al in [("HAVAL", ["Haval"]), ("MD6", [])]:
    rec(n, n, "hash", al)
for n, al in [("XCBC-MAC", ["xcbc", "AES-XCBC-MAC", "AES-XCBC"]), ("PMAC", ["pmac"]), ("Pelican-MAC", ["pelican"]), ("UMAC", ["umac"]),
              ("KASUMI-f9", ["f9-mac", "f9"]), ("PBMAC1", ["pbmac1"])]:
    rec(n, n, "mac", al)
for n, al in [("PKCS12-KDF", ["pkcs12-kdf", "PKCS12KDF"]), ("SSH-KDF", ["ssh-kdf"]), ("Balloon", ["balloon"]), ("PBES1", ["pbes1"]),
              ("OpenSSL-PBKDF", ["OpenSSLPBKDF", "EVP_BytesToKey"])]:
    rec(n, n, "kdf", al)
rec("HPKE", "HPKE", "pke", ["hpke"])                                # RFC 9180
rec("SRP", "SRP", "key-agree", ["srp", "SRP-6a"])                    # RFC 2945 / 5054
for c, al in [("secp192k1", ["K-192"]), ("secp224k1", ["K-224"]), ("brainpoolP160r1", []), ("brainpoolP192r1", []),
              ("brainpoolP224r1", []), ("brainpoolP320r1", []), ("FRP256v1", ["frp256v1"])]:
    rec(c, "EC-curve", "curve", al)
for n, al in [("MAYO", ["mayo"]), ("CROSS", ["crossrsdp", "crossrsdpg"]), ("LMOTS", ["lmots"])]:
    rec(n, n, "signature", al)
R["Falcon"]["aliases"] += ["falconpadded"]
for n in ("mceliece460896", "mceliece6960119", "mceliece8192128"):
    R["Classic-McEliece"]["aliases"] += [n]
# algorithms added for the libraries' self-listings (DECISIONS D15)
if V2:
    # algorithms implemented by benchmark libraries (Crypto++, libtomcrypt, Botan, libsodium, mbed TLS) whose self-listings name them;
    # before 2026-10-19 they were missing here, so libnames.py dropped them from the libraries' ground truth
    for n, al in [("MARS", []), ("3-Way", ["ThreeWay", "3way"]), ("Square", []), ("SHARK", []), ("MISTY1", ["Misty1", "MISTY"]), ("Kalyna", ["DSTU-7624"]),
                  ("SIMON", ["Simon64", "Simon128"]), ("SPECK", ["Speck64", "Speck128"]), ("CHAM", []), ("HIGHT", []), ("SIMECK", [])]:
        rec(n, n, "block-cipher", al)
    for n, al in [("WAKE", ["WAKE-OFB"]), ("Turing", []), ("Rabbit", []), ("SEAL", ["SEAL-3.0"]), ("Panama", []), ("ACSS", [])]:
        rec(n, n, "stream-cipher", al)
    for n, al in [("LSH-256", ["LSH256"]), ("LSH-512", ["LSH512"]), ("Skein-512", ["Skein512", "Skein"])]:
        rec(n, n.split("-")[0], "hash", al)
    for n, al in [("VMAC", []), ("TTMAC", ["Two-Track-MAC"]), ("X9.19-MAC", ["ANSI-X9.19-MAC", "Retail-MAC"])]:
        rec(n, n, "mac", al)
    rec("AES-EAX", "AES", "ae", ["EAX", "AEAD-EAX"], algorithm="AES", mode="EAX")
    rec("AEGIS-128L", "AEGIS", "ae", ["aegis128l"])
    rec("AEGIS-256", "AEGIS", "ae", ["aegis256"])
    rec("Lion", "Lion", "block-cipher", [])
    for n, fam, prim, al in [("LUC", "LUC", "pke", []), ("ESIGN", "ESIGN", "signature", []), ("Rabin", "Rabin", "pke", []),
                             ("Rabin-Williams", "Rabin", "signature", ["RabinWilliams"]), ("XTR", "XTR", "pke", ["XTR-DH"]), ("MQV", "MQV", "key-agree", ["ECMQV"]),
                             ("ECGDSA", "ECGDSA", "signature", []), ("ECKCDSA", "ECKCDSA", "signature", ["EC-KCDSA"]),
                             ("GOST-R-34.10-2001", "GOST R 34.10", "signature", ["GOST34.10-2001"]), ("GOST-R-34.10-2012", "GOST R 34.10", "signature", ["GOST34.10-2012"]),
                             ("EC-JPAKE", "EC-JPAKE", "key-agree", ["ECJPAKE"]), ("DLIES", "DLIES", "pke", []),
                             ("Ristretto255", "Ristretto255", "curve", ["ristretto"])]:
        rec(n, fam, prim, al)
    R["SRP"]["aliases"] += ["SRP6", "SRP-6"]
    rec("Blum-Blum-Shub", "RNG", "rng", ["BBS", "BlumBlumShub"])

seen = {}
for r in R.values():
    for n in [r["id"]] + r["aliases"]:
        k = n.lower()
        if k in seen and seen[k] != r["id"]:
            sys.exit(f"alias collision {n}: {seen[k]} vs {r['id']}")
        seen[k] = r["id"]

out = Path(__file__).with_name("algorithms.yaml")
hdr = ("# GENERATED by vocabulary/build_vocab.py - edit the tables there, not this file.\n"
       "# family = level-1 identity; algorithm = level-2 identity; params = level-3 attributes.\n")
for r in R.values():
    if not r["params"]:
        r.pop("params")
out.write_text(hdr + yaml.safe_dump({"algorithms": list(R.values())}, sort_keys=False, width=200), encoding="utf-8")
print(len(R), "records")
