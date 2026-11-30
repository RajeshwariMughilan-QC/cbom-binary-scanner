#!/usr/bin/env python3
"""C / C++ library apps (GAPS.md step 6). Runs in WSL.

C: NSS 3.98 (Ubuntu debs in /root/blibs/cparams-nss), s2n-tls 1.7.13 (/root/blibs/cparams-s2n, runs on OpenSSL 3.5.0),
BearSSL 0.6, GnuTLS 3.8.3 (Ubuntu libgnutls28-dev).  C++: Botan 3.6.1 (incl. ML-KEM / ML-DSA), Crypto++ 8.9.0,
Qt 6.4.2 (QtCore / QtNetwork debs in /root/blibs/cparams-qt).  Windows: Schannel via mingw-w64 (AcquireCredentialsHandle).

Each app (1-3 snippets of one library) is built x86-64 -O2 dynamic unstripped, and -- where the library has a static
archive (Botan, Crypto++, BearSSL) -- static stripped.  Every binary is RUN before emission (Qt: compiled and linked
only, its runtime dependencies are not installed; Schannel: run on Windows through WSL interop).  Static binaries
carry the library: its own build-time listing (selflist.json) is `also_present` (DECISIONS D6).
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
from core import Emitter  # noqa: E402
from script_common import Snippets  # noqa: E402

BL = Path("/root/blibs")
W = Path(os.environ.get("BNATLIBGEN", "/root/bnatlibs"))
OSSL35 = BL / "openssl-3.5.0" / "x86_64-gcc-O2" / "lib"
NSS = BL / "cparams-nss" / "amd64" / "usr"
NSSLIB = NSS / "lib" / "x86_64-linux-gnu"
S2N = BL / "cparams-s2n" / "s2n-1.7.13" / "x86_64-gcc-O2"
QT = BL / "cparams-qt" / "amd64" / "usr"
QTI, QTL = QT / "include" / "x86_64-linux-gnu" / "qt6", QT / "lib" / "x86_64-linux-gnu"
V = "x86_64-gcc-O2"
LIB = {  # key: display, version, licence, language, compile+link (dynamic), static archive or None, run env, libdir (selflist)
    "nss": ("NSS", "3.98", "MPL-2.0", "c", f"-I{NSS}/include/nss -I{NSS}/include/nspr -L{NSSLIB} -lssl3 -lsmime3 -lnss3 -lnssutil3 -lplc4 -lnspr4 -Wl,-rpath-link,{NSSLIB}", None, {"LD_LIBRARY_PATH": str(NSSLIB)}, None),
    "s2n": ("s2n-tls", "1.7.13", "Apache-2.0", "c", f"-I{S2N}/include -L{S2N}/lib -ls2n -Wl,-rpath-link,{OSSL35}", None, {"LD_LIBRARY_PATH": f"{S2N}/lib:{OSSL35}"}, None),
    "bearssl": ("BearSSL", "0.6", "MIT", "c", f"-I{BL}/bearssl-0.6/{V}/include -L{BL}/bearssl-0.6/{V}/lib -lbearssl", f"{BL}/bearssl-0.6/{V}/lib/libbearssl.a",
                {"LD_LIBRARY_PATH": f"{BL}/bearssl-0.6/{V}/lib"}, "bearssl-0.6"),
    "gnutls": ("GnuTLS", "3.8.3", "LGPL-2.1-or-later", "c", "-lgnutls", None, {}, None),
    "botan": ("Botan", "3.6.1", "BSD-2-Clause", "c++", f"-std=c++20 -I{BL}/botan-3.6.1/{V}/include/botan-3 -L{BL}/botan-3.6.1/{V}/lib -lbotan-3",
              f"{BL}/botan-3.6.1/{V}/lib/libbotan-3.a", {"LD_LIBRARY_PATH": f"{BL}/botan-3.6.1/{V}/lib"}, "botan-3.6.1"),
    "cryptopp": ("Crypto++", "8.9.0", "BSL-1.0", "c++", f"-std=c++17 -I{BL}/cryptopp-8.9.0/{V}/include -L{BL}/cryptopp-8.9.0/{V}/lib -lcryptopp",
                 f"{BL}/cryptopp-8.9.0/{V}/lib/libcryptopp.a", {"LD_LIBRARY_PATH": f"{BL}/cryptopp-8.9.0/{V}/lib"}, "cryptopp-8.9.0"),
    "qt": ("Qt", "6.4.2", "LGPL-3.0-only", "c++", f"-std=c++17 -fPIC -I{QTI} -I{QTI}/QtCore -I{QTI}/QtNetwork -L{QTL} -lQt6Network -lQt6Core -Wl,-rpath-link,{QTL} -Wl,--allow-shlib-undefined",
           None, None, None),
    "schannel": ("Windows Schannel", "mingw-w64", "Windows SDK API", "pe", "-lsecur32", None, {}, None),
    "cng": ("Windows CNG", "mingw-w64", "Windows SDK API", "pe", "-lbcrypt", None, {}, None),
}
HEADERS = {
    "nss": ["#include <nss.h>", "#include <pk11pub.h>", "#include <secoid.h>", "#include <keyhi.h>", "#include <ssl.h>", "#include <sslproto.h>", "#include <stdlib.h>", "#include <string.h>"],
    "s2n": ["#include <s2n.h>"],
    "bearssl": ["#include <bearssl.h>"],
    "gnutls": ["#include <gnutls/gnutls.h>", "#include <gnutls/crypto.h>", "#include <gnutls/abstract.h>"],
    "botan": ["#include <botan/auto_rng.h>", "#include <botan/cipher_mode.h>", "#include <botan/aead.h>", "#include <botan/hash.h>", "#include <botan/mac.h>",
              "#include <botan/pwdhash.h>", "#include <botan/rsa.h>", "#include <botan/ecdsa.h>", "#include <botan/ed25519.h>", "#include <botan/x25519.h>",
              "#include <botan/pubkey.h>", "#include <botan/ml_kem.h>", "#include <botan/ml_dsa.h>"],
    "cryptopp": ["#define CRYPTOPP_ENABLE_NAMESPACE_WEAK 1", "#include <cryptopp/aes.h>", "#include <cryptopp/gcm.h>", "#include <cryptopp/modes.h>", "#include <cryptopp/des.h>",
                 "#include <cryptopp/sha.h>", "#include <cryptopp/md5.h>", "#include <cryptopp/hmac.h>", "#include <cryptopp/pwdbased.h>", "#include <cryptopp/rsa.h>",
                 "#include <cryptopp/osrng.h>", "#include <cryptopp/eccrypto.h>", "#include <cryptopp/oids.h>", "#include <cryptopp/xed25519.h>", "#include <cryptopp/chachapoly.h>"],
    "qt": ["#include <QCryptographicHash>", "#include <QMessageAuthenticationCode>", "#include <QPasswordDigestor>", "#include <QSslConfiguration>", "#include <QByteArray>"],
    "schannel": ["#define SECURITY_WIN32", "#include <windows.h>", "#include <security.h>", "#include <schannel.h>"],
    "cng": ["#include <windows.h>", "#include <bcrypt.h>",
            "#ifndef BCRYPT_ECC_CURVE_NAME", "#define BCRYPT_ECC_CURVE_NAME L\"ECCCurveName\"", "#endif",      # Windows SDK values; older mingw headers lack them
            "#ifndef BCRYPT_ECDH_ALGORITHM", "#define BCRYPT_ECDH_ALGORITHM L\"ECDH\"", "#endif",
            "#ifndef BCRYPT_ECC_CURVE_25519", "#define BCRYPT_ECC_CURVE_25519 L\"curve25519\"", "#endif"],
}
CAT = {"c": ["native-api", "native-symbols"], "c++": ["native-api", "native-symbols"], "pe": ["native-api"]}
S = Snippets()
S256 = ("SHA-256", {})
# ---- NSS (NSS_NoDB_Init is in the program prologue)
S.add("nss_aes", ["nss"], "{ PK11SlotInfo *s = PK11_GetBestSlot(CKM_AES_CBC, NULL); PK11SymKey *k = PK11_KeyGen(s, CKM_AES_CBC, NULL, 32, NULL); PK11_FreeSymKey(k); PK11_FreeSlot(s); }",
      [("AES-256-CBC", {})], "PK11_KeyGen(s, CKM_AES_CBC, NULL, 32")
S.add("nss_3des", ["nss"], "{ PK11SlotInfo *s = PK11_GetBestSlot(CKM_DES3_CBC, NULL); PK11SymKey *k = PK11_KeyGen(s, CKM_DES3_CBC, NULL, 24, NULL); PK11_FreeSymKey(k); PK11_FreeSlot(s); }",
      [("3DES", {"mode": "CBC"})], "PK11_KeyGen(s, CKM_DES3_CBC")
for oid, g in [("SEC_OID_SHA256", "SHA-256"), ("SEC_OID_MD5", "MD5"), ("SEC_OID_SHA1", "SHA-1"), ("SEC_OID_SHA512", "SHA-512")]:
    S.add("nss_" + oid.split("_")[-1].lower(), ["nss"], f"{{ unsigned char out[64]; PK11_HashBuf({oid}, out, (const unsigned char *)\"m\", 1); }}", [(g, {})], f"PK11_HashBuf({oid}")
S.add("nss_rsa", ["nss"], "{ PK11SlotInfo *s = PK11_GetInternalSlot(); PK11RSAGenParams p = {2048, 65537}; SECKEYPublicKey *pub = NULL; "
      "SECKEYPrivateKey *k = PK11_GenerateKeyPair(s, CKM_RSA_PKCS_KEY_PAIR_GEN, &p, &pub, PR_FALSE, PR_FALSE, NULL); if (k) SECKEY_DestroyPrivateKey(k); PK11_FreeSlot(s); }",
      [("RSA", {"key_bits": 2048})], "PK11RSAGenParams p = {2048")
S.add("nss_ec", ["nss"], "{ SECOidData *o = SECOID_FindOIDByTag(SEC_OID_ANSIX962_EC_PRIME256V1); SECKEYECParams ep; ep.type = siBuffer; ep.len = o->oid.len + 2; "
      "ep.data = malloc(ep.len); ep.data[0] = SEC_ASN1_OBJECT_ID; ep.data[1] = o->oid.len; memcpy(ep.data + 2, o->oid.data, o->oid.len); SECKEYPublicKey *pub = NULL; "
      "SECKEYPrivateKey *k = SECKEY_CreateECPrivateKey(&ep, &pub, NULL); if (k) SECKEY_DestroyPrivateKey(k); free(ep.data); }",
      [("secp256r1", {})], "SEC_OID_ANSIX962_EC_PRIME256V1")
S.add("nss_tls13", ["nss"], "{ SSLVersionRange r = {SSL_LIBRARY_VERSION_TLS_1_3, SSL_LIBRARY_VERSION_TLS_1_3}; SSL_VersionRangeSetDefault(ssl_variant_stream, &r); }",
      [("TLS-1.3", {})], "SSL_LIBRARY_VERSION_TLS_1_3, SSL_LIBRARY_VERSION_TLS_1_3")
# ---- s2n-tls (security policies are named sets; the two below are documented as TLS 1.2 + 1.3)
S.add("s2n_default13", ["s2n"], "{ struct s2n_config *c = s2n_config_new(); s2n_config_set_cipher_preferences(c, \"default_tls13\"); s2n_config_free(c); }",
      [("TLS-1.2", {}), ("TLS-1.3", {})], "\"default_tls13\"")
S.add("s2n_pq", ["s2n"], "{ struct s2n_config *c = s2n_config_new(); s2n_config_set_cipher_preferences(c, \"default_pq\"); s2n_config_free(c); }",
      [("TLS-1.2", {}), ("TLS-1.3", {})], "\"default_pq\"")
# ---- BearSSL
KEY = "static const unsigned char key[32] = {0}, iv[16] = {0};"
S.add("br_sha256", ["bearssl"], "{ br_sha256_context c; unsigned char out[32]; br_sha256_init(&c); br_sha256_update(&c, \"m\", 1); br_sha256_out(&c, out); }", [S256], "br_sha256_init(")
S.add("br_md5", ["bearssl"], "{ br_md5_context c; unsigned char out[16]; br_md5_init(&c); br_md5_update(&c, \"m\", 1); br_md5_out(&c, out); }", [("MD5", {})], "br_md5_init(")
S.add("br_aescbc", ["bearssl"], "{ br_aes_ct_cbcenc_keys k; br_aes_ct_cbcenc_init(&k, key, 16); }", [("AES-128-CBC", {})], "br_aes_ct_cbcenc_init(&k, key, 16)")
S.add("br_gcm", ["bearssl"], "{ br_aes_ct_ctr_keys bc; br_gcm_context g; br_aes_ct_ctr_init(&bc, key, 32); br_gcm_init(&g, &bc.vtable, br_ghash_ctmul); br_gcm_reset(&g, iv, 12); }",
      [("AES-256-GCM", {})], "br_gcm_init(")
S.add("br_chacha", ["bearssl"], "{ unsigned char d[16] = {0}, tag[16]; br_poly1305_ctmul_run(key, iv, d, sizeof d, NULL, 0, tag, br_chacha20_ct_run, 1); }",
      [("ChaCha20-Poly1305", {})], "br_poly1305_ctmul_run(")
S.add("br_hmac", ["bearssl"], "{ br_hmac_key_context kc; br_hmac_context hc; unsigned char out[32]; br_hmac_key_init(&kc, &br_sha256_vtable, key, 32); br_hmac_init(&hc, &kc, 0); "
      "br_hmac_update(&hc, \"m\", 1); br_hmac_out(&hc, out); }", [("HMAC", {"hash": "SHA-256"}), S256], "br_hmac_key_init(&kc, &br_sha256_vtable")
S.add("br_ec", ["bearssl"], "{ br_hmac_drbg_context rng; br_ec_private_key sk; unsigned char kb[BR_EC_KBUF_PRIV_MAX_SIZE]; br_hmac_drbg_init(&rng, &br_sha256_vtable, \"seed\", 4); "
      "br_ec_keygen(&rng.vtable, br_ec_get_default(), &sk, kb, BR_EC_secp256r1); }", [("secp256r1", {}), ("HMAC-DRBG", {}), S256], "BR_EC_secp256r1")
# ---- GnuTLS
S.add("gt_aesgcm", ["gnutls"], "{ gnutls_cipher_hd_t h; unsigned char k[32] = {0}, n[12] = {0}; gnutls_datum_t kd = {k, 32}, nd = {n, 12}; "
      "if (gnutls_cipher_init(&h, GNUTLS_CIPHER_AES_256_GCM, &kd, &nd) == 0) gnutls_cipher_deinit(h); }", [("AES-256-GCM", {})], "GNUTLS_CIPHER_AES_256_GCM")
S.add("gt_chacha", ["gnutls"], "{ gnutls_cipher_hd_t h; unsigned char k[32] = {0}, n[12] = {0}; gnutls_datum_t kd = {k, 32}, nd = {n, 12}; "
      "if (gnutls_cipher_init(&h, GNUTLS_CIPHER_CHACHA20_POLY1305, &kd, &nd) == 0) gnutls_cipher_deinit(h); }", [("ChaCha20-Poly1305", {})], "GNUTLS_CIPHER_CHACHA20_POLY1305")
S.add("gt_sha256", ["gnutls"], "{ unsigned char out[32]; gnutls_hash_fast(GNUTLS_DIG_SHA256, \"m\", 1, out); }", [S256], "GNUTLS_DIG_SHA256")
S.add("gt_md5", ["gnutls"], "{ unsigned char out[16]; gnutls_hash_fast(GNUTLS_DIG_MD5, \"m\", 1, out); }", [("MD5", {})], "GNUTLS_DIG_MD5")
S.add("gt_hmac", ["gnutls"], "{ unsigned char out[32], k[32] = {0}; gnutls_hmac_fast(GNUTLS_MAC_SHA256, k, 32, \"m\", 1, out); }", [("HMAC", {"hash": "SHA-256"}), S256], "gnutls_hmac_fast(GNUTLS_MAC_SHA256")
S.add("gt_rsa", ["gnutls"], "{ gnutls_privkey_t k; gnutls_privkey_init(&k); gnutls_privkey_generate(k, GNUTLS_PK_RSA, 2048, 0); gnutls_privkey_deinit(k); }",
      [("RSA", {"key_bits": 2048})], "GNUTLS_PK_RSA, 2048")
S.add("gt_ecdsa", ["gnutls"], "{ gnutls_privkey_t k; gnutls_privkey_init(&k); gnutls_privkey_generate(k, GNUTLS_PK_ECDSA, GNUTLS_CURVE_TO_BITS(GNUTLS_ECC_CURVE_SECP256R1), 0); gnutls_privkey_deinit(k); }",
      [("ECDSA", {"curve": "secp256r1"})], "GNUTLS_ECC_CURVE_SECP256R1")
S.add("gt_ed25519", ["gnutls"], "{ gnutls_privkey_t k; gnutls_privkey_init(&k); gnutls_privkey_generate(k, GNUTLS_PK_EDDSA_ED25519, 256, 0); gnutls_privkey_deinit(k); }",
      [("Ed25519", {})], "GNUTLS_PK_EDDSA_ED25519")
S.add("gt_pbkdf2", ["gnutls"], "{ unsigned char out[32]; gnutls_datum_t k = {(unsigned char *)\"pw\", 2}, s = {(unsigned char *)\"salt\", 4}; gnutls_pbkdf2(GNUTLS_MAC_SHA256, &k, &s, 10000, out, 32); }",
      [("PBKDF2", {"hash": "SHA-256"}), S256], "gnutls_pbkdf2(GNUTLS_MAC_SHA256")
S.add("gt_tls13", ["gnutls"], "{ gnutls_priority_t p; if (gnutls_priority_init(&p, \"SECURE256:-VERS-ALL:+VERS-TLS1.3\", NULL) == 0) gnutls_priority_deinit(p); }",
      [("TLS-1.3", {})], "+VERS-TLS1.3")
# ---- Botan 3
S.add("bt_aesgcm", ["botan"], "{ auto c = Botan::Cipher_Mode::create(\"AES-256/GCM\", Botan::Cipher_Dir::Encryption); }", [("AES-256-GCM", {})], "\"AES-256/GCM\"")
S.add("bt_chacha", ["botan"], "{ auto c = Botan::AEAD_Mode::create(\"ChaCha20Poly1305\", Botan::Cipher_Dir::Encryption); }", [("ChaCha20-Poly1305", {})], "\"ChaCha20Poly1305\"")
for spec, g in [("SHA-256", "SHA-256"), ("SHA-3(256)", "SHA3-256"), ("MD5", "MD5")]:
    S.add("bt_hash_" + spec.replace("-", "").replace("(", "").replace(")", "").lower(), ["botan"], f"{{ auto h = Botan::HashFunction::create(\"{spec}\"); h->update(\"m\"); h->final(); }}",
          [(g, {})], f"HashFunction::create(\"{spec}\")")
S.add("bt_hmac", ["botan"], "{ auto m = Botan::MessageAuthenticationCode::create(\"HMAC(SHA-256)\"); }", [("HMAC", {"hash": "SHA-256"}), S256], "\"HMAC(SHA-256)\"")
S.add("bt_pbkdf2", ["botan"], "{ auto f = Botan::PasswordHashFamily::create(\"PBKDF2(SHA-256)\"); }", [("PBKDF2", {"hash": "SHA-256"}), S256], "\"PBKDF2(SHA-256)\"")
S.add("bt_argon2", ["botan"], "{ auto f = Botan::PasswordHashFamily::create(\"Argon2id\"); }", [("Argon2id", {})], "PasswordHashFamily::create(\"Argon2id\")")
S.add("bt_rsa", ["botan"], "{ Botan::AutoSeeded_RNG rng; Botan::RSA_PrivateKey k(rng, 2048); Botan::PK_Encryptor_EME e(k, rng, \"OAEP(SHA-256)\"); }",
      [("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"})], "RSA_PrivateKey k(rng, 2048)")
S.add("bt_ecdsa", ["botan"], "{ Botan::AutoSeeded_RNG rng; Botan::ECDSA_PrivateKey k(rng, Botan::EC_Group::from_name(\"secp256r1\")); Botan::PK_Signer s(k, rng, \"SHA-256\"); }",
      [("ECDSA", {"curve": "secp256r1"}), S256], "EC_Group::from_name(\"secp256r1\")")
S.add("bt_ed25519", ["botan"], "{ Botan::AutoSeeded_RNG rng; Botan::Ed25519_PrivateKey k(rng); }", [("Ed25519", {})], "Ed25519_PrivateKey k(rng)")
S.add("bt_x25519", ["botan"], "{ Botan::AutoSeeded_RNG rng; Botan::X25519_PrivateKey k(rng); }", [("X25519", {})], "X25519_PrivateKey k(rng)")
S.add("bt_mlkem", ["botan"], "{ Botan::AutoSeeded_RNG rng; Botan::ML_KEM_PrivateKey k(rng, Botan::ML_KEM_Mode::ML_KEM_768); }", [("ML-KEM-768", {})], "ML_KEM_Mode::ML_KEM_768")
S.add("bt_mldsa", ["botan"], "{ Botan::AutoSeeded_RNG rng; Botan::ML_DSA_PrivateKey k(rng, Botan::ML_DSA_Mode::ML_DSA_6x5); }", [("ML-DSA-65", {})], "ML_DSA_Mode::ML_DSA_6x5")
# ---- Crypto++
CK = "CryptoPP::byte key[32] = {0}, iv[16] = {0};"
S.add("cp_aesgcm", ["cryptopp"], f"{{ {CK} CryptoPP::GCM<CryptoPP::AES>::Encryption e; e.SetKeyWithIV(key, 32, iv, 12); }}", [("AES-256-GCM", {})], "GCM<CryptoPP::AES>::Encryption")
S.add("cp_aescbc", ["cryptopp"], f"{{ {CK} CryptoPP::CBC_Mode<CryptoPP::AES>::Encryption e; e.SetKeyWithIV(key, 16, iv, 16); }}", [("AES-128-CBC", {})], "CBC_Mode<CryptoPP::AES>::Encryption")
S.add("cp_3des", ["cryptopp"], f"{{ {CK} CryptoPP::CBC_Mode<CryptoPP::DES_EDE3>::Encryption e; e.SetKeyWithIV(key, 24, iv, 8); }}", [("3DES", {"mode": "CBC"})], "CBC_Mode<CryptoPP::DES_EDE3>")
S.add("cp_chacha", ["cryptopp"], f"{{ {CK} CryptoPP::ChaCha20Poly1305::Encryption e; e.SetKeyWithIV(key, 32, iv, 12); }}", [("ChaCha20-Poly1305", {})], "ChaCha20Poly1305::Encryption")
S.add("cp_sha256", ["cryptopp"], "{ CryptoPP::byte out[32]; CryptoPP::SHA256().CalculateDigest(out, (const CryptoPP::byte *)\"m\", 1); }", [S256], "CryptoPP::SHA256().CalculateDigest(")
S.add("cp_md5", ["cryptopp"], "{ CryptoPP::byte out[16]; CryptoPP::Weak::MD5().CalculateDigest(out, (const CryptoPP::byte *)\"m\", 1); }", [("MD5", {})], "CryptoPP::Weak::MD5()")
S.add("cp_hmac", ["cryptopp"], f"{{ {CK} CryptoPP::HMAC<CryptoPP::SHA256> h(key, 32); }}", [("HMAC", {"hash": "SHA-256"}), S256], "HMAC<CryptoPP::SHA256>")
S.add("cp_pbkdf2", ["cryptopp"], "{ CryptoPP::byte out[32]; CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA256> p; p.DeriveKey(out, 32, 0, (const CryptoPP::byte *)\"pw\", 2, (const CryptoPP::byte *)\"salt\", 4, 10000); }",
      [("PBKDF2", {"hash": "SHA-256"}), S256], "PKCS5_PBKDF2_HMAC<CryptoPP::SHA256>")
S.add("cp_rsa", ["cryptopp"], "{ CryptoPP::AutoSeededRandomPool rng; CryptoPP::InvertibleRSAFunction p; p.GenerateRandomWithKeySize(rng, 2048); "
      "CryptoPP::RSAES<CryptoPP::OAEP<CryptoPP::SHA256>>::Encryptor e{CryptoPP::RSA::PublicKey(p)}; }",
      [("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"})], "GenerateRandomWithKeySize(rng, 2048)")
S.add("cp_ecdsa", ["cryptopp"], "{ CryptoPP::AutoSeededRandomPool rng; CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::PrivateKey k; k.Initialize(rng, CryptoPP::ASN1::secp256r1()); }",
      [("ECDSA", {"curve": "secp256r1"}), S256], "CryptoPP::ASN1::secp256r1()")
S.add("cp_ed25519", ["cryptopp"], "{ CryptoPP::AutoSeededRandomPool rng; CryptoPP::ed25519::Signer s; s.AccessPrivateKey().GenerateRandom(rng); }", [("Ed25519", {})], "CryptoPP::ed25519::Signer")
# ---- Qt 6
S.add("qt_sha256", ["qt"], "{ QCryptographicHash::hash(QByteArray(\"m\"), QCryptographicHash::Sha256); }", [S256], "QCryptographicHash::Sha256")
S.add("qt_sha3", ["qt"], "{ QCryptographicHash h(QCryptographicHash::Sha3_256); h.addData(QByteArray(\"m\")); h.result(); }", [("SHA3-256", {})], "QCryptographicHash::Sha3_256")
S.add("qt_md5", ["qt"], "{ QCryptographicHash::hash(QByteArray(\"m\"), QCryptographicHash::Md5); }", [("MD5", {})], "QCryptographicHash::Md5")
S.add("qt_hmac", ["qt"], "{ QMessageAuthenticationCode::hash(QByteArray(\"m\"), QByteArray(\"key\"), QCryptographicHash::Sha256); }", [("HMAC", {"hash": "SHA-256"}), S256],
      "QMessageAuthenticationCode::hash(")
S.add("qt_pbkdf2", ["qt"], "{ QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Sha512, QByteArray(\"pw\"), QByteArray(\"salt\"), 10000, 32); }",
      [("PBKDF2", {"hash": "SHA-512"}), ("SHA-512", {})], "deriveKeyPbkdf2(QCryptographicHash::Sha512")
S.add("qt_tls13", ["qt"], "{ QSslConfiguration c = QSslConfiguration::defaultConfiguration(); c.setProtocol(QSsl::TlsV1_3OrLater); }", [("TLS-1.3", {})], "QSsl::TlsV1_3OrLater")
# ---- Schannel
for key, prot, g in [("sc_tls12", "SP_PROT_TLS1_2_CLIENT", "TLS-1.2"), ("sc_tls10", "SP_PROT_TLS1_0_CLIENT", "TLS-1.0")]:
    S.add(key, ["schannel"], f"{{ SCHANNEL_CRED c; CredHandle h; TimeStamp t; ZeroMemory(&c, sizeof c); c.dwVersion = SCHANNEL_CRED_VERSION; c.grbitEnabledProtocols = {prot}; "
          "if (AcquireCredentialsHandleA(NULL, (LPSTR)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &c, NULL, NULL, &h, &t) == SEC_E_OK) FreeCredentialsHandle(&h); }",
          [(g, {})], prot)

# ---- Windows CNG: the plan's cells the existing CNG set leaves open (GAPS.md step 9)
OPEN = "BCRYPT_ALG_HANDLE a; BCRYPT_KEY_HANDLE k; UCHAR key[32] = {0}; "
S.add("cng_aes128cbc", ["cng"], "{ " + OPEN + "BCryptOpenAlgorithmProvider(&a, BCRYPT_AES_ALGORITHM, NULL, 0); "
      "BCryptSetProperty(a, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0); "
      "BCryptGenerateSymmetricKey(a, &k, NULL, 0, key, 16, 0); BCryptDestroyKey(k); BCryptCloseAlgorithmProvider(a, 0); }", [("AES-128-CBC", {})], "BCRYPT_CHAIN_MODE_CBC, sizeof")
S.add("cng_aes256gcm", ["cng"], "{ " + OPEN + "BCryptOpenAlgorithmProvider(&a, BCRYPT_AES_ALGORITHM, NULL, 0); "
      "BCryptSetProperty(a, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0); "
      "BCryptGenerateSymmetricKey(a, &k, NULL, 0, key, 32, 0); BCryptDestroyKey(k); BCryptCloseAlgorithmProvider(a, 0); }", [("AES-256-GCM", {})], "BCRYPT_CHAIN_MODE_GCM, sizeof")
S.add("cng_rsa_oaep", ["cng"], "{ " + OPEN + "BCryptOpenAlgorithmProvider(&a, BCRYPT_RSA_ALGORITHM, NULL, 0); BCryptGenerateKeyPair(a, &k, 2048, 0); BCryptFinalizeKeyPair(k, 0); "
      "BCRYPT_OAEP_PADDING_INFO pi = {BCRYPT_SHA256_ALGORITHM, NULL, 0}; UCHAR out[256]; ULONG n = 0; "
      "BCryptEncrypt(k, (PUCHAR)\"m\", 1, &pi, NULL, 0, out, sizeof out, &n, BCRYPT_PAD_OAEP); BCryptDestroyKey(k); BCryptCloseAlgorithmProvider(a, 0); }",
      [("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"})], "BCryptGenerateKeyPair(a, &k, 2048")
S.add("cng_x25519", ["cng"], "{ " + OPEN + "BCryptOpenAlgorithmProvider(&a, BCRYPT_ECDH_ALGORITHM, NULL, 0); "
      "BCryptSetProperty(a, BCRYPT_ECC_CURVE_NAME, (PUCHAR)BCRYPT_ECC_CURVE_25519, sizeof(BCRYPT_ECC_CURVE_25519), 0); "
      "BCryptGenerateKeyPair(a, &k, 255, 0); BCryptFinalizeKeyPair(k, 0); BCryptDestroyKey(k); BCryptCloseAlgorithmProvider(a, 0); }", [("X25519", {})], "BCRYPT_ECC_CURVE_25519")


def source(keys, lib):
    lang = LIB[lib][3]
    lines = ["// generated by generators/native/gen_native_libs.py (crypto-bench); every call below is expected in the answer key"] + HEADERS[lib]
    if lang == "pe" or lang == "c":
        lines.append("#include <stdio.h>")
    else:
        lines.append("#include <iostream>")
    if lib == "bearssl":
        lines.append(KEY)
    lines += ["", "int main(void)" if lang != "c++" else "int main()", "{"]
    if lib == "nss":
        lines.append("    NSS_NoDB_Init(NULL);")
    if lib == "s2n":
        lines.append("    s2n_init();")
    lines += ["    " + S[k]["code"] for k in keys]
    lines += ['    puts("ok");' if lang != "c++" else '    std::cout << "ok" << std::endl;', "    return 0;", "}", ""]
    return "\n".join(lines)


def sh(cmd, env=None, timeout=600):
    e = dict(os.environ, SOURCE_DATE_EPOCH="1700000000", **(env or {}))
    return subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, env=e, timeout=timeout)


def selflist_present(libdir):
    from programs import names_to_canon   # the existing mapping of a library's own listing (DECISIONS D6)
    f = BL / libdir / V / "selflist.json"
    names = json.loads(f.read_text()).get("names", []) if f.exists() else []
    ok, _ = names_to_canon(libdir, names)
    return sorted(ok)


def main():
    shutil.rmtree(W, ignore_errors=True)
    W.mkdir(parents=True)
    em = Emitter("native_libs")
    gcc = sh("gcc --version | head -1").stdout.strip()
    fails = []
    by_lib = {}
    for k in sorted(S.sn):
        by_lib.setdefault(S[k]["libs"][0], []).append(k)
    for lib, keys in by_lib.items():
        disp, ver, lic, lang, flags, static, runenv, libdir = LIB[lib]
        progs, i, sizes = [], 0, (1, 2, 1, 3)
        while i < len(keys):
            n = sizes[len(progs) % 4]
            progs.append(keys[i:i + n])
            i += n
        also = selflist_present(libdir) if static else []
        for pi, ks in enumerate(progs):
            name = f"{lib}{pi:02d}_" + "+".join(k.split("_", 1)[1] for k in ks)[:60]
            d = W / lib / name
            d.mkdir(parents=True)
            ext = {"c": "c", "pe": "c", "c++": "cpp"}[lang]
            src = source(ks, lib)
            (d / f"main.{ext}").write_text(src)
            cc = {"c": "gcc", "c++": "g++", "pe": "x86_64-w64-mingw32-gcc"}[lang]
            builds = [("dyn.unstripped", f"{cc} -O2 -ffile-prefix-map={d}=. main.{ext} {flags} -o app", False)]
            if static:
                inc = " ".join(f for f in flags.split() if f.startswith("-I") or f.startswith("-std"))
                syslibs = " -lpthread" + (" -ldl" if lib != "bearssl" else "")
                builds.append(("static.stripped", f"{cc} -O2 -s -static -ffile-prefix-map={d}=. main.{ext} {inc} {static}{syslibs} -o app_static", True))
            for tag, cmd, is_static in builds:
                r = sh(f"cd {d} && {cmd}")
                out = d / ("app_static" if is_static else "app")
                if lang == "pe":
                    out = d / "app"   # mingw writes app.exe
                    out = out.with_suffix(".exe") if out.with_suffix(".exe").exists() else out
                if r.returncode or not out.exists():
                    fails.append(f"BUILD {lib}/{name} {tag}: {(r.stdout + r.stderr)[-800:]}")
                    continue
                ran = "not run (runtime dependencies of the Qt debs are not installed)" if lib == "qt" else ""
                if lib != "qt":
                    if lang == "pe":   # WSL interop cannot start an .exe that lives on the Linux file system
                        pe_dir = HERE.parent.parent / "build" / "pe_run"
                        pe_dir.mkdir(parents=True, exist_ok=True)
                        shutil.copy(out, pe_dir / f"{name}.exe")
                        rr = sh(f"cd {pe_dir} && ./{name}.exe", timeout=300)
                    else:
                        rr = sh(f"cd {d} && {'./' + out.name}", env=runenv, timeout=300)
                    if rr.returncode or "ok" not in rr.stdout:
                        fails.append(f"RUN {lib}/{name} {tag}: {(rr.stdout + rr.stderr)[-800:]}")
                        continue
                    ran = "run before emission" + (" (on Windows, through WSL interop)" if lang == "pe" else "")
                rel = f"native/libapps/{lib}-{ver}/{name}.{tag}" + (".exe" if lang == "pe" else "")
                em.emit(rel, out, type="native-pe" if lang == "pe" else "small-app", group=f"natlib/{lib}/{name}", categories=CAT[lang],
                        findings=S.findings(ks, src, f"main.{ext}", "native-api"), libraries=[{"name": disp, "version": ver}], licences=["generated", f"{disp} ({lic})"],
                        recipe=f"generators/native/gen_native_libs.py ({cmd.split(' main.')[0]}...; {gcc}; {ran})",
                        derivation="Program generated from snippet templates and built against the pinned library; each finding is the call at the evidence line."
                                   + (" Statically linked: the library's own listing (selflist.json) is present, not scored." if is_static else ""),
                        also_present=also if is_static else [], arch="x86_64", stripped=tag.endswith("stripped") and not tag.endswith("unstripped"),
                        build={"compiler": cc, "opt": "O2", "link": "static" if is_static else "dynamic"},
                        tags=["O2", "gcc" if lang != "pe" else "mingw-w64", "static-link" if is_static else "dynamic-link", "stripped" if is_static else "unstripped"])
    em.flush()
    print("emitted", len(em.ids), "native library inputs")
    if fails:
        print(f"{len(fails)} FAILURES:\n" + "\n".join(fails))
        sys.exit(1)


if __name__ == "__main__":
    main()
