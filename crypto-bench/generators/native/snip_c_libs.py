"""Snippets for the non-OpenSSL C libraries: mbedTLS, wolfSSL, libsodium, libgcrypt, Nettle, LibTomCrypt,
Monocypher, BLAKE3, Argon2, liboqs.  Same contract as snip_openssl: a body that really calls the primitive, the
ground truth that call implies, and a reference expression for the linked-only variant."""

LIBS = {}


class Lib:
    def __init__(self, name, pre, link, lang="c", inc=(), defs=()):
        self.name, self.pre, self.link, self.lang, self.inc, self.defs = name, pre, link, lang, list(inc), list(defs)
        self.S = {}
        LIBS[name] = self

    def add(self, key, body, gt, call, ref=None, needs=()):
        self.S[key] = dict(body=body, gt=gt, call=call, ref=ref or call.split("(")[0], needs=set(needs))


# =============================================================== mbedTLS 3.6 =============================================
M = Lib("mbedtls", r'''
#include <stdio.h>
#include <string.h>
#include <mbedtls/aes.h>
#include <mbedtls/gcm.h>
#include <mbedtls/ccm.h>
#include <mbedtls/chacha20.h>
#include <mbedtls/chachapoly.h>
#include <mbedtls/poly1305.h>
#include <mbedtls/camellia.h>
#include <mbedtls/aria.h>
#include <mbedtls/des.h>
#include <mbedtls/md.h>
#include <mbedtls/md5.h>
#include <mbedtls/sha1.h>
#include <mbedtls/sha256.h>
#include <mbedtls/sha512.h>
#include <mbedtls/sha3.h>
#include <mbedtls/ripemd160.h>
#include <mbedtls/cmac.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/hkdf.h>
#include <mbedtls/rsa.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/ecdh.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/hmac_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/nist_kw.h>
#include <mbedtls/dhm.h>
#include <mbedtls/ssl.h>
static unsigned char K[64] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}, IV[16], IN[64] = "benchmark benchmark benchmark benchmark", OUT[96], TAG[16];
static int rng_start(mbedtls_ctr_drbg_context *d, mbedtls_entropy_context *e) {
  mbedtls_ctr_drbg_init(d); mbedtls_entropy_init(e);
  return mbedtls_ctr_drbg_seed(d, mbedtls_entropy_func, e, (const unsigned char *)"bench", 5);
}
''', "-lmbedcrypto -lmbedx509 -lmbedtls", inc=["include"])
for b in (128, 256):
    M.add(f"aes{b}_cbc", f"  mbedtls_aes_context c; unsigned char iv[16] = {{0}}; mbedtls_aes_init(&c); mbedtls_aes_setkey_enc(&c, K, {b});\n  int r = mbedtls_aes_crypt_cbc(&c, MBEDTLS_AES_ENCRYPT, 32, iv, IN, OUT); mbedtls_aes_free(&c); return r;", [(f"AES-{b}-CBC", {})], f"mbedtls_aes_setkey_enc(&c, K, {b})", "mbedtls_aes_crypt_cbc")
    M.add(f"aes{b}_ecb", f"  mbedtls_aes_context c; mbedtls_aes_init(&c); mbedtls_aes_setkey_enc(&c, K, {b});\n  int r = mbedtls_aes_crypt_ecb(&c, MBEDTLS_AES_ENCRYPT, IN, OUT); mbedtls_aes_free(&c); return r;", [(f"AES-{b}-ECB", {})], f"mbedtls_aes_setkey_enc(&c, K, {b})", "mbedtls_aes_crypt_ecb")
    M.add(f"aes{b}_ctr", f"  mbedtls_aes_context c; size_t off = 0; unsigned char nc[16] = {{0}}, sb[16]; mbedtls_aes_init(&c); mbedtls_aes_setkey_enc(&c, K, {b});\n  int r = mbedtls_aes_crypt_ctr(&c, 32, &off, nc, sb, IN, OUT); mbedtls_aes_free(&c); return r;", [(f"AES-{b}-CTR", {})], f"mbedtls_aes_setkey_enc(&c, K, {b})", "mbedtls_aes_crypt_ctr")
    M.add(f"aes{b}_gcm", f"  mbedtls_gcm_context g; mbedtls_gcm_init(&g); mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, K, {b});\n  int r = mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, 32, IV, 12, NULL, 0, IN, OUT, 16, TAG); mbedtls_gcm_free(&g); return r;", [(f"AES-{b}-GCM", {})], f"mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, K, {b})", "mbedtls_gcm_crypt_and_tag")
    M.add(f"aes{b}_ccm", f"  mbedtls_ccm_context c; mbedtls_ccm_init(&c); mbedtls_ccm_setkey(&c, MBEDTLS_CIPHER_ID_AES, K, {b});\n  int r = mbedtls_ccm_encrypt_and_tag(&c, 32, IV, 12, NULL, 0, IN, OUT, TAG, 16); mbedtls_ccm_free(&c); return r;", [(f"AES-{b}-CCM", {})], f"mbedtls_ccm_setkey(&c, MBEDTLS_CIPHER_ID_AES, K, {b})", "mbedtls_ccm_encrypt_and_tag")
M.add("aes128_cfb", "  mbedtls_aes_context c; size_t off = 0; unsigned char iv[16] = {0}; mbedtls_aes_init(&c); mbedtls_aes_setkey_enc(&c, K, 128);\n  int r = mbedtls_aes_crypt_cfb128(&c, MBEDTLS_AES_ENCRYPT, 32, &off, iv, IN, OUT); mbedtls_aes_free(&c); return r;", [("AES-128-CFB", {})], "mbedtls_aes_crypt_cfb128(", "mbedtls_aes_crypt_cfb128")
M.add("aes128_ofb", "  mbedtls_aes_context c; size_t off = 0; unsigned char iv[16] = {0}; mbedtls_aes_init(&c); mbedtls_aes_setkey_enc(&c, K, 128);\n  int r = mbedtls_aes_crypt_ofb(&c, 32, &off, iv, IN, OUT); mbedtls_aes_free(&c); return r;", [("AES-128-OFB", {})], "mbedtls_aes_crypt_ofb(", "mbedtls_aes_crypt_ofb")
M.add("aes128_xts", "  mbedtls_aes_xts_context x; unsigned char kk[32] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20}, u[16] = {0}; mbedtls_aes_xts_init(&x); mbedtls_aes_xts_setkey_enc(&x, kk, 256);\n  int r = mbedtls_aes_crypt_xts(&x, MBEDTLS_AES_ENCRYPT, 32, u, IN, OUT); mbedtls_aes_xts_free(&x); return r;", [("AES-128-XTS", {})], "mbedtls_aes_xts_setkey_enc(&x, kk, 256)", "mbedtls_aes_crypt_xts")
M.add("aes128_kw", "  mbedtls_nist_kw_context k; size_t ol; mbedtls_nist_kw_init(&k); mbedtls_nist_kw_setkey(&k, MBEDTLS_CIPHER_ID_AES, K, 128, 1);\n  int r = mbedtls_nist_kw_wrap(&k, MBEDTLS_KW_MODE_KW, IN, 16, OUT, &ol, 40); mbedtls_nist_kw_free(&k); return r;", [("AES-128-KW", {})], "mbedtls_nist_kw_setkey(&k, MBEDTLS_CIPHER_ID_AES, K, 128, 1)", "mbedtls_nist_kw_wrap")
M.add("chacha20", "  unsigned char n[12] = {0}; return mbedtls_chacha20_crypt(K, n, 0, 32, IN, OUT);", [("ChaCha20", {})], "mbedtls_chacha20_crypt(", "mbedtls_chacha20_crypt")
M.add("chacha20_poly1305", "  mbedtls_chachapoly_context c; unsigned char n[12] = {0}; mbedtls_chachapoly_init(&c); mbedtls_chachapoly_setkey(&c, K);\n  int r = mbedtls_chachapoly_encrypt_and_tag(&c, 32, n, NULL, 0, IN, OUT, TAG); mbedtls_chachapoly_free(&c); return r;", [("ChaCha20-Poly1305", {})], "mbedtls_chachapoly_encrypt_and_tag(", "mbedtls_chachapoly_encrypt_and_tag")
M.add("poly1305", "  return mbedtls_poly1305_mac(K, IN, 32, TAG);", [("Poly1305", {})], "mbedtls_poly1305_mac(", "mbedtls_poly1305_mac")
M.add("camellia128_cbc", "  mbedtls_camellia_context c; unsigned char iv[16] = {0}; mbedtls_camellia_init(&c); mbedtls_camellia_setkey_enc(&c, K, 128);\n  int r = mbedtls_camellia_crypt_cbc(&c, MBEDTLS_CAMELLIA_ENCRYPT, 32, iv, IN, OUT); mbedtls_camellia_free(&c); return r;", [("Camellia-128-CBC", {})], "mbedtls_camellia_setkey_enc(&c, K, 128)", "mbedtls_camellia_crypt_cbc")
M.add("aria256_cbc", "  mbedtls_aria_context c; unsigned char iv[16] = {0}; mbedtls_aria_init(&c); mbedtls_aria_setkey_enc(&c, K, 256);\n  int r = mbedtls_aria_crypt_cbc(&c, MBEDTLS_ARIA_ENCRYPT, 32, iv, IN, OUT); mbedtls_aria_free(&c); return r;", [("ARIA-256-CBC", {})], "mbedtls_aria_setkey_enc(&c, K, 256)", "mbedtls_aria_crypt_cbc")
M.add("des3_cbc", "  mbedtls_des3_context c; unsigned char iv[8] = {0}; mbedtls_des3_init(&c); mbedtls_des3_set3key_enc(&c, K);\n  int r = mbedtls_des3_crypt_cbc(&c, MBEDTLS_DES_ENCRYPT, 32, iv, IN, OUT); mbedtls_des3_free(&c); return r;", [("3DES-CBC", {})], "mbedtls_des3_set3key_enc(&c, K)", "mbedtls_des3_crypt_cbc")
M.add("des_ecb", "  mbedtls_des_context c; mbedtls_des_init(&c); mbedtls_des_setkey_enc(&c, K);\n  int r = mbedtls_des_crypt_ecb(&c, IN, OUT); mbedtls_des_free(&c); return r;", [("DES-ECB", {})], "mbedtls_des_setkey_enc(&c, K)", "mbedtls_des_crypt_ecb")
for fn, call, a in [("md5", "mbedtls_md5(IN, 32, OUT)", "MD5"), ("sha1", "mbedtls_sha1(IN, 32, OUT)", "SHA-1"), ("sha224", "mbedtls_sha256(IN, 32, OUT, 1)", "SHA-224"),
                    ("sha256", "mbedtls_sha256(IN, 32, OUT, 0)", "SHA-256"), ("sha384", "mbedtls_sha512(IN, 32, OUT, 1)", "SHA-384"),
                    ("sha512", "mbedtls_sha512(IN, 32, OUT, 0)", "SHA-512"), ("sha3_256", "mbedtls_sha3(MBEDTLS_SHA3_256, IN, 32, OUT, 32)", "SHA3-256"),
                    ("sha3_512", "mbedtls_sha3(MBEDTLS_SHA3_512, IN, 32, OUT, 64)", "SHA3-512"), ("ripemd160", "mbedtls_ripemd160(IN, 32, OUT)", "RIPEMD-160")]:
    M.add(fn, f"  return {call};", [(a, {})], call.split("(")[0] + "(", call.split("(")[0], ["mbed:nosha3"] if fn.startswith("sha3") else [])
for fn, mdt, a in [("sha256", "MBEDTLS_MD_SHA256", "SHA-256"), ("sha512", "MBEDTLS_MD_SHA512", "SHA-512"), ("sha1", "MBEDTLS_MD_SHA1", "SHA-1")]:
    M.add(f"hmac_{fn}", f"  return mbedtls_md_hmac(mbedtls_md_info_from_type({mdt}), K, 16, IN, 32, OUT);", [("HMAC", {"hash": a}), (a, {})], f"mbedtls_md_info_from_type({mdt})", "mbedtls_md_hmac")
M.add("cmac_aes128", "  return mbedtls_cipher_cmac(mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB), K, 128, IN, 32, OUT);", [("CMAC", {"cipher": "AES-128"}), ("AES-128-ECB", {})], "mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB)", "mbedtls_cipher_cmac")
M.add("pbkdf2_sha256", "  return mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, (const unsigned char *)\"pw\", 2, (const unsigned char *)\"saltsalt\", 8, 10000, 32, OUT);", [("PBKDF2", {"hash": "SHA-256"}), ("SHA-256", {})], "mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256", "mbedtls_pkcs5_pbkdf2_hmac_ext")
M.add("hkdf_sha256", "  return mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), (const unsigned char *)\"salt\", 4, K, 16, IN, 8, OUT, 32);", [("HKDF", {"hash": "SHA-256"}), ("SHA-256", {})], "mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256)", "mbedtls_hkdf")
for b in (1024, 2048, 3072):
    M.add(f"rsa{b}_keygen", f"  mbedtls_ctr_drbg_context d; mbedtls_entropy_context e; mbedtls_rsa_context r; int rc; mbedtls_rsa_init(&r); \n  if (rng_start(&d, &e)) return 1; rc = mbedtls_rsa_gen_key(&r, mbedtls_ctr_drbg_random, &d, {b}, 65537); mbedtls_rsa_free(&r); return rc;",
          [("RSA", {"key_bits": b}), ("CTR-DRBG", {})], f"mbedtls_rsa_gen_key(&r, mbedtls_ctr_drbg_random, &d, {b}, 65537)", "mbedtls_rsa_gen_key")
M.add("rsa2048_oaep_sha256", "  mbedtls_ctr_drbg_context d; mbedtls_entropy_context e; mbedtls_rsa_context r; mbedtls_rsa_init(&r); if (rng_start(&d, &e)) return 1;\n  mbedtls_rsa_gen_key(&r, mbedtls_ctr_drbg_random, &d, 2048, 65537); mbedtls_rsa_set_padding(&r, MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA256);\n  unsigned char o[256]; int rc = mbedtls_rsa_rsaes_oaep_encrypt(&r, mbedtls_ctr_drbg_random, &d, NULL, 0, 3, (const unsigned char *)\"msg\", o); mbedtls_rsa_free(&r); return rc;",
      [("RSA", {"key_bits": 2048, "padding": "OAEP"}), ("SHA-256", {}), ("CTR-DRBG", {})], "mbedtls_rsa_set_padding(&r, MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA256)", "mbedtls_rsa_rsaes_oaep_encrypt")
for fn, dp, cname in [("p256", "MBEDTLS_ECP_DP_SECP256R1", "secp256r1"), ("p384", "MBEDTLS_ECP_DP_SECP384R1", "secp384r1"), ("p521", "MBEDTLS_ECP_DP_SECP521R1", "secp521r1"),
                      ("k256", "MBEDTLS_ECP_DP_SECP256K1", "secp256k1"), ("bp256", "MBEDTLS_ECP_DP_BP256R1", "brainpoolP256r1"), ("bp512", "MBEDTLS_ECP_DP_BP512R1", "brainpoolP512r1")]:
    M.add(f"ecdsa_{fn}", f"  mbedtls_ctr_drbg_context d; mbedtls_entropy_context e; mbedtls_ecdsa_context x; mbedtls_ecdsa_init(&x); if (rng_start(&d, &e)) return 1;\n  int rc = mbedtls_ecdsa_genkey(&x, {dp}, mbedtls_ctr_drbg_random, &d); mbedtls_ecdsa_free(&x); return rc;",
          [("ECDSA", {"curve": cname}), (cname, {}), ("CTR-DRBG", {})], f"mbedtls_ecdsa_genkey(&x, {dp}", "mbedtls_ecdsa_genkey")
M.add("x25519", "  mbedtls_ctr_drbg_context d; mbedtls_entropy_context e; mbedtls_ecp_group g; mbedtls_mpi k; mbedtls_ecp_point q; mbedtls_ecp_group_init(&g); mbedtls_mpi_init(&k); mbedtls_ecp_point_init(&q); if (rng_start(&d, &e)) return 1;\n  mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_CURVE25519); int rc = mbedtls_ecdh_gen_public(&g, &k, &q, mbedtls_ctr_drbg_random, &d); return rc;",
      [("X25519", {}), ("CTR-DRBG", {})], "mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_CURVE25519)", "mbedtls_ecdh_gen_public")
M.add("ctr_drbg", "  mbedtls_ctr_drbg_context d; mbedtls_entropy_context e; if (rng_start(&d, &e)) return 1; return mbedtls_ctr_drbg_random(&d, OUT, 32);", [("CTR-DRBG", {})], "mbedtls_ctr_drbg_seed(", "mbedtls_ctr_drbg_seed")
M.add("hmac_drbg", "  mbedtls_hmac_drbg_context d; mbedtls_entropy_context e; mbedtls_hmac_drbg_init(&d); mbedtls_entropy_init(&e);\n  int rc = mbedtls_hmac_drbg_seed(&d, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), mbedtls_entropy_func, &e, (const unsigned char *)\"b\", 1); if (rc) return rc; return mbedtls_hmac_drbg_random(&d, OUT, 32);",
      [("HMAC-DRBG", {}), ("SHA-256", {})], "mbedtls_hmac_drbg_seed(&d, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256)", "mbedtls_hmac_drbg_seed")
M.add("dh_ffdhe2048", "  mbedtls_dhm_context d; mbedtls_mpi P, G; mbedtls_dhm_init(&d); mbedtls_mpi_init(&P); mbedtls_mpi_init(&G);\n  static const unsigned char p[] = MBEDTLS_DHM_RFC7919_FFDHE2048_P_BIN, g[] = MBEDTLS_DHM_RFC7919_FFDHE2048_G_BIN;\n  mbedtls_mpi_read_binary(&P, p, sizeof p); mbedtls_mpi_read_binary(&G, g, sizeof g); return mbedtls_dhm_set_group(&d, &P, &G);",
      [("DH-ffdhe2048", {})], "MBEDTLS_DHM_RFC7919_FFDHE2048_P_BIN", "mbedtls_dhm_set_group")
M.add("dh_modp2048", "  mbedtls_dhm_context d; mbedtls_mpi P, G; mbedtls_dhm_init(&d); mbedtls_mpi_init(&P); mbedtls_mpi_init(&G);\n  static const unsigned char p[] = MBEDTLS_DHM_RFC3526_MODP_2048_P_BIN, g[] = MBEDTLS_DHM_RFC3526_MODP_2048_G_BIN;\n  mbedtls_mpi_read_binary(&P, p, sizeof p); mbedtls_mpi_read_binary(&G, g, sizeof g); return mbedtls_dhm_set_group(&d, &P, &G);",
      [("DH-modp2048", {})], "MBEDTLS_DHM_RFC3526_MODP_2048_P_BIN", "mbedtls_dhm_set_group")
M.add("tls12_client", "  mbedtls_ssl_config c; mbedtls_ssl_config_init(&c); int rc = mbedtls_ssl_config_defaults(&c, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);\n  mbedtls_ssl_conf_min_tls_version(&c, MBEDTLS_SSL_VERSION_TLS1_2); mbedtls_ssl_config_free(&c); return rc;",
      [("TLS-1.2", {})], "mbedtls_ssl_conf_min_tls_version(&c, MBEDTLS_SSL_VERSION_TLS1_2)", "mbedtls_ssl_config_defaults")

M.add("dtls_client", "  mbedtls_ssl_config c; mbedtls_ssl_config_init(&c); int rc = mbedtls_ssl_config_defaults(&c, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_DATAGRAM, MBEDTLS_SSL_PRESET_DEFAULT); mbedtls_ssl_config_free(&c); return rc;",
      [("DTLS", {})], "MBEDTLS_SSL_TRANSPORT_DATAGRAM", "mbedtls_ssl_config_defaults")

# =============================================================== wolfSSL 5.7 =============================================
W = Lib("wolfssl", r'''
#include <wolfssl/options.h>
#include <stdio.h>
#include <string.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/chacha20_poly1305.h>
#include <wolfssl/wolfcrypt/chacha.h>
#include <wolfssl/wolfcrypt/camellia.h>
#include <wolfssl/wolfcrypt/des3.h>
#include <wolfssl/wolfcrypt/arc4.h>
#include <wolfssl/wolfcrypt/md5.h>
#include <wolfssl/wolfcrypt/sha.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/sha512.h>
#include <wolfssl/wolfcrypt/sha3.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/pwdbased.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/kdf.h>
#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/ed25519.h>
#include <wolfssl/wolfcrypt/curve25519.h>
#include <wolfssl/wolfcrypt/ed448.h>
#include <wolfssl/wolfcrypt/curve448.h>
#include <wolfssl/wolfcrypt/dh.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/blake2.h>
#include <wolfssl/wolfcrypt/ripemd.h>
#include <wolfssl/wolfcrypt/cmac.h>
#include <wolfssl/wolfcrypt/poly1305.h>
#include <wolfssl/wolfcrypt/siphash.h>
#include <wolfssl/wolfcrypt/sm4.h>
#include <wolfssl/wolfcrypt/sm3.h>
#include <wolfssl/ssl.h>
static byte K[64] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32}, IV[16], IN[64] = "benchmark benchmark benchmark benchmark", OUT[128], TAG[16];
''', "-lwolfssl -lm -lpthread", inc=["include"], defs=[])
for b in (128, 256):
    W.add(f"aes{b}_cbc", f"  Aes a; int r = wc_AesInit(&a, NULL, INVALID_DEVID); wc_AesSetKey(&a, K, {b // 8}, IV, AES_ENCRYPTION); r |= wc_AesCbcEncrypt(&a, OUT, IN, 32); wc_AesFree(&a); return r;", [(f"AES-{b}-CBC", {})], f"wc_AesSetKey(&a, K, {b // 8}, IV, AES_ENCRYPTION)", "wc_AesCbcEncrypt")
    W.add(f"aes{b}_gcm", f"  Aes a; int r = wc_AesInit(&a, NULL, INVALID_DEVID); wc_AesGcmSetKey(&a, K, {b // 8}); r |= wc_AesGcmEncrypt(&a, OUT, IN, 32, IV, 12, TAG, 16, NULL, 0); wc_AesFree(&a); return r;", [(f"AES-{b}-GCM", {})], f"wc_AesGcmSetKey(&a, K, {b // 8})", "wc_AesGcmEncrypt")
    W.add(f"aes{b}_ctr", f"  Aes a; int r = wc_AesInit(&a, NULL, INVALID_DEVID); wc_AesSetKey(&a, K, {b // 8}, IV, AES_ENCRYPTION); r |= wc_AesCtrEncrypt(&a, OUT, IN, 32); wc_AesFree(&a); return r;", [(f"AES-{b}-CTR", {})], f"wc_AesSetKey(&a, K, {b // 8}, IV, AES_ENCRYPTION)", "wc_AesCtrEncrypt")
    W.add(f"aes{b}_ccm", f"  Aes a; int r = wc_AesInit(&a, NULL, INVALID_DEVID); wc_AesCcmSetKey(&a, K, {b // 8}); r |= wc_AesCcmEncrypt(&a, OUT, IN, 32, IV, 12, TAG, 16, NULL, 0); wc_AesFree(&a); return r;", [(f"AES-{b}-CCM", {})], f"wc_AesCcmSetKey(&a, K, {b // 8})", "wc_AesCcmEncrypt")
W.add("aes128_ecb", "  Aes a; int r = wc_AesInit(&a, NULL, INVALID_DEVID); wc_AesSetKey(&a, K, 16, IV, AES_ENCRYPTION); r |= wc_AesEcbEncrypt(&a, OUT, IN, 16); wc_AesFree(&a); return r;", [("AES-128-ECB", {})], "wc_AesEcbEncrypt(", "wc_AesEcbEncrypt")
W.add("aes256_xts", "  XtsAes x; int r = wc_AesXtsSetKey(&x, K, 64, AES_ENCRYPTION, NULL, INVALID_DEVID); r |= wc_AesXtsEncrypt(&x, OUT, IN, 32, IV, 16); wc_AesXtsFree(&x); return r;", [("AES-256-XTS", {})], "wc_AesXtsSetKey(&x, K, 64", "wc_AesXtsEncrypt")
W.add("chacha20_poly1305", "  return wc_ChaCha20Poly1305_Encrypt(K, IV, NULL, 0, IN, 32, OUT, TAG);", [("ChaCha20-Poly1305", {})], "wc_ChaCha20Poly1305_Encrypt(", "wc_ChaCha20Poly1305_Encrypt")
W.add("chacha20", "  ChaCha c; wc_Chacha_SetKey(&c, K, 32); wc_Chacha_SetIV(&c, IV, 0); return wc_Chacha_Process(&c, OUT, IN, 32);", [("ChaCha20", {})], "wc_Chacha_SetKey(&c, K, 32)", "wc_Chacha_Process")
W.add("poly1305", "  Poly1305 p; wc_Poly1305SetKey(&p, K, 32); wc_Poly1305Update(&p, IN, 32); return wc_Poly1305Final(&p, TAG);", [("Poly1305", {})], "wc_Poly1305SetKey(", "wc_Poly1305SetKey")
W.add("camellia128_cbc", "  Camellia c; wc_CamelliaSetKey(&c, K, 16, IV); return wc_CamelliaCbcEncrypt(&c, OUT, IN, 32);", [("Camellia-128-CBC", {})], "wc_CamelliaSetKey(&c, K, 16, IV)", "wc_CamelliaCbcEncrypt")
W.add("des3_cbc", "  Des3 d; wc_Des3Init(&d, NULL, INVALID_DEVID); wc_Des3_SetKey(&d, K, IV, DES_ENCRYPTION); int r = wc_Des3_CbcEncrypt(&d, OUT, IN, 32); wc_Des3Free(&d); return r;", [("3DES-CBC", {})], "wc_Des3_SetKey(&d, K, IV, DES_ENCRYPTION)", "wc_Des3_CbcEncrypt")
W.add("rc4", "  Arc4 a; wc_Arc4Init(&a, NULL, INVALID_DEVID); wc_Arc4SetKey(&a, K, 16); int r = wc_Arc4Process(&a, OUT, IN, 32); wc_Arc4Free(&a); return r;", [("RC4", {})], "wc_Arc4SetKey(&a, K, 16)", "wc_Arc4Process")
W.add("sm4_cbc", "  wc_Sm4 s; wc_Sm4Init(&s, NULL, INVALID_DEVID); wc_Sm4SetKey(&s, K, 16); wc_Sm4SetIV(&s, IV); int r = wc_Sm4CbcEncrypt(&s, OUT, IN, 32); wc_Sm4Free(&s); return r;", [("SM4-CBC", {})], "wc_Sm4SetKey(&s, K, 16)", "wc_Sm4CbcEncrypt")
for fn, call, a in [("md5", "wc_Md5Hash(IN, 32, OUT)", "MD5"), ("sha1", "wc_ShaHash(IN, 32, OUT)", "SHA-1"), ("sha224", "wc_Sha224Hash(IN, 32, OUT)", "SHA-224"),
                    ("sha256", "wc_Sha256Hash(IN, 32, OUT)", "SHA-256"), ("sha384", "wc_Sha384Hash(IN, 32, OUT)", "SHA-384"), ("sha512", "wc_Sha512Hash(IN, 32, OUT)", "SHA-512"),
                    ("sha3_256", "wc_Sha3_256Hash(IN, 32, OUT)", "SHA3-256"), ("sha3_512", "wc_Sha3_512Hash(IN, 32, OUT)", "SHA3-512"),
                    ("ripemd160", "ripemd_dummy()", "RIPEMD-160")]:
    if fn == "ripemd160":
        W.add(fn, "  RipeMd r; wc_InitRipeMd(&r); wc_RipeMdUpdate(&r, IN, 32); return wc_RipeMdFinal(&r, OUT);", [(a, {})], "wc_InitRipeMd(&r)", "wc_InitRipeMd")
    else:
        W.add(fn, f"  return {call};", [(a, {})], call.split("(")[0] + "(", call.split("(")[0])
W.add("blake2b", "  Blake2b b; wc_InitBlake2b(&b, 64); wc_Blake2bUpdate(&b, IN, 32); return wc_Blake2bFinal(&b, OUT, 64);", [("BLAKE2b", {})], "wc_InitBlake2b(&b, 64)", "wc_InitBlake2b")
W.add("blake2s", "  Blake2s b; wc_InitBlake2s(&b, 32); wc_Blake2sUpdate(&b, IN, 32); return wc_Blake2sFinal(&b, OUT, 32);", [("BLAKE2s", {})], "wc_InitBlake2s(&b, 32)", "wc_InitBlake2s")
W.add("sm3", "  Sm3 s; wc_InitSm3(&s, NULL, INVALID_DEVID); wc_Sm3Update(&s, IN, 32); int r = wc_Sm3Final(&s, OUT); wc_Sm3Free(&s); return r;", [("SM3", {})], "wc_InitSm3(", "wc_InitSm3")
W.add("siphash", "  SipHash s; wc_InitSipHash(&s, K, 8); wc_SipHashUpdate(&s, IN, 32); return wc_SipHashFinal(&s, OUT, 8);", [("SipHash", {})], "wc_InitSipHash(", "wc_InitSipHash")
for fn, wt, a in [("sha256", "WC_SHA256", "SHA-256"), ("sha512", "WC_SHA512", "SHA-512"), ("sha1", "WC_SHA", "SHA-1")]:
    W.add(f"hmac_{fn}", f"  Hmac h; wc_HmacInit(&h, NULL, INVALID_DEVID); wc_HmacSetKey(&h, {wt}, K, 16); wc_HmacUpdate(&h, IN, 32); int r = wc_HmacFinal(&h, OUT); wc_HmacFree(&h); return r;", [("HMAC", {"hash": a}), (a, {})], f"wc_HmacSetKey(&h, {wt}, K, 16)", "wc_HmacSetKey")
W.add("cmac_aes128", "  Cmac c; word32 n = 16; wc_InitCmac(&c, K, 16, WC_CMAC_AES, NULL); wc_CmacUpdate(&c, IN, 32); return wc_CmacFinal(&c, OUT, &n);", [("CMAC", {"cipher": "AES-128"})], "wc_InitCmac(&c, K, 16, WC_CMAC_AES, NULL)", "wc_InitCmac")
W.add("pbkdf2_sha256", "  return wc_PBKDF2(OUT, (const byte *)\"pw\", 2, (const byte *)\"saltsalt\", 8, 10000, 32, WC_SHA256);", [("PBKDF2", {"hash": "SHA-256"}), ("SHA-256", {})], "wc_PBKDF2(OUT, (const byte *)\"pw\", 2, (const byte *)\"saltsalt\", 8, 10000, 32, WC_SHA256)", "wc_PBKDF2")
W.add("hkdf_sha256", "  return wc_HKDF(WC_SHA256, K, 16, (const byte *)\"salt\", 4, NULL, 0, OUT, 32);", [("HKDF", {"hash": "SHA-256"}), ("SHA-256", {})], "wc_HKDF(WC_SHA256", "wc_HKDF")
W.add("scrypt", "  return wc_scrypt(OUT, (const byte *)\"pw\", 2, (const byte *)\"saltsalt\", 8, 10, 8, 1, 32);", [("scrypt", {})], "wc_scrypt(", "wc_scrypt")
for b in (1024, 2048, 3072, 4096):
    W.add(f"rsa{b}_keygen", f"  RsaKey k; WC_RNG g; wc_InitRng(&g); wc_InitRsaKey(&k, NULL); int r = wc_MakeRsaKey(&k, {b}, 65537, &g); wc_FreeRsaKey(&k); wc_FreeRng(&g); return r;",
          [("RSA", {"key_bits": b}), ("Hash-DRBG", {})], f"wc_MakeRsaKey(&k, {b}, 65537, &g)", "wc_MakeRsaKey")
for fn, cn, cname in [("p256", "ECC_SECP256R1", "secp256r1"), ("p384", "ECC_SECP384R1", "secp384r1"), ("p521", "ECC_SECP521R1", "secp521r1"), ("k256", "ECC_SECP256K1", "secp256k1"), ("bp256", "ECC_BRAINPOOLP256R1", "brainpoolP256r1")]:
    sz = {"p256": 32, "p384": 48, "p521": 66, "k256": 32, "bp256": 32}[fn]
    W.add(f"ecdsa_{fn}", f"  ecc_key k; WC_RNG g; wc_InitRng(&g); wc_ecc_init(&k); int r = wc_ecc_make_key_ex(&g, {sz}, &k, {cn}); wc_ecc_free(&k); wc_FreeRng(&g); return r;",
          [("ECDSA", {"curve": cname}), (cname, {}), ("Hash-DRBG", {})], f"wc_ecc_make_key_ex(&g, {sz}, &k, {cn})", "wc_ecc_make_key_ex")
W.add("ed25519", "  ed25519_key k; WC_RNG g; wc_InitRng(&g); wc_ed25519_init(&k); int r = wc_ed25519_make_key(&g, 32, &k); wc_ed25519_free(&k); wc_FreeRng(&g); return r;", [("Ed25519", {}), ("Hash-DRBG", {})], "wc_ed25519_make_key(", "wc_ed25519_make_key")
W.add("x25519", "  curve25519_key k; WC_RNG g; wc_InitRng(&g); wc_curve25519_init(&k); int r = wc_curve25519_make_key(&g, 32, &k); wc_curve25519_free(&k); wc_FreeRng(&g); return r;", [("X25519", {}), ("Hash-DRBG", {})], "wc_curve25519_make_key(", "wc_curve25519_make_key")
W.add("ed448", "  ed448_key k; WC_RNG g; wc_InitRng(&g); wc_ed448_init(&k); int r = wc_ed448_make_key(&g, 57, &k); wc_ed448_free(&k); wc_FreeRng(&g); return r;", [("Ed448", {}), ("Hash-DRBG", {})], "wc_ed448_make_key(", "wc_ed448_make_key")
W.add("x448", "  curve448_key k; WC_RNG g; wc_InitRng(&g); wc_curve448_init(&k); int r = wc_curve448_make_key(&g, 56, &k); wc_curve448_free(&k); wc_FreeRng(&g); return r;", [("X448", {}), ("Hash-DRBG", {})], "wc_curve448_make_key(", "wc_curve448_make_key")
W.add("dh_ffdhe2048", "  DhKey d; wc_InitDhKey(&d); int r = wc_DhSetNamedKey(&d, WC_FFDHE_2048); wc_FreeDhKey(&d); return r;", [("DH-ffdhe2048", {})], "wc_DhSetNamedKey(&d, WC_FFDHE_2048)", "wc_DhSetNamedKey")
W.add("dh_ffdhe3072", "  DhKey d; wc_InitDhKey(&d); int r = wc_DhSetNamedKey(&d, WC_FFDHE_3072); wc_FreeDhKey(&d); return r;", [("DH-ffdhe3072", {})], "wc_DhSetNamedKey(&d, WC_FFDHE_3072)", "wc_DhSetNamedKey")
W.add("rng", "  WC_RNG g; int r = wc_InitRng(&g); r |= wc_RNG_GenerateBlock(&g, OUT, 32); wc_FreeRng(&g); return r;", [("Hash-DRBG", {}), ("OS-RNG", {})], "wc_RNG_GenerateBlock(", "wc_InitRng")
W.add("tls12_client", "  wolfSSL_Init(); WOLFSSL_CTX *c = wolfSSL_CTX_new(wolfTLSv1_2_client_method()); wolfSSL_CTX_free(c); return 0;", [("TLS-1.2", {})], "wolfTLSv1_2_client_method()", "wolfTLSv1_2_client_method")
W.add("tls13_client", "  wolfSSL_Init(); WOLFSSL_CTX *c = wolfSSL_CTX_new(wolfTLSv1_3_client_method()); wolfSSL_CTX_free(c); return 0;", [("TLS-1.3", {})], "wolfTLSv1_3_client_method()", "wolfTLSv1_3_client_method")

# =============================================================== libsodium 1.0.20 =======================================
S = Lib("libsodium", "#include <stdio.h>\n#include <string.h>\n#include <sodium.h>\nstatic unsigned char K[64] = {1,2,3}, N[32], IN[64] = \"benchmark benchmark benchmark\", OUT[160];\n", "-lsodium")
S.add("chacha20poly1305_ietf", "  unsigned long long l; return crypto_aead_chacha20poly1305_ietf_encrypt(OUT, &l, IN, 32, NULL, 0, NULL, N, K);", [("ChaCha20-Poly1305", {})], "crypto_aead_chacha20poly1305_ietf_encrypt(", "crypto_aead_chacha20poly1305_ietf_encrypt")
S.add("xchacha20poly1305_ietf", "  unsigned long long l; return crypto_aead_xchacha20poly1305_ietf_encrypt(OUT, &l, IN, 32, NULL, 0, NULL, N, K);", [("XChaCha20-Poly1305", {})], "crypto_aead_xchacha20poly1305_ietf_encrypt(", "crypto_aead_xchacha20poly1305_ietf_encrypt")
S.add("aes256gcm", "  unsigned long long l; if (!crypto_aead_aes256gcm_is_available()) return 1; return crypto_aead_aes256gcm_encrypt(OUT, &l, IN, 32, NULL, 0, NULL, N, K);", [("AES-256-GCM", {})], "crypto_aead_aes256gcm_encrypt(", "crypto_aead_aes256gcm_encrypt")
S.add("secretbox", "  return crypto_secretbox_easy(OUT, IN, 32, N, K);", [("XSalsa20-Poly1305", {})], "crypto_secretbox_easy(", "crypto_secretbox_easy")
S.add("stream_xchacha20", "  return crypto_stream_xchacha20_xor(OUT, IN, 32, N, K);", [("XChaCha20", {})], "crypto_stream_xchacha20_xor(", "crypto_stream_xchacha20_xor")
S.add("stream_chacha20", "  return crypto_stream_chacha20_xor(OUT, IN, 32, N, K);", [("ChaCha20", {})], "crypto_stream_chacha20_xor(", "crypto_stream_chacha20_xor")
S.add("stream_salsa20", "  return crypto_stream_salsa20_xor(OUT, IN, 32, N, K);", [("Salsa20", {})], "crypto_stream_salsa20_xor(", "crypto_stream_salsa20_xor")
S.add("hash_sha256", "  return crypto_hash_sha256(OUT, IN, 32);", [("SHA-256", {})], "crypto_hash_sha256(", "crypto_hash_sha256")
S.add("hash_sha512", "  return crypto_hash_sha512(OUT, IN, 32);", [("SHA-512", {})], "crypto_hash_sha512(", "crypto_hash_sha512")
S.add("generichash", "  return crypto_generichash(OUT, 32, IN, 32, NULL, 0);", [("BLAKE2b", {})], "crypto_generichash(", "crypto_generichash")
S.add("auth_hmacsha256", "  return crypto_auth_hmacsha256(OUT, IN, 32, K);", [("HMAC", {"hash": "SHA-256"}), ("SHA-256", {})], "crypto_auth_hmacsha256(", "crypto_auth_hmacsha256")
S.add("auth_hmacsha512", "  return crypto_auth_hmacsha512(OUT, IN, 32, K);", [("HMAC", {"hash": "SHA-512"}), ("SHA-512", {})], "crypto_auth_hmacsha512(", "crypto_auth_hmacsha512")
S.add("onetimeauth", "  return crypto_onetimeauth(OUT, IN, 32, K);", [("Poly1305", {})], "crypto_onetimeauth(", "crypto_onetimeauth")
S.add("shorthash", "  return crypto_shorthash(OUT, IN, 32, K);", [("SipHash", {})], "crypto_shorthash(", "crypto_shorthash")
S.add("pwhash_argon2id", "  return crypto_pwhash(OUT, 32, \"pw\", 2, N, crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE, crypto_pwhash_ALG_ARGON2ID13);", [("Argon2id", {})], "crypto_pwhash_ALG_ARGON2ID13", "crypto_pwhash")
S.add("pwhash_argon2i", "  return crypto_pwhash(OUT, 32, \"pw\", 2, N, crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE, crypto_pwhash_ALG_ARGON2I13);", [("Argon2i", {})], "crypto_pwhash_ALG_ARGON2I13", "crypto_pwhash")
S.add("pwhash_scrypt", "  return crypto_pwhash_scryptsalsa208sha256(OUT, 32, \"pw\", 2, N, crypto_pwhash_scryptsalsa208sha256_OPSLIMIT_INTERACTIVE, crypto_pwhash_scryptsalsa208sha256_MEMLIMIT_INTERACTIVE);", [("scrypt", {})], "crypto_pwhash_scryptsalsa208sha256(", "crypto_pwhash_scryptsalsa208sha256")
S.add("scalarmult_x25519", "  return crypto_scalarmult_curve25519_base(OUT, K);", [("X25519", {})], "crypto_scalarmult_curve25519_base(", "crypto_scalarmult_curve25519_base")
S.add("sign_ed25519", "  unsigned char pk[32], sk[64]; unsigned long long l; crypto_sign_keypair(pk, sk); return crypto_sign(OUT, &l, IN, 32, sk);", [("Ed25519", {})], "crypto_sign_keypair(", "crypto_sign_keypair")
S.add("box_x25519", "  unsigned char pk[32], sk[32]; crypto_box_keypair(pk, sk); return crypto_box_easy(OUT, IN, 32, N, pk, sk);", [("X25519", {}), ("XSalsa20-Poly1305", {})], "crypto_box_keypair(", "crypto_box_keypair")
S.add("randombytes", "  randombytes_buf(OUT, 32); return 0;", [("OS-RNG", {})], "randombytes_buf(", "randombytes_buf")
S.add("kdf_blake2b", "  return crypto_kdf_derive_from_key(OUT, 32, 1, \"BENCHCTX\", K);", [("BLAKE2b", {})], "crypto_kdf_derive_from_key(", "crypto_kdf_derive_from_key")

# =============================================================== libgcrypt 1.11 =========================================
G = Lib("libgcrypt", r'''
#include <stdio.h>
#include <string.h>
#include <gcrypt.h>
static unsigned char K[64] = {1,2,3}, IV[32], IN[64] = "benchmark benchmark benchmark", OUT[160];
static int gc_cipher(int algo, int mode, size_t klen) {
  gcry_cipher_hd_t h; gcry_check_version(NULL);
  if (gcry_cipher_open(&h, algo, mode, 0)) return 1;
  gcry_cipher_setkey(h, K, klen); gcry_cipher_setiv(h, IV, 16);
  int r = gcry_cipher_encrypt(h, OUT, 32, IN, 32); gcry_cipher_close(h); return r != 0;
}
static int gc_md(int algo) { gcry_check_version(NULL); gcry_md_hash_buffer(algo, OUT, IN, 32); return 0; }
static int gc_mac(int algo, size_t klen) {
  gcry_mac_hd_t h; gcry_check_version(NULL); if (gcry_mac_open(&h, algo, 0, NULL)) return 1;
  gcry_mac_setkey(h, K, klen); gcry_mac_write(h, IN, 32); size_t n = 64; int r = gcry_mac_read(h, OUT, &n); gcry_mac_close(h); return r != 0;
}
static int gc_genkey(const char *spec) {
  gcry_sexp_t p, k; gcry_check_version(NULL); if (gcry_sexp_new(&p, spec, 0, 1)) return 1;
  int r = gcry_pk_genkey(&k, p); gcry_sexp_release(p); return r != 0;
}
''', "-lgcrypt -lgpg-error")
for b, c in ((128, "AES128"), (192, "AES192"), (256, "AES256")):
    G.add(f"aes{b}_cbc", f"  return gc_cipher(GCRY_CIPHER_{c}, GCRY_CIPHER_MODE_CBC, {b // 8});", [(f"AES-{b}-CBC", {})], f"GCRY_CIPHER_{c}, GCRY_CIPHER_MODE_CBC", "gcry_cipher_open")
for b, c in ((128, "AES128"), (256, "AES256")):
    for m, mm in (("ecb", "ECB"), ("ctr", "CTR"), ("gcm", "GCM"), ("ccm", "CCM"), ("ocb", "OCB"), ("cfb", "CFB"), ("ofb", "OFB"), ("xts", "XTS"), ("siv", "SIV"), ("kw", "AESWRAP"), ("gcmsiv", "GCM_SIV")):
        alg = {"ecb": "ECB", "ctr": "CTR", "gcm": "GCM", "ccm": "CCM", "ocb": "OCB", "cfb": "CFB", "ofb": "OFB", "xts": "XTS", "siv": "SIV", "kw": "KW", "gcmsiv": "GCM-SIV"}[m]
        kl = b // 8 * (2 if m in ("xts", "siv") else 1)
        G.add(f"aes{b}_{m}", f"  return gc_cipher(GCRY_CIPHER_{c}, GCRY_CIPHER_MODE_{mm}, {kl});", [(f"AES-{b}-{alg}", {})], f"GCRY_CIPHER_{c}, GCRY_CIPHER_MODE_{mm}", "gcry_cipher_open")
for k, c, a, kl in [("chacha20", "CHACHA20", "ChaCha20", 32), ("salsa20", "SALSA20", "Salsa20", 32), ("serpent256", "SERPENT256", "Serpent", 32), ("twofish", "TWOFISH", "Twofish", 32),
                    ("blowfish", "BLOWFISH", "Blowfish", 16), ("camellia256", "CAMELLIA256", "Camellia-256", 32), ("cast5", "CAST5", "CAST5", 16), ("idea", "IDEA", "IDEA", 16),
                    ("rc2", "RFC2268_128", "RC2", 16), ("des3", "3DES", "3DES", 24), ("des", "DES", "DES", 8), ("seed", "SEED", "SEED", 16), ("arcfour", "ARCFOUR", "RC4", 16),
                    ("gost28147", "GOST28147", "GOST28147-89", 32), ("sm4", "SM4", "SM4", 16)]:
    mode = "STREAM" if k in ("chacha20", "salsa20", "arcfour") else "CBC"
    G.add(k, f"  return gc_cipher(GCRY_CIPHER_{c}, GCRY_CIPHER_MODE_{mode}, {kl});", [(a if a != "Camellia-256" else "Camellia-256-CBC", {"mode": "CBC"} if (mode == "CBC" and a in ("Serpent", "Twofish", "Blowfish", "CAST5", "IDEA", "RC2", "3DES", "DES", "SEED", "GOST28147-89", "SM4")) else {})], f"GCRY_CIPHER_{c}, GCRY_CIPHER_MODE_{mode}", "gcry_cipher_open")
G.add("chacha20_poly1305", "  return gc_cipher(GCRY_CIPHER_CHACHA20, GCRY_CIPHER_MODE_POLY1305, 32);", [("ChaCha20-Poly1305", {})], "GCRY_CIPHER_MODE_POLY1305", "gcry_cipher_open")
for k, c, a in [("md5", "MD5", "MD5"), ("sha1", "SHA1", "SHA-1"), ("sha224", "SHA224", "SHA-224"), ("sha256", "SHA256", "SHA-256"), ("sha384", "SHA384", "SHA-384"), ("sha512", "SHA512", "SHA-512"),
                ("sha512_256", "SHA512_256", "SHA-512/256"), ("sha3_256", "SHA3_256", "SHA3-256"), ("sha3_512", "SHA3_512", "SHA3-512"), ("shake128", "SHAKE128", "SHAKE128"), ("shake256", "SHAKE256", "SHAKE256"),
                ("blake2b", "BLAKE2B_512", "BLAKE2b"), ("blake2s", "BLAKE2S_256", "BLAKE2s"), ("rmd160", "RMD160", "RIPEMD-160"), ("whirlpool", "WHIRLPOOL", "Whirlpool"), ("md4", "MD4", "MD4"),
                ("stribog256", "STRIBOG256", "Streebog-256"), ("stribog512", "STRIBOG512", "Streebog-512"), ("gostr3411", "GOSTR3411_94", "GOST-R-34.11-94"), ("tiger", "TIGER", "Tiger"), ("sm3", "SM3", "SM3")]:
    G.add(f"md_{k}", f"  return gc_md(GCRY_MD_{c});", [(a, {})], f"GCRY_MD_{c}", "gcry_md_hash_buffer")
for k, c, a, h in [("sha256", "HMAC_SHA256", "SHA-256", 1), ("sha512", "HMAC_SHA512", "SHA-512", 1), ("sha1", "HMAC_SHA1", "SHA-1", 1), ("md5", "HMAC_MD5", "MD5", 1), ("sha3_256", "HMAC_SHA3_256", "SHA3-256", 1)]:
    G.add(f"hmac_{k}", f"  return gc_mac(GCRY_MAC_{c}, 32);", [("HMAC", {"hash": a}), (a, {})], f"GCRY_MAC_{c}", "gcry_mac_open")
G.add("cmac_aes", "  return gc_mac(GCRY_MAC_CMAC_AES, 16);", [("CMAC", {"cipher": "AES-128"})], "GCRY_MAC_CMAC_AES", "gcry_mac_open")
G.add("gmac_aes", "  return gc_mac(GCRY_MAC_GMAC_AES, 16);", [("GMAC", {})], "GCRY_MAC_GMAC_AES", "gcry_mac_open")
G.add("poly1305_mac", "  return gc_mac(GCRY_MAC_POLY1305, 32);", [("Poly1305", {})], "GCRY_MAC_POLY1305", "gcry_mac_open")
G.add("pbkdf2_sha256", "  return gcry_kdf_derive(\"pw\", 2, GCRY_KDF_PBKDF2, GCRY_MD_SHA256, \"saltsalt\", 8, 10000, 32, OUT);", [("PBKDF2", {"hash": "SHA-256"}), ("SHA-256", {})], "gcry_kdf_derive(\"pw\", 2, GCRY_KDF_PBKDF2, GCRY_MD_SHA256", "gcry_kdf_derive")
G.add("scrypt", "  return gcry_kdf_derive(\"pw\", 2, GCRY_KDF_SCRYPT, 16384, \"saltsalt\", 8, 1, 32, OUT);", [("scrypt", {})], "GCRY_KDF_SCRYPT", "gcry_kdf_derive")
G.add("argon2id", "  unsigned long p[4] = {32, 3, 32, 1}; gcry_kdf_hd_t h; return gcry_kdf_open(&h, GCRY_KDF_ARGON2, GCRY_KDF_ARGON2ID, p, 4, \"pw\", 2, \"saltsalt\", 8, NULL, 0, NULL, 0) != 0;", [("Argon2id", {})], "GCRY_KDF_ARGON2ID", "gcry_kdf_open")
for b in (1024, 2048, 3072, 4096):
    G.add(f"rsa{b}_genkey", f"  return gc_genkey(\"(genkey (rsa (nbits 4:{b})))\");", [("RSA", {"key_bits": b})], f"(genkey (rsa (nbits 4:{b})))", "gcry_pk_genkey")
for k, spec, cname in [("p256", "NIST P-256", "secp256r1"), ("p384", "NIST P-384", "secp384r1"), ("p521", "NIST P-521", "secp521r1"), ("k256", "secp256k1", "secp256k1"), ("bp256", "brainpoolP256r1", "brainpoolP256r1")]:
    G.add(f"ecc_{k}", f"  return gc_genkey(\"(genkey (ecc (curve \\\"{spec}\\\")))\");", [("ECDSA", {"curve": cname}), (cname, {})], f"(curve \\\"{spec}\\\")", "gcry_pk_genkey")
G.add("ed25519", "  return gc_genkey(\"(genkey (ecc (curve \\\"Ed25519\\\") (flags eddsa)))\");", [("Ed25519", {})], "(curve \\\"Ed25519\\\")", "gcry_pk_genkey")
G.add("x25519", "  return gc_genkey(\"(genkey (ecc (curve \\\"Curve25519\\\") (flags djb-tweak)))\");", [("X25519", {})], "(curve \\\"Curve25519\\\")", "gcry_pk_genkey")
G.add("dsa2048", "  return gc_genkey(\"(genkey (dsa (nbits 4:2048)))\");", [("DSA", {"key_bits": 2048})], "(genkey (dsa (nbits 4:2048)))", "gcry_pk_genkey")
G.add("randomize", "  gcry_check_version(NULL); gcry_randomize(OUT, 32, GCRY_STRONG_RANDOM); return 0;", [("OS-RNG", {})], "gcry_randomize(", "gcry_randomize")

# =============================================================== Nettle 3.10 ============================================
N = Lib("nettle", r'''
#include <stdio.h>
#include <string.h>
#include <nettle/aes.h>
#include <nettle/cbc.h>
#include <nettle/ctr.h>
#include <nettle/gcm.h>
#include <nettle/ccm.h>
#include <nettle/chacha.h>
#include <nettle/chacha-poly1305.h>
#include <nettle/salsa20.h>
#include <nettle/camellia.h>
#include <nettle/serpent.h>
#include <nettle/twofish.h>
#include <nettle/blowfish.h>
#include <nettle/cast128.h>
#include <nettle/des.h>
#include <nettle/arcfour.h>
#include <nettle/arctwo.h>
#include <nettle/md5.h>
#include <nettle/md4.h>
#include <nettle/sha1.h>
#include <nettle/sha2.h>
#include <nettle/sha3.h>
#include <nettle/ripemd160.h>
#include <nettle/gosthash94.h>
#include <nettle/streebog.h>
#include <nettle/hmac.h>
#include <nettle/cmac.h>
#include <nettle/poly1305.h>
#include <nettle/pbkdf2.h>
#include <nettle/siv-cmac.h>
#include <nettle/curve25519.h>
#include <nettle/ed25519.h>
#include <nettle/yarrow.h>
static uint8_t K[64] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32}, IV[32], IN[64] = "benchmark benchmark benchmark", OUT[160];
''', "-lnettle", inc=[])
for b in (128, 192, 256):
    N.add(f"aes{b}_cbc", f"  struct aes{b}_ctx c; aes{b}_set_encrypt_key(&c, K); CBC_CTX(struct aes{b}_ctx, AES_BLOCK_SIZE) x; CBC_SET_IV(&x, IV); x.ctx = c; CBC_ENCRYPT(&x, aes{b}_encrypt, 32, OUT, IN); return 0;", [(f"AES-{b}-CBC", {})], f"aes{b}_set_encrypt_key(&c, K)", f"aes{b}_set_encrypt_key")
    N.add(f"aes{b}_ctr", f"  struct aes{b}_ctx c; uint8_t ctr[16] = {{0}}; aes{b}_set_encrypt_key(&c, K); ctr_crypt(&c, (nettle_cipher_func *)aes{b}_encrypt, 16, ctr, 32, OUT, IN); return 0;", [(f"AES-{b}-CTR", {})], f"aes{b}_set_encrypt_key(&c, K)", f"aes{b}_set_encrypt_key")
for b in (128, 256):
    N.add(f"aes{b}_gcm", f"  struct gcm_aes{b}_ctx c; gcm_aes{b}_set_key(&c, K); gcm_aes{b}_set_iv(&c, 12, IV); gcm_aes{b}_encrypt(&c, 32, OUT, IN); gcm_aes{b}_digest(&c, 16, OUT + 64); return 0;", [(f"AES-{b}-GCM", {})], f"gcm_aes{b}_set_key(&c, K)", f"gcm_aes{b}_set_key")
    N.add(f"aes{b}_ccm", f"  struct ccm_aes{b}_ctx c; ccm_aes{b}_set_key(&c, K); ccm_aes{b}_encrypt_message(&c, 12, IV, 0, NULL, 16, 32 + 16, OUT, IN); return 0;", [(f"AES-{b}-CCM", {})], f"ccm_aes{b}_set_key(&c, K)", f"ccm_aes{b}_set_key")
N.add("chacha20", "  struct chacha_ctx c; chacha_set_key(&c, K); chacha_set_nonce(&c, IV); chacha_crypt(&c, 32, OUT, IN); return 0;", [("ChaCha20", {})], "chacha_set_key(&c, K)", "chacha_set_key")
N.add("chacha20_poly1305", "  struct chacha_poly1305_ctx c; chacha_poly1305_set_key(&c, K); chacha_poly1305_set_nonce(&c, IV); chacha_poly1305_encrypt(&c, 32, OUT, IN); return 0;", [("ChaCha20-Poly1305", {})], "chacha_poly1305_set_key(&c, K)", "chacha_poly1305_set_key")
N.add("salsa20", "  struct salsa20_ctx c; salsa20_256_set_key(&c, K); salsa20_set_nonce(&c, IV); salsa20_crypt(&c, 32, OUT, IN); return 0;", [("Salsa20", {})], "salsa20_256_set_key(&c, K)", "salsa20_256_set_key")
N.add("camellia256_cbc", "  struct camellia256_ctx c; camellia256_set_encrypt_key(&c, K); camellia256_crypt(&c, 16, OUT, IN); return 0;", [("Camellia-256", {})], "camellia256_set_encrypt_key(&c, K)", "camellia256_set_encrypt_key")
N.add("serpent256", "  struct serpent_ctx c; serpent256_set_key(&c, K); serpent_encrypt(&c, 16, OUT, IN); return 0;", [("Serpent", {})], "serpent256_set_key(&c, K)", "serpent256_set_key")
N.add("twofish256", "  struct twofish_ctx c; twofish256_set_key(&c, K); twofish_encrypt(&c, 16, OUT, IN); return 0;", [("Twofish", {})], "twofish256_set_key(&c, K)", "twofish256_set_key")
N.add("blowfish", "  struct blowfish_ctx c; blowfish_set_key(&c, 16, K); blowfish_encrypt(&c, 8, OUT, IN); return 0;", [("Blowfish", {})], "blowfish_set_key(&c, 16, K)", "blowfish_set_key")
N.add("cast128", "  struct cast128_ctx c; cast128_set_key(&c, 16, K); cast128_encrypt(&c, 8, OUT, IN); return 0;", [("CAST5", {})], "cast128_set_key(&c, 16, K)", "cast128_set_key")
N.add("des3", "  struct des3_ctx c; des3_set_key(&c, K); des3_encrypt(&c, 8, OUT, IN); return 0;", [("3DES", {})], "des3_set_key(&c, K)", "des3_set_key")
N.add("des", "  struct des_ctx c; des_set_key(&c, K); des_encrypt(&c, 8, OUT, IN); return 0;", [("DES", {})], "des_set_key(&c, K)", "des_set_key")
N.add("arcfour", "  struct arcfour_ctx c; arcfour_set_key(&c, 16, K); arcfour_crypt(&c, 32, OUT, IN); return 0;", [("RC4", {})], "arcfour_set_key(&c, 16, K)", "arcfour_set_key")
N.add("arctwo", "  struct arctwo_ctx c; arctwo_set_key(&c, 16, K); arctwo_encrypt(&c, 8, OUT, IN); return 0;", [("RC2", {})], "arctwo_set_key(&c, 16, K)", "arctwo_set_key")
for k, init, a in [("md5", "md5", "MD5"), ("md4", "md4", "MD4"), ("sha1", "sha1", "SHA-1"), ("sha224", "sha224", "SHA-224"), ("sha256", "sha256", "SHA-256"), ("sha384", "sha384", "SHA-384"),
                   ("sha512", "sha512", "SHA-512"), ("sha512_256", "sha512_256", "SHA-512/256"), ("sha3_256", "sha3_256", "SHA3-256"), ("sha3_512", "sha3_512", "SHA3-512"), ("ripemd160", "ripemd160", "RIPEMD-160"),
                   ("gosthash94", "gosthash94", "GOST-R-34.11-94"), ("streebog256", "streebog256", "Streebog-256"), ("streebog512", "streebog512", "Streebog-512")]:
    dl = {"md5": 16, "md4": 16, "sha1": 20, "sha224": 28, "sha256": 32, "sha384": 48, "sha512": 64, "sha512_256": 32, "sha3_256": 32, "sha3_512": 64, "ripemd160": 20, "gosthash94": 32, "streebog256": 32, "streebog512": 64}[init]
    N.add(k, f"  struct {init}_ctx c; {init}_init(&c); {init}_update(&c, 32, IN); {init}_digest(&c, {dl}, OUT); return 0;", [(a, {})], f"{init}_init(&c)", f"{init}_init")
for k, a, dl in [("sha256", "SHA-256", 32), ("sha512", "SHA-512", 64), ("sha1", "SHA-1", 20), ("md5", "MD5", 16)]:
    N.add(f"hmac_{k}", f"  struct hmac_{k}_ctx c; hmac_{k}_set_key(&c, 16, K); hmac_{k}_update(&c, 32, IN); hmac_{k}_digest(&c, {dl}, OUT); return 0;", [("HMAC", {"hash": a}), (a, {})], f"hmac_{k}_set_key(&c, 16, K)", f"hmac_{k}_set_key")
N.add("cmac_aes128", "  struct cmac_aes128_ctx c; cmac_aes128_set_key(&c, K); cmac_aes128_update(&c, 32, IN); cmac_aes128_digest(&c, 16, OUT); return 0;", [("CMAC", {"cipher": "AES-128"})], "cmac_aes128_set_key(&c, K)", "cmac_aes128_set_key")
N.add("siv_cmac_aes128", "  struct siv_cmac_aes128_ctx c; siv_cmac_aes128_set_key(&c, K); siv_cmac_aes128_encrypt_message(&c, 12, IV, 0, NULL, 32 + 16, OUT, IN); return 0;", [("AES-128-SIV", {})], "siv_cmac_aes128_set_key(&c, K)", "siv_cmac_aes128_set_key")
N.add("pbkdf2_sha256", "  struct hmac_sha256_ctx c; hmac_sha256_set_key(&c, 2, (const uint8_t *)\"pw\"); PBKDF2_HMAC_SHA256(&c, 10000, 8, (const uint8_t *)\"saltsalt\", 32, OUT); return 0;" if False else
      "  pbkdf2_hmac_sha256(2, (const uint8_t *)\"pw\", 10000, 8, (const uint8_t *)\"saltsalt\", 32, OUT); return 0;", [("PBKDF2", {"hash": "SHA-256"}), ("SHA-256", {})], "pbkdf2_hmac_sha256(", "pbkdf2_hmac_sha256")
N.add("x25519", "  curve25519_mul_g(OUT, K); return 0;", [("X25519", {})], "curve25519_mul_g(", "curve25519_mul_g")
N.add("ed25519", "  uint8_t pk[32], sig[64]; ed25519_sha512_public_key(pk, K); ed25519_sha512_sign(pk, K, 32, IN, sig); return 0;", [("Ed25519", {})], "ed25519_sha512_sign(", "ed25519_sha512_sign")
N.add("yarrow_rng", "  struct yarrow256_ctx c; yarrow256_init(&c, 0, NULL); yarrow256_seed(&c, 32, K); yarrow256_random(&c, 32, OUT); return 0;", [("Yarrow", {}), ("SHA-256", {}), ("AES-256", {})], "yarrow256_init(&c, 0, NULL)", "yarrow256_init")

# =============================================================== LibTomCrypt 1.18 ========================================
T = Lib("libtomcrypt", r'''
#include <stdio.h>
#include <string.h>
#include <tomcrypt.h>
static unsigned char K[64] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32}, IV[32], IN[64] = "benchmark benchmark benchmark", OUT[160];
static int tc_ecb(const struct ltc_cipher_descriptor *d, int klen) {
  symmetric_key sk; int r = d->setup(K, klen, 0, &sk); if (r != CRYPT_OK) return 1; d->ecb_encrypt(IN, OUT, &sk); return 0;
}
static int tc_hash(const struct ltc_hash_descriptor *d) { hash_state hs; d->init(&hs); d->process(&hs, IN, 32); d->done(&hs, OUT); return 0; }
''', "-ltomcrypt -ltommath", inc=["include"], defs=["-DUSE_LTM", "-DLTM_DESC"])
for k, d, kl, a in [("aes128", "aes_desc", 16, "AES-128"), ("aes256", "aes_desc", 32, "AES-256"), ("twofish", "twofish_desc", 32, "Twofish"), ("blowfish", "blowfish_desc", 16, "Blowfish"),
                    ("des3", "des3_desc", 24, "3DES"), ("des", "des_desc", 8, "DES"), ("cast5", "cast5_desc", 16, "CAST5"), ("rc2", "rc2_desc", 16, "RC2"), ("camellia", "camellia_desc", 32, "Camellia-256"),
                    ("seed", "kseed_desc", 16, "SEED")]:
    T.add(f"ecb_{k}", f"  return tc_ecb(&{d}, {kl});", [(a + ("-ECB" if a in ("AES-128", "AES-256", "Camellia-256") else ""), {} if a in ("AES-128", "AES-256", "Camellia-256") else {"mode": "ECB"})], f"tc_ecb(&{d}, {kl})", d)
for k, d, a in [("md5", "md5_desc", "MD5"), ("md4", "md4_desc", "MD4"), ("sha1", "sha1_desc", "SHA-1"), ("sha224", "sha224_desc", "SHA-224"), ("sha256", "sha256_desc", "SHA-256"), ("sha384", "sha384_desc", "SHA-384"),
                ("sha512", "sha512_desc", "SHA-512"), ("sha3_256", "sha3_256_desc", "SHA3-256"), ("sha3_512", "sha3_512_desc", "SHA3-512"), ("ripemd160", "rmd160_desc", "RIPEMD-160"),
                ("whirlpool", "whirlpool_desc", "Whirlpool"), ("blake2b", "blake2b_512_desc", "BLAKE2b"), ("blake2s", "blake2s_256_desc", "BLAKE2s"), ("tiger", "tiger_desc", "Tiger")]:
    T.add(f"hash_{k}", f"  return tc_hash(&{d});", [(a, {})], f"tc_hash(&{d})", d)
T.add("chacha20poly1305", "  unsigned long tl = 16; unsigned char tag[16]; return chacha20poly1305_memory(K, 32, IV, 12, NULL, 0, IN, 32, OUT, OUT + 64, tag, &tl, CHACHA20POLY1305_ENCRYPT) != CRYPT_OK;", [("ChaCha20-Poly1305", {})], "chacha20poly1305_memory(", "chacha20poly1305_memory")
T.add("salsa20", "  salsa20_state s; salsa20_setup(&s, K, 32, 20); salsa20_ivctr64(&s, IV, 8, 0); return salsa20_crypt(&s, IN, 32, OUT) != CRYPT_OK;", [("Salsa20", {})], "salsa20_setup(&s, K, 32, 20)", "salsa20_setup")
T.add("rc4", "  rc4_stream_state s; rc4_stream_setup(&s, K, 16); return rc4_stream_crypt(&s, IN, 32, OUT) != CRYPT_OK;", [("RC4", {})], "rc4_stream_setup(&s, K, 16)", "rc4_stream_setup")
T.add("hmac_sha256", "  unsigned long n = 32; int h = register_hash(&sha256_desc); return hmac_memory(h, K, 16, IN, 32, OUT, &n) != CRYPT_OK;", [("HMAC", {"hash": "SHA-256"}), ("SHA-256", {})], "register_hash(&sha256_desc)", "hmac_memory")
T.add("pbkdf2_sha256", "  unsigned long n = 32; int h = register_hash(&sha256_desc); return pkcs_5_alg2(K, 16, IV, 8, 10000, h, OUT, &n) != CRYPT_OK;", [("PBKDF2", {"hash": "SHA-256"}), ("SHA-256", {})], "pkcs_5_alg2(", "pkcs_5_alg2")
T.add("rsa2048_keygen", "  prng_state p; rsa_key k; ltc_mp = ltm_desc; register_prng(&sprng_desc); int r = rsa_make_key(&p, find_prng(\"sprng\"), 2048 / 8, 65537, &k); return r != CRYPT_OK;", [("RSA", {"key_bits": 2048}), ("OS-RNG", {})], "rsa_make_key(&p, find_prng(\"sprng\"), 2048 / 8, 65537, &k)", "rsa_make_key")
T.add("rsa1024_keygen", "  prng_state p; rsa_key k; ltc_mp = ltm_desc; register_prng(&sprng_desc); int r = rsa_make_key(&p, find_prng(\"sprng\"), 1024 / 8, 65537, &k); return r != CRYPT_OK;", [("RSA", {"key_bits": 1024}), ("OS-RNG", {})], "rsa_make_key(&p, find_prng(\"sprng\"), 1024 / 8, 65537, &k)", "rsa_make_key")
T.add("ecc_p256", "  prng_state p; ecc_key k; ltc_mp = ltm_desc; register_prng(&sprng_desc); int r = ecc_make_key(&p, find_prng(\"sprng\"), 32, &k); return r != CRYPT_OK;", [("ECDSA", {"curve": "secp256r1"}), ("secp256r1", {}), ("OS-RNG", {})], "ecc_make_key(&p, find_prng(\"sprng\"), 32, &k)", "ecc_make_key")
T.add("ed25519", "  prng_state p; curve25519_key k; register_prng(&sprng_desc); int r = ed25519_make_key(&p, find_prng(\"sprng\"), &k); return r != CRYPT_OK;", [("Ed25519", {}), ("OS-RNG", {})], "ed25519_make_key(", "ed25519_make_key")
T.add("x25519", "  prng_state p; curve25519_key k; register_prng(&sprng_desc); int r = x25519_make_key(&p, find_prng(\"sprng\"), &k); return r != CRYPT_OK;", [("X25519", {}), ("OS-RNG", {})], "x25519_make_key(", "x25519_make_key")
T.add("dsa_2048", "  prng_state p; dsa_key k; ltc_mp = ltm_desc; register_prng(&sprng_desc); int r = dsa_make_key(&p, find_prng(\"sprng\"), 28, 256, &k); return r != CRYPT_OK;", [("DSA", {"key_bits": 2048}), ("OS-RNG", {})], "dsa_make_key(&p, find_prng(\"sprng\"), 28, 256, &k)", "dsa_make_key")

# =============================================================== Monocypher 4 ============================================
Mo = Lib("monocypher", "#include <stdio.h>\n#include <string.h>\n#include \"monocypher.h\"\n#include \"monocypher-ed25519.h\"\nstatic uint8_t K[32] = {1,2,3}, N[24], IN[64] = \"benchmark benchmark\", OUT[96], TAG[16];\nstatic uint8_t WA[1024 * 8];\n", "-lmonocypher", inc=["include"])
Mo.add("aead_xchacha20poly1305", "  crypto_aead_lock(OUT, TAG, K, N, NULL, 0, IN, 32); return 0;", [("XChaCha20-Poly1305", {})], "crypto_aead_lock(", "crypto_aead_lock")
Mo.add("blake2b", "  crypto_blake2b(OUT, 64, IN, 32); return 0;", [("BLAKE2b", {})], "crypto_blake2b(", "crypto_blake2b")
Mo.add("argon2", "  crypto_argon2_config c = {CRYPTO_ARGON2_ID, 8, 3, 1}; crypto_argon2_inputs i = {IN, N, 8, 8}; crypto_argon2_extras e = {0}; crypto_argon2(OUT, 32, WA, c, i, e); return 0;", [("Argon2id", {})], "CRYPTO_ARGON2_ID", "crypto_argon2")
Mo.add("x25519", "  crypto_x25519_public_key(OUT, K); return 0;", [("X25519", {})], "crypto_x25519_public_key(", "crypto_x25519_public_key")
Mo.add("eddsa_blake2b", "  uint8_t sk[64], pk[32]; crypto_eddsa_key_pair(sk, pk, K); crypto_eddsa_sign(OUT, sk, IN, 32); return 0;", [("EdDSA", {})], "crypto_eddsa_sign(", "crypto_eddsa_sign")
Mo.add("ed25519_sha512", "  uint8_t sk[64], pk[32]; crypto_ed25519_key_pair(sk, pk, K); crypto_ed25519_sign(OUT, sk, IN, 32); return 0;", [("Ed25519", {}), ("SHA-512", {})], "crypto_ed25519_sign(", "crypto_ed25519_sign")
Mo.add("sha512", "  crypto_sha512(OUT, IN, 32); return 0;", [("SHA-512", {})], "crypto_sha512(", "crypto_sha512")
Mo.add("poly1305", "  crypto_poly1305(TAG, IN, 32, K); return 0;", [("Poly1305", {})], "crypto_poly1305(", "crypto_poly1305")
Mo.add("chacha20", "  crypto_chacha20_djb(OUT, IN, 32, K, N, 0); return 0;", [("ChaCha20", {})], "crypto_chacha20_djb(", "crypto_chacha20_djb")

# =============================================================== BLAKE3 / Argon2 ========================================
B3 = Lib("blake3", "#include <stdio.h>\n#include <string.h>\n#include <blake3.h>\n", "-lblake3", inc=["include"])
B3.add("hash", "  blake3_hasher h; uint8_t out[32]; blake3_hasher_init(&h); blake3_hasher_update(&h, \"benchmark\", 9); blake3_hasher_finalize(&h, out, 32); return out[0] == 255;", [("BLAKE3", {})], "blake3_hasher_init(&h)", "blake3_hasher_init")
B3.add("keyed", "  blake3_hasher h; uint8_t out[32], key[32] = {1}; blake3_hasher_init_keyed(&h, key); blake3_hasher_update(&h, \"benchmark\", 9); blake3_hasher_finalize(&h, out, 32); return out[0] == 255;", [("BLAKE3", {})], "blake3_hasher_init_keyed(&h, key)", "blake3_hasher_init_keyed")
A2 = Lib("argon2", "#include <stdio.h>\n#include <string.h>\n#include <argon2.h>\n", "-largon2 -lpthread", inc=["include"])
A2.add("argon2id", "  uint8_t o[32]; return argon2id_hash_raw(2, 1 << 12, 1, \"pw\", 2, \"saltsalt\", 8, o, 32);", [("Argon2id", {})], "argon2id_hash_raw(", "argon2id_hash_raw")
A2.add("argon2i", "  uint8_t o[32]; return argon2i_hash_raw(2, 1 << 12, 1, \"pw\", 2, \"saltsalt\", 8, o, 32);", [("Argon2i", {})], "argon2i_hash_raw(", "argon2i_hash_raw")
A2.add("argon2d", "  uint8_t o[32]; return argon2d_hash_raw(2, 1 << 12, 1, \"pw\", 2, \"saltsalt\", 8, o, 32);", [("Argon2d", {})], "argon2d_hash_raw(", "argon2d_hash_raw")

# =============================================================== liboqs 0.11 ============================================
Q = Lib("liboqs", "#include <stdio.h>\n#include <string.h>\n#include <oqs/oqs.h>\nstatic int oqs_kem(const char *n) { OQS_KEM *k = OQS_KEM_new(n); if (!k) return 1; uint8_t *pk = malloc(k->length_public_key), *sk = malloc(k->length_secret_key); int r = OQS_KEM_keypair(k, pk, sk); free(pk); free(sk); OQS_KEM_free(k); return r != OQS_SUCCESS; }\nstatic int oqs_sig(const char *n) { OQS_SIG *s = OQS_SIG_new(n); if (!s) return 1; uint8_t *pk = malloc(s->length_public_key), *sk = malloc(s->length_secret_key); int r = OQS_SIG_keypair(s, pk, sk); free(pk); free(sk); OQS_SIG_free(s); return r != OQS_SUCCESS; }\n", "-loqs -lpthread -lm", inc=["include"])
for n, a in [("512", "ML-KEM-512"), ("768", "ML-KEM-768"), ("1024", "ML-KEM-1024")]:
    Q.add(f"ml_kem_{n}", f"  return oqs_kem(OQS_KEM_alg_ml_kem_{n});", [(a, {})], f"OQS_KEM_alg_ml_kem_{n}", "OQS_KEM_new")
    Q.add(f"kyber_{n}", f"  return oqs_kem(OQS_KEM_alg_kyber_{n});", [(f"Kyber-{n}", {})], f"OQS_KEM_alg_kyber_{n}", "OQS_KEM_new")
for n, a in [("44", "ML-DSA-44"), ("65", "ML-DSA-65"), ("87", "ML-DSA-87")]:
    Q.add(f"ml_dsa_{n}", f"  return oqs_sig(OQS_SIG_alg_ml_dsa_{n});", [(a, {})], f"OQS_SIG_alg_ml_dsa_{n}", "OQS_SIG_new")
Q.add("falcon_512", "  return oqs_sig(OQS_SIG_alg_falcon_512);", [("Falcon-512", {})], "OQS_SIG_alg_falcon_512", "OQS_SIG_new")
Q.add("falcon_1024", "  return oqs_sig(OQS_SIG_alg_falcon_1024);", [("Falcon-1024", {})], "OQS_SIG_alg_falcon_1024", "OQS_SIG_new")
Q.add("sphincs_sha2_128s", "  return oqs_sig(OQS_SIG_alg_sphincs_sha2_128s_simple);", [("SLH-DSA-SHA2-128s", {})], "OQS_SIG_alg_sphincs_sha2_128s_simple", "OQS_SIG_new")
Q.add("sphincs_shake_256f", "  return oqs_sig(OQS_SIG_alg_sphincs_shake_256f_simple);", [("SLH-DSA-SHAKE-256f", {})], "OQS_SIG_alg_sphincs_shake_256f_simple", "OQS_SIG_new")
Q.add("frodokem_640_aes", "  return oqs_kem(OQS_KEM_alg_frodokem_640_aes);", [("FrodoKEM", {})], "OQS_KEM_alg_frodokem_640_aes", "OQS_KEM_new")
Q.add("mceliece_348864", "  return oqs_kem(OQS_KEM_alg_classic_mceliece_348864);", [("Classic-McEliece", {})], "OQS_KEM_alg_classic_mceliece_348864", "OQS_KEM_new")
