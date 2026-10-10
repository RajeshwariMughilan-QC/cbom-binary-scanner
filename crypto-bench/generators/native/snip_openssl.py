"""OpenSSL-API snippets (OpenSSL 1.1.1 / 3.x / LibreSSL).  Each snippet is a C function run_<key>() that really
calls the primitive with fixed parameters, plus the ground-truth findings that call implies.  Snippets that a
given library does not provide fail to compile and are skipped for that library (the build log records it).
"""
PRE = r'''
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/cmac.h>
#include <openssl/rsa.h>
#include <openssl/dsa.h>
#include <openssl/dh.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/ecdh.h>
#include <openssl/bn.h>
#include <openssl/rand.h>
#include <openssl/obj_mac.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/kdf.h>
#include <openssl/pem.h>

static int ossl_cipher(const EVP_CIPHER *c) {
  unsigned char key[64], iv[32], in[48], out[96]; int l = 0, t = 0, i;
  for (i = 0; i < 64; i++) key[i] = (unsigned char)(i * 7 + 1);
  for (i = 0; i < 32; i++) iv[i] = (unsigned char)i;
  memset(in, 'A', sizeof in);
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!c || !ctx) return 1;
  if (EVP_EncryptInit_ex(ctx, c, NULL, key, iv) != 1) { EVP_CIPHER_CTX_free(ctx); return 1; }
  EVP_EncryptUpdate(ctx, out, &l, in, 32); t = l;
  EVP_EncryptFinal_ex(ctx, out + t, &l);
  EVP_CIPHER_CTX_free(ctx);
  return 0;
}
static int ossl_md(const EVP_MD *m) {
  unsigned char d[64]; unsigned n = 0;
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (!m || !ctx) return 1;
  EVP_DigestInit_ex(ctx, m, NULL);
  EVP_DigestUpdate(ctx, "benchmark", 9);
  EVP_DigestFinal_ex(ctx, d, &n);
  EVP_MD_CTX_free(ctx);
  return (int)n == 0;
}
static int ossl_hmac(const EVP_MD *m) {
  unsigned char d[64]; unsigned n = 0;
  return HMAC(m, "0123456789abcdef", 16, (const unsigned char *)"benchmark", 9, d, &n) == NULL;
}
static int ossl_rsa_keygen(int bits) {
  RSA *r = RSA_new(); BIGNUM *e = BN_new(); BN_set_word(e, 65537);
  int ok = RSA_generate_key_ex(r, bits, e, NULL);
  BN_free(e); RSA_free(r); return ok != 1;
}
static int ossl_ec_sign(int nid) {
  EC_KEY *k = EC_KEY_new_by_curve_name(nid); unsigned char h[32] = {1}; ECDSA_SIG *s;
  if (!k || !EC_KEY_generate_key(k)) return 1;
  s = ECDSA_do_sign(h, sizeof h, k); ECDSA_SIG_free(s); EC_KEY_free(k); return 0;
}
static int ossl_ecdh(int nid) {
  EC_KEY *a = EC_KEY_new_by_curve_name(nid), *b = EC_KEY_new_by_curve_name(nid); unsigned char s[80];
  if (!a || !b || !EC_KEY_generate_key(a) || !EC_KEY_generate_key(b)) return 1;
  int n = ECDH_compute_key(s, sizeof s, EC_KEY_get0_public_key(b), a, NULL);
  EC_KEY_free(a); EC_KEY_free(b); return n <= 0;
}
static int ossl_pkey_gen(int id, int sign) {
  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(id, NULL); EVP_PKEY *k = NULL;
  if (!c || EVP_PKEY_keygen_init(c) <= 0 || EVP_PKEY_keygen(c, &k) <= 0) return 1;
  if (sign) {
    EVP_MD_CTX *m = EVP_MD_CTX_new(); size_t n = 0; unsigned char sig[200];
    EVP_DigestSignInit(m, NULL, NULL, NULL, k); n = sizeof sig; EVP_DigestSign(m, sig, &n, (const unsigned char *)"msg", 3); EVP_MD_CTX_free(m);
  }
  EVP_PKEY_free(k); EVP_PKEY_CTX_free(c); return 0;
}
static int ossl_pkey_derive(int id) {
  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(id, NULL); EVP_PKEY *a = NULL, *b = NULL; unsigned char s[64]; size_t n = sizeof s;
  if (!c || EVP_PKEY_keygen_init(c) <= 0 || EVP_PKEY_keygen(c, &a) <= 0 || EVP_PKEY_keygen(c, &b) <= 0) return 1;
  EVP_PKEY_CTX *d = EVP_PKEY_CTX_new(a, NULL);
  EVP_PKEY_derive_init(d); EVP_PKEY_derive_set_peer(d, b); EVP_PKEY_derive(d, s, &n);
  EVP_PKEY_CTX_free(d); EVP_PKEY_free(a); EVP_PKEY_free(b); EVP_PKEY_CTX_free(c); return 0;
}
'''

# key -> (body, [ (algorithm, params) ], reference-expression for the linked-only variant, call-expression (for evidence), needs)
S = {}


def add(key, body, gt, call, ref=None, needs=()):
    S[key] = dict(body=body, gt=gt, call=call, ref=ref or call.split("(")[0], needs=set(needs))


def cipher(key, fn, alg, needs=()):
    add(key, f"  return ossl_cipher({fn}());", [(alg, {})], f"{fn}()", fn, needs)


def md(key, fn, alg, needs=()):
    add(key, f"  return ossl_md({fn}());", [(alg, {})], f"{fn}()", fn, needs)


for b in (128, 192, 256):
    cipher(f"aes{b}_cbc", f"EVP_aes_{b}_cbc", f"AES-{b}-CBC")
for b in (128, 256):
    cipher(f"aes{b}_ecb", f"EVP_aes_{b}_ecb", f"AES-{b}-ECB")
    cipher(f"aes{b}_ctr", f"EVP_aes_{b}_ctr", f"AES-{b}-CTR")
    cipher(f"aes{b}_gcm", f"EVP_aes_{b}_gcm", f"AES-{b}-GCM")
    cipher(f"aes{b}_cfb", f"EVP_aes_{b}_cfb128", f"AES-{b}-CFB")
    cipher(f"aes{b}_ofb", f"EVP_aes_{b}_ofb", f"AES-{b}-OFB")
    cipher(f"aes{b}_ccm", f"EVP_aes_{b}_ccm", f"AES-{b}-CCM", ["noLibre"])
    cipher(f"aes{b}_xts", f"EVP_aes_{b}_xts", f"AES-{b}-XTS", ["noLibre"])
    cipher(f"aes{b}_ocb", f"EVP_aes_{b}_ocb", f"AES-{b}-OCB", ["ossl1+", "noLibre"])
    cipher(f"aes{b}_wrap", f"EVP_aes_{b}_wrap", f"AES-{b}-KW")
cipher("chacha20", "EVP_chacha20", "ChaCha20", ["noLibre"])
cipher("chacha20_poly1305", "EVP_chacha20_poly1305", "ChaCha20-Poly1305")
cipher("des_ede3_cbc", "EVP_des_ede3_cbc", "3DES-CBC")
cipher("des_cbc", "EVP_des_cbc", "DES-CBC")
cipher("des_ecb", "EVP_des_ecb", "DES-ECB")
cipher("bf_cbc", "EVP_bf_cbc", "Blowfish-CBC")
cipher("cast5_cbc", "EVP_cast5_cbc", "CAST5-CBC")
cipher("rc2_cbc", "EVP_rc2_cbc", "RC2-CBC")
cipher("rc4", "EVP_rc4", "RC4")
cipher("idea_cbc", "EVP_idea_cbc", "IDEA-CBC")
cipher("seed_cbc", "EVP_seed_cbc", "SEED-CBC")
cipher("camellia128_cbc", "EVP_camellia_128_cbc", "Camellia-128-CBC")
cipher("camellia256_cbc", "EVP_camellia_256_cbc", "Camellia-256-CBC")
cipher("camellia128_ctr", "EVP_camellia_128_ctr", "Camellia-128-CTR", ["noLibre"])
cipher("aria128_gcm", "EVP_aria_128_gcm", "ARIA-128-GCM", ["noLibre"])
cipher("aria256_cbc", "EVP_aria_256_cbc", "ARIA-256-CBC", ["noLibre"])
cipher("sm4_cbc", "EVP_sm4_cbc", "SM4-CBC", ["noLibre"])
add("aes128_siv", '  return ossl_cipher(EVP_CIPHER_fetch(NULL, "AES-128-SIV", NULL));', [("AES-128-SIV", {})], 'EVP_CIPHER_fetch(NULL, "AES-128-SIV"', "EVP_CIPHER_fetch", ["ossl3"])
for fn, a in [("md5", "MD5"), ("sha1", "SHA-1"), ("sha224", "SHA-224"), ("sha256", "SHA-256"), ("sha384", "SHA-384"), ("sha512", "SHA-512"),
              ("sha512_256", "SHA-512/256"), ("sha512_224", "SHA-512/224"), ("sha3_224", "SHA3-224"), ("sha3_256", "SHA3-256"), ("sha3_384", "SHA3-384"),
              ("sha3_512", "SHA3-512"), ("shake128", "SHAKE128"), ("shake256", "SHAKE256"), ("blake2b512", "BLAKE2b"), ("blake2s256", "BLAKE2s"),
              ("ripemd160", "RIPEMD-160"), ("whirlpool", "Whirlpool"), ("sm3", "SM3"), ("md4", "MD4")]:
    md(fn, f"EVP_{fn}", a, ["noLibre"] if fn.startswith(("sha3", "shake", "blake", "sm3")) else [])
for fn, a in [("sha1", "SHA-1"), ("sha256", "SHA-256"), ("sha512", "SHA-512"), ("md5", "MD5")]:
    add(f"hmac_{fn}", f"  return ossl_hmac(EVP_{fn}());", [("HMAC", {"hash": a}), (a, {})], f"ossl_hmac(EVP_{fn}())", f"HMAC")
add("cmac_aes128", '  CMAC_CTX *c = CMAC_CTX_new(); unsigned char k[16] = {1}, o[16]; size_t n;\n  int r = CMAC_Init(c, k, 16, EVP_aes_128_cbc(), NULL) != 1; CMAC_Update(c, "benchmark", 9); CMAC_Final(c, o, &n); CMAC_CTX_free(c); return r;',
    [("CMAC", {"cipher": "AES-128"}), ("AES-128-CBC", {})], "CMAC_Init(c, k, 16, EVP_aes_128_cbc()", "CMAC_Init", [])
add("poly1305", '  unsigned char k[32] = {1}, o[16]; size_t n = 16; EVP_PKEY *p = EVP_PKEY_new_raw_private_key(EVP_PKEY_POLY1305, NULL, k, 32);\n  EVP_MD_CTX *m = EVP_MD_CTX_new(); EVP_DigestSignInit(m, NULL, NULL, NULL, p); EVP_DigestSignUpdate(m, "benchmark", 9); EVP_DigestSignFinal(m, o, &n); EVP_MD_CTX_free(m); EVP_PKEY_free(p); return 0;',
    [("Poly1305", {})], "EVP_PKEY_POLY1305", "EVP_PKEY_new_raw_private_key", ["noLibre"])
add("pbkdf2_sha256", '  unsigned char o[32]; return PKCS5_PBKDF2_HMAC("password", 8, (const unsigned char *)"saltsalt", 8, 10000, EVP_sha256(), 32, o) != 1;',
    [("PBKDF2", {"hash": "SHA-256"}), ("SHA-256", {})], "PKCS5_PBKDF2_HMAC(", "PKCS5_PBKDF2_HMAC")
add("pbkdf2_sha1", '  unsigned char o[20]; return PKCS5_PBKDF2_HMAC_SHA1("password", 8, (const unsigned char *)"saltsalt", 8, 4096, 20, o) != 1;',
    [("PBKDF2", {"hash": "SHA-1"}), ("SHA-1", {})], "PKCS5_PBKDF2_HMAC_SHA1(", "PKCS5_PBKDF2_HMAC_SHA1")
add("hkdf_sha256", '  unsigned char o[32]; size_t n = 32; EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);\n  EVP_PKEY_derive_init(c); EVP_PKEY_CTX_set_hkdf_md(c, EVP_sha256()); EVP_PKEY_CTX_set1_hkdf_key(c, (const unsigned char *)"key", 3); EVP_PKEY_derive(c, o, &n); EVP_PKEY_CTX_free(c); return 0;',
    [("HKDF", {"hash": "SHA-256"}), ("SHA-256", {})], "EVP_PKEY_CTX_set_hkdf_md(c, EVP_sha256())", "EVP_PKEY_CTX_set_hkdf_md", ["noLibre"])
add("scrypt", '  unsigned char o[32]; return EVP_PBE_scrypt("password", 8, (const unsigned char *)"saltsalt", 8, 1024, 8, 1, 0, o, 32) != 1;',
    [("scrypt", {})], "EVP_PBE_scrypt(", "EVP_PBE_scrypt", ["noLibre"])
add("kbkdf", '  EVP_KDF *k = EVP_KDF_fetch(NULL, "KBKDF", NULL); EVP_KDF_CTX *c = EVP_KDF_CTX_new(k); EVP_KDF_CTX_free(c); EVP_KDF_free(k); return 0;',
    [("KBKDF", {})], 'EVP_KDF_fetch(NULL, "KBKDF"', "EVP_KDF_fetch", ["ossl3"])
add("argon2id", '  EVP_KDF *k = EVP_KDF_fetch(NULL, "ARGON2ID", NULL); EVP_KDF_CTX *c = EVP_KDF_CTX_new(k); EVP_KDF_CTX_free(c); EVP_KDF_free(k); return 0;',
    [("Argon2id", {})], 'EVP_KDF_fetch(NULL, "ARGON2ID"', "EVP_KDF_fetch", ["ossl3.2+"])
for b in (1024, 2048, 3072, 4096):
    add(f"rsa{b}_keygen", f"  return ossl_rsa_keygen({b});", [("RSA", {"key_bits": b})], f"ossl_rsa_keygen({b})", "RSA_generate_key_ex")
add("rsa2048_oaep_sha256", '  EVP_PKEY *k = EVP_PKEY_new(); RSA *r = RSA_new(); BIGNUM *e = BN_new(); BN_set_word(e, 65537); RSA_generate_key_ex(r, 2048, e, NULL); EVP_PKEY_assign_RSA(k, r);\n  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k, NULL); unsigned char o[256]; size_t n = sizeof o; EVP_PKEY_encrypt_init(c);\n  EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_OAEP_PADDING); EVP_PKEY_CTX_set_rsa_oaep_md(c, EVP_sha256()); EVP_PKEY_encrypt(c, o, &n, (const unsigned char *)"msg", 3); EVP_PKEY_CTX_free(c); EVP_PKEY_free(k); BN_free(e); return 0;',
    [("RSA", {"key_bits": 2048, "padding": "OAEP"}), ("SHA-256", {})], "EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_OAEP_PADDING)", "EVP_PKEY_CTX_set_rsa_oaep_md")
add("rsa3072_pss_sha256", '  EVP_PKEY *k = EVP_PKEY_new(); RSA *r = RSA_new(); BIGNUM *e = BN_new(); BN_set_word(e, 65537); RSA_generate_key_ex(r, 3072, e, NULL); EVP_PKEY_assign_RSA(k, r);\n  EVP_MD_CTX *m = EVP_MD_CTX_new(); EVP_PKEY_CTX *pc = NULL; unsigned char o[384]; size_t n = sizeof o; EVP_DigestSignInit(m, &pc, EVP_sha256(), NULL, k);\n  EVP_PKEY_CTX_set_rsa_padding(pc, RSA_PKCS1_PSS_PADDING); EVP_DigestSign(m, o, &n, (const unsigned char *)"msg", 3); EVP_MD_CTX_free(m); EVP_PKEY_free(k); BN_free(e); return 0;',
    [("RSA", {"key_bits": 3072, "padding": "PSS"}), ("SHA-256", {})], "EVP_PKEY_CTX_set_rsa_padding(pc, RSA_PKCS1_PSS_PADDING)", "EVP_PKEY_CTX_set_rsa_padding")
add("rsa4096_pkcs1_sha512", '  EVP_PKEY *k = EVP_PKEY_new(); RSA *r = RSA_new(); BIGNUM *e = BN_new(); BN_set_word(e, 65537); RSA_generate_key_ex(r, 4096, e, NULL); EVP_PKEY_assign_RSA(k, r);\n  EVP_MD_CTX *m = EVP_MD_CTX_new(); unsigned char o[512]; size_t n = sizeof o; EVP_DigestSignInit(m, NULL, EVP_sha512(), NULL, k);\n  EVP_DigestSign(m, o, &n, (const unsigned char *)"msg", 3); EVP_MD_CTX_free(m); EVP_PKEY_free(k); BN_free(e); return 0;',
    [("RSA", {"key_bits": 4096, "padding": "PKCS1"}), ("SHA-512", {})], "EVP_DigestSignInit(m, NULL, EVP_sha512(), NULL, k)", "EVP_DigestSignInit")
add("dsa2048_paramgen", '  DSA *d = DSA_new(); int ok = DSA_generate_parameters_ex(d, 2048, NULL, 0, NULL, NULL, NULL); DSA_free(d); return ok != 1;',
    [("DSA", {"key_bits": 2048})], "DSA_generate_parameters_ex(d, 2048", "DSA_generate_parameters_ex", ["noLibre0"])
add("dsa1024_paramgen", '  DSA *d = DSA_new(); int ok = DSA_generate_parameters_ex(d, 1024, NULL, 0, NULL, NULL, NULL); DSA_free(d); return ok != 1;',
    [("DSA", {"key_bits": 1024})], "DSA_generate_parameters_ex(d, 1024", "DSA_generate_parameters_ex", ["noLibre0"])
add("dh_ffdhe2048", '  DH *d = DH_new_by_nid(NID_ffdhe2048); int r = d == NULL; DH_free(d); return r;',
    [("DH-ffdhe2048", {})], "DH_new_by_nid(NID_ffdhe2048)", "DH_new_by_nid", ["noLibre"])
add("dh_ffdhe3072", '  DH *d = DH_new_by_nid(NID_ffdhe3072); int r = d == NULL; DH_free(d); return r;',
    [("DH-ffdhe3072", {})], "DH_new_by_nid(NID_ffdhe3072)", "DH_new_by_nid", ["noLibre"])
add("dh_modp2048", '  BIGNUM *p = BN_get_rfc3526_prime_2048(NULL); int r = p == NULL; BN_free(p); return r;',
    [("DH-modp2048", {})], "BN_get_rfc3526_prime_2048(NULL)", "BN_get_rfc3526_prime_2048", ["noLibre"])
add("dh_modp4096", '  BIGNUM *p = BN_get_rfc3526_prime_4096(NULL); int r = p == NULL; BN_free(p); return r;',
    [("DH-modp4096", {})], "BN_get_rfc3526_prime_4096(NULL)", "BN_get_rfc3526_prime_4096", ["noLibre"])
for fn, nid, cname in [("p256", "NID_X9_62_prime256v1", "secp256r1"), ("p384", "NID_secp384r1", "secp384r1"), ("p521", "NID_secp521r1", "secp521r1"),
                       ("k256", "NID_secp256k1", "secp256k1"), ("bp256", "NID_brainpoolP256r1", "brainpoolP256r1"),
                       ("bp384", "NID_brainpoolP384r1", "brainpoolP384r1"), ("bp512", "NID_brainpoolP512r1", "brainpoolP512r1")]:
    add(f"ecdsa_{fn}", f"  return ossl_ec_sign({nid});", [("ECDSA", {"curve": cname}), (cname, {})], f"ossl_ec_sign({nid})", "ECDSA_do_sign")
for fn, nid, cname in [("p256", "NID_X9_62_prime256v1", "secp256r1"), ("p384", "NID_secp384r1", "secp384r1")]:
    add(f"ecdh_{fn}", f"  return ossl_ecdh({nid});", [("ECDH", {"curve": cname}), (cname, {})], f"ossl_ecdh({nid})", "ECDH_compute_key")
add("ed25519", "  return ossl_pkey_gen(EVP_PKEY_ED25519, 1);", [("Ed25519", {})], "EVP_PKEY_ED25519", "EVP_PKEY_keygen", ["noLibre"])
add("ed448", "  return ossl_pkey_gen(EVP_PKEY_ED448, 1);", [("Ed448", {})], "EVP_PKEY_ED448", "EVP_PKEY_keygen", ["noLibre"])
add("x25519", "  return ossl_pkey_derive(EVP_PKEY_X25519);", [("X25519", {})], "EVP_PKEY_X25519", "EVP_PKEY_derive", ["noLibre"])
add("x448", "  return ossl_pkey_derive(EVP_PKEY_X448);", [("X448", {})], "EVP_PKEY_X448", "EVP_PKEY_derive", ["noLibre"])
add("sm2_keygen", "  return ossl_pkey_gen(EVP_PKEY_SM2, 0);", [("SM2", {})], "EVP_PKEY_SM2", "EVP_PKEY_keygen", ["noLibre", "ossl1+"])
add("rand_bytes", '  unsigned char b[32]; return RAND_bytes(b, sizeof b) != 1;', [("OS-RNG", {})], "RAND_bytes(", "RAND_bytes")
add("tls12_client", '  SSL_CTX *c = SSL_CTX_new(TLS_client_method()); SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION); SSL_CTX_set_max_proto_version(c, TLS1_2_VERSION); SSL_CTX_free(c); return 0;',
    [("TLS-1.2", {})], "SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION)", "SSL_CTX_set_min_proto_version", ["noLibre0"])
add("dtls12_client", '  SSL_CTX *c = SSL_CTX_new(DTLS_client_method()); SSL_CTX_set_min_proto_version(c, DTLS1_2_VERSION); SSL_CTX_free(c); return 0;',
    [("DTLS-1.2", {})], "SSL_CTX_set_min_proto_version(c, DTLS1_2_VERSION)", "SSL_CTX_set_min_proto_version", ["noLibre0"])
add("ml_kem768", '  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL); EVP_PKEY *k = NULL; int r = !c || EVP_PKEY_keygen_init(c) <= 0 || EVP_PKEY_keygen(c, &k) <= 0; EVP_PKEY_free(k); EVP_PKEY_CTX_free(c); return r;',
    [("ML-KEM-768", {})], 'EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768"', "EVP_PKEY_CTX_new_from_name", ["ossl3.5"])
add("ml_dsa65", '  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL); EVP_PKEY *k = NULL; int r = !c || EVP_PKEY_keygen_init(c) <= 0 || EVP_PKEY_keygen(c, &k) <= 0; EVP_PKEY_free(k); EVP_PKEY_CTX_free(c); return r;',
    [("ML-DSA-65", {})], 'EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65"', "EVP_PKEY_CTX_new_from_name", ["ossl3.5"])
add("slh_dsa_sha2_128s", '  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "SLH-DSA-SHA2-128s", NULL); EVP_PKEY *k = NULL; int r = !c || EVP_PKEY_keygen_init(c) <= 0 || EVP_PKEY_keygen(c, &k) <= 0; EVP_PKEY_free(k); EVP_PKEY_CTX_free(c); return r;',
    [("SLH-DSA-SHA2-128s", {})], 'EVP_PKEY_CTX_new_from_name(NULL, "SLH-DSA-SHA2-128s"', "EVP_PKEY_CTX_new_from_name", ["ossl3.5"])

LINK = "-lcrypto -lssl -ldl -lpthread"
