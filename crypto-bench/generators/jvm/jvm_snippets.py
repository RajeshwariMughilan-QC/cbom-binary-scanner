"""JVM snippet tables shared by the JVM and Android generators (JCA/JCE, BouncyCastle lightweight API, hard-case name expressions)."""
import re

SN = {}   # key -> dict(imports, body, gt, call, rel, bc, members)


def add(key, body, gt, call, imports=(), rel=8, bc=False, members=""):
    SN[key] = dict(imports=list(imports), body=body, gt=gt, call=call, rel=rel, bc=bc, members=members)


JCA = ["java.security.*", "javax.crypto.*", "javax.crypto.spec.*", "java.security.spec.*", "javax.net.ssl.*", "java.util.*"]
# ---- ciphers -----------------------------------------------------------------------------------
add("aes_gcm_256", 'KeyGenerator kg = KeyGenerator.getInstance("AES"); kg.init(256); Cipher c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.ENCRYPT_MODE, kg.generateKey(), new GCMParameterSpec(128, new byte[12])); c.doFinal(new byte[16]);',
    [("AES-256-GCM", {})], 'Cipher.getInstance("AES/GCM/NoPadding")', JCA)
add("aes_cbc_pkcs5", 'Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding"); c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "AES"), new IvParameterSpec(new byte[16])); c.doFinal(new byte[16]);',
    [("AES", {"mode": "CBC", "padding": "PKCS7"})], 'Cipher.getInstance("AES/CBC/PKCS5Padding")', JCA)
add("aes_default_ecb", 'Cipher c = Cipher.getInstance("AES"); c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "AES")); c.doFinal(new byte[16]);',
    [("AES", {"mode": "ECB", "padding": "PKCS7"})], 'Cipher.getInstance("AES")', JCA)
add("aes_ctr_128", 'KeyGenerator kg = KeyGenerator.getInstance("AES"); kg.init(128); Cipher c = Cipher.getInstance("AES/CTR/NoPadding"); c.init(Cipher.ENCRYPT_MODE, kg.generateKey(), new IvParameterSpec(new byte[16])); c.doFinal(new byte[16]);',
    [("AES-128-CTR", {})], 'Cipher.getInstance("AES/CTR/NoPadding")', JCA)
add("aes_ecb_nopad_192", 'KeyGenerator kg = KeyGenerator.getInstance("AES"); kg.init(192); Cipher c = Cipher.getInstance("AES/ECB/NoPadding"); c.init(Cipher.ENCRYPT_MODE, kg.generateKey()); c.doFinal(new byte[16]);',
    [("AES-192-ECB", {})], 'Cipher.getInstance("AES/ECB/NoPadding")', JCA)
add("aes_wrap", 'KeyGenerator kg = KeyGenerator.getInstance("AES"); kg.init(256); Cipher c = Cipher.getInstance("AESWrap"); c.init(Cipher.WRAP_MODE, kg.generateKey()); c.wrap(new SecretKeySpec(new byte[16], "AES"));',
    [("AES-256-KW", {})], 'Cipher.getInstance("AESWrap")', JCA)
add("des_cbc", 'Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding"); c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[8], "DES"), new IvParameterSpec(new byte[8])); c.doFinal(new byte[8]);',
    [("DES", {"mode": "CBC", "padding": "PKCS7"})], 'Cipher.getInstance("DES/CBC/PKCS5Padding")', JCA)
add("desede_cbc", 'Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding"); c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[24], "DESede"), new IvParameterSpec(new byte[8])); c.doFinal(new byte[8]);',
    [("3DES", {"mode": "CBC", "padding": "PKCS7"})], 'Cipher.getInstance("DESede/CBC/PKCS5Padding")', JCA)
add("blowfish", 'Cipher c = Cipher.getInstance("Blowfish"); c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "Blowfish")); c.doFinal(new byte[8]);',
    [("Blowfish", {"mode": "ECB", "padding": "PKCS7"})], 'Cipher.getInstance("Blowfish")', JCA)
add("arcfour", 'Cipher c = Cipher.getInstance("ARCFOUR"); c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "ARCFOUR")); c.doFinal(new byte[8]);',
    [("RC4", {})], 'Cipher.getInstance("ARCFOUR")', JCA)
add("rc2", 'Cipher c = Cipher.getInstance("RC2/CBC/PKCS5Padding"); c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "RC2"), new IvParameterSpec(new byte[8])); c.doFinal(new byte[8]);',
    [("RC2", {"mode": "CBC", "padding": "PKCS7"})], 'Cipher.getInstance("RC2/CBC/PKCS5Padding")', JCA)
add("chacha20_poly1305", 'Cipher c = Cipher.getInstance("ChaCha20-Poly1305"); c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[32], "ChaCha20"), new IvParameterSpec(new byte[12])); c.doFinal(new byte[16]);',
    [("ChaCha20-Poly1305", {})], 'Cipher.getInstance("ChaCha20-Poly1305")', JCA, 11)
add("chacha20", 'Cipher c = Cipher.getInstance("ChaCha20"); c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[32], "ChaCha20"), new ChaCha20ParameterSpec(new byte[12], 1)); c.doFinal(new byte[16]);',
    [("ChaCha20", {})], 'Cipher.getInstance("ChaCha20")', JCA, 11)
# ---- RSA / asymmetric -----------------------------------------------------------------------------
for bits in (1024, 2048, 3072, 4096):
    add(f"rsa_kpg_{bits}", f'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize({bits}); g.generateKeyPair();', [("RSA", {"key_bits": bits})], f'g.initialize({bits})', JCA)
add("rsa_oaep_sha256_2048", 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048); KeyPair kp = g.generateKeyPair(); Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); c.init(Cipher.ENCRYPT_MODE, kp.getPublic()); c.doFinal(new byte[16]);',
    [("RSA", {"key_bits": 2048, "padding": "OAEP"}), ("SHA-256", {})], 'Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")', JCA)
add("rsa_pkcs1_4096", 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(4096); KeyPair kp = g.generateKeyPair(); Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding"); c.init(Cipher.ENCRYPT_MODE, kp.getPublic()); c.doFinal(new byte[16]);',
    [("RSA", {"key_bits": 4096, "padding": "PKCS1"})], 'Cipher.getInstance("RSA/ECB/PKCS1Padding")', JCA)
add("sig_sha256_rsa_2048", 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048); KeyPair kp = g.generateKeyPair(); Signature s = Signature.getInstance("SHA256withRSA"); s.initSign(kp.getPrivate()); s.update(new byte[4]); s.sign();',
    [("RSA", {"key_bits": 2048, "padding": "PKCS1"}), ("SHA-256", {})], 'Signature.getInstance("SHA256withRSA")', JCA)
add("sig_rsa_pss", 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(3072); KeyPair kp = g.generateKeyPair(); Signature s = Signature.getInstance("RSASSA-PSS"); s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1)); s.initSign(kp.getPrivate()); s.update(new byte[4]); s.sign();',
    [("RSA", {"key_bits": 3072, "padding": "PSS"}), ("SHA-256", {})], 'Signature.getInstance("RSASSA-PSS")', JCA + ["java.security.spec.*"], 11)
add("sig_sha1_dsa", 'KeyPairGenerator g = KeyPairGenerator.getInstance("DSA"); g.initialize(2048); KeyPair kp = g.generateKeyPair(); Signature s = Signature.getInstance("SHA1withDSA"); s.initSign(kp.getPrivate()); s.update(new byte[4]); s.sign();',
    [("DSA", {"key_bits": 2048}), ("SHA-1", {})], 'Signature.getInstance("SHA1withDSA")', JCA)
add("dsa_1024", 'KeyPairGenerator g = KeyPairGenerator.getInstance("DSA"); g.initialize(1024); g.generateKeyPair();', [("DSA", {"key_bits": 1024})], 'g.initialize(1024)', JCA)
for cname, curve in (("secp256r1", "secp256r1"), ("secp384r1", "secp384r1"), ("secp521r1", "secp521r1")):
    add(f"ecdsa_{cname}", f'KeyPairGenerator g = KeyPairGenerator.getInstance("EC"); g.initialize(new ECGenParameterSpec("{curve}")); KeyPair kp = g.generateKeyPair(); Signature s = Signature.getInstance("SHA256withECDSA"); s.initSign(kp.getPrivate()); s.update(new byte[4]); s.sign();',
        [("ECDSA", {"curve": cname}), (cname, {}), ("SHA-256", {})], f'new ECGenParameterSpec("{curve}")', JCA)
add("ecdh_p256", 'KeyPairGenerator g = KeyPairGenerator.getInstance("EC"); g.initialize(new ECGenParameterSpec("secp256r1")); KeyPair a = g.generateKeyPair(), b = g.generateKeyPair(); KeyAgreement ka = KeyAgreement.getInstance("ECDH"); ka.init(a.getPrivate()); ka.doPhase(b.getPublic(), true); ka.generateSecret();',
    [("ECDH", {"curve": "secp256r1"}), ("secp256r1", {})], 'KeyAgreement.getInstance("ECDH")', JCA)
add("ed25519", 'KeyPairGenerator g = KeyPairGenerator.getInstance("Ed25519"); KeyPair kp = g.generateKeyPair(); Signature s = Signature.getInstance("Ed25519"); s.initSign(kp.getPrivate()); s.update(new byte[4]); s.sign();', [("Ed25519", {})], 'KeyPairGenerator.getInstance("Ed25519")', JCA, 15)
add("ed448", 'KeyPairGenerator g = KeyPairGenerator.getInstance("Ed448"); g.generateKeyPair();', [("Ed448", {})], 'KeyPairGenerator.getInstance("Ed448")', JCA, 15)
add("x25519", 'KeyPairGenerator g = KeyPairGenerator.getInstance("X25519"); KeyPair a = g.generateKeyPair(), b = g.generateKeyPair(); KeyAgreement ka = KeyAgreement.getInstance("X25519"); ka.init(a.getPrivate()); ka.doPhase(b.getPublic(), true); ka.generateSecret();', [("X25519", {})], 'KeyPairGenerator.getInstance("X25519")', JCA, 11)
add("x448", 'KeyPairGenerator g = KeyPairGenerator.getInstance("X448"); g.generateKeyPair();', [("X448", {})], 'KeyPairGenerator.getInstance("X448")', JCA, 11)
add("dh_2048", 'KeyPairGenerator g = KeyPairGenerator.getInstance("DH"); g.initialize(2048); g.generateKeyPair();', [("DH", {"key_bits": 2048})], 'KeyPairGenerator.getInstance("DH")', JCA)
add("dh_ffdhe2048", 'KeyPairGenerator g = KeyPairGenerator.getInstance("DH"); g.initialize(new DHGenParameterSpec(2048, 256)); g.generateKeyPair();', [("DH", {"key_bits": 2048})], 'new DHGenParameterSpec(2048, 256)', JCA + ["javax.crypto.spec.*"])
# ---- digests / macs / kdf ------------------------------------------------------------------------------
for alg, a, rel in (("MD5", "MD5", 8), ("MD2", "MD2", 8), ("SHA-1", "SHA-1", 8), ("SHA-224", "SHA-224", 8), ("SHA-256", "SHA-256", 8), ("SHA-384", "SHA-384", 8), ("SHA-512", "SHA-512", 8),
                    ("SHA-512/256", "SHA-512/256", 9), ("SHA3-256", "SHA3-256", 9), ("SHA3-512", "SHA3-512", 9), ("SHA3-224", "SHA3-224", 9), ("SHA3-384", "SHA3-384", 9)):
    add("md_" + re.sub(r"[^a-z0-9]", "_", alg.lower()), f'MessageDigest.getInstance("{alg}").digest(new byte[4]);', [(a, {})], f'MessageDigest.getInstance("{alg}")', JCA, rel)
for alg, h in (("HmacSHA256", "SHA-256"), ("HmacSHA1", "SHA-1"), ("HmacMD5", "MD5"), ("HmacSHA512", "SHA-512"), ("HmacSHA384", "SHA-384")):
    add("mac_" + alg.lower(), f'Mac m = Mac.getInstance("{alg}"); m.init(new SecretKeySpec(new byte[16], "{alg}")); m.doFinal(new byte[4]);', [("HMAC", {"hash": h}), (h, {})], f'Mac.getInstance("{alg}")', JCA)
add("pbkdf2_sha256", 'SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256"); f.generateSecret(new PBEKeySpec("pw".toCharArray(), new byte[16], 10000, 256));', [("PBKDF2", {"hash": "SHA-256"}), ("SHA-256", {})], 'SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")', JCA)
add("pbkdf2_sha1", 'SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1"); f.generateSecret(new PBEKeySpec("pw".toCharArray(), new byte[16], 1000, 128));', [("PBKDF2", {"hash": "SHA-1"}), ("SHA-1", {})], 'SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1")', JCA)
add("pbe_md5_des", 'SecretKeyFactory f = SecretKeyFactory.getInstance("PBEWithMD5AndDES"); f.generateSecret(new PBEKeySpec("pw".toCharArray()));', [("PBKDF1", {}), ("MD5", {}), ("DES", {})], 'SecretKeyFactory.getInstance("PBEWithMD5AndDES")', JCA)
add("keygen_hmac", 'KeyGenerator.getInstance("HmacSHA256").generateKey();', [("HMAC", {"hash": "SHA-256"}), ("SHA-256", {})], 'KeyGenerator.getInstance("HmacSHA256")', JCA)
# ---- RNG / TLS / keystore ---------------------------------------------------------------------------------
add("securerandom_sha1prng", 'SecureRandom r = SecureRandom.getInstance("SHA1PRNG"); r.nextBytes(new byte[16]);', [("SHA1PRNG", {})], 'SecureRandom.getInstance("SHA1PRNG")', JCA)
add("securerandom_strong", 'SecureRandom r = SecureRandom.getInstanceStrong(); r.nextBytes(new byte[16]);', [("SecureRandom", {})], 'SecureRandom.getInstanceStrong()', JCA)
add("securerandom_default", 'new SecureRandom().nextBytes(new byte[16]);', [("SecureRandom", {})], 'new SecureRandom()', JCA)
add("sslcontext_tls10", 'SSLContext c = SSLContext.getInstance("TLSv1"); c.init(null, null, null);', [("TLS-1.0", {})], 'SSLContext.getInstance("TLSv1")', JCA)
add("sslcontext_tls12", 'SSLContext c = SSLContext.getInstance("TLSv1.2"); c.init(null, null, null);', [("TLS-1.2", {})], 'SSLContext.getInstance("TLSv1.2")', JCA)
add("sslcontext_tls13", 'SSLContext c = SSLContext.getInstance("TLSv1.3"); c.init(null, null, null);', [("TLS-1.3", {})], 'SSLContext.getInstance("TLSv1.3")', JCA, 11)
add("sslcontext_ssl", 'SSLContext c = SSLContext.getInstance("SSL"); c.init(null, null, null);', [("TLS", {})], 'SSLContext.getInstance("SSL")', JCA)
add("keystore_jks", 'KeyStore ks = KeyStore.getInstance("JKS"); ks.load(null, null);', [("JKS", {})], 'KeyStore.getInstance("JKS")', JCA)
add("keystore_pkcs12", 'KeyStore ks = KeyStore.getInstance("PKCS12"); ks.load(null, null);', [("PKCS#12", {})], 'KeyStore.getInstance("PKCS12")', JCA)
# ---- BouncyCastle lightweight API (compiled against bcprov %s) ---------------------------------------------
BCI = ["org.bouncycastle.crypto.*", "org.bouncycastle.crypto.engines.*", "org.bouncycastle.crypto.digests.*", "org.bouncycastle.crypto.macs.*", "org.bouncycastle.crypto.modes.*",
       "org.bouncycastle.crypto.params.*", "org.bouncycastle.crypto.generators.*", "org.bouncycastle.crypto.signers.*"]
for key, expr, gt in [
    ("aes_engine", "new AESEngine()", [("AES", {})]), ("twofish", "new TwofishEngine()", [("Twofish", {})]), ("serpent", "new SerpentEngine()", [("Serpent", {})]),
    ("camellia", "new CamelliaEngine()", [("Camellia", {})]), ("aria", "new ARIAEngine()", [("ARIA", {})]), ("seed", "new SEEDEngine()", [("SEED", {})]), ("sm4", "new SM4Engine()", [("SM4", {})]),
    ("cast5", "new CAST5Engine()", [("CAST5", {})]), ("idea", "new IDEAEngine()", [("IDEA", {})]), ("rc2", "new RC2Engine()", [("RC2", {})]), ("blowfish", "new BlowfishEngine()", [("Blowfish", {})]),
    ("des3", "new DESedeEngine()", [("3DES", {})]), ("gost28147", "new GOST28147Engine()", [("GOST28147-89", {})]), ("kuznyechik", "new GOST3412_2015Engine()", [("Kuznyechik", {})]),
]:
    add("bc_" + key, f'BlockCipher e = {expr}; e.init(true, new KeyParameter(new byte[32])); ', gt, expr, BCI, 8, True)
for key, expr, gt in [
    ("sha256", "new SHA256Digest()", [("SHA-256", {})]), ("sha1", "new SHA1Digest()", [("SHA-1", {})]), ("md5", "new MD5Digest()", [("MD5", {})]), ("md4", "new MD4Digest()", [("MD4", {})]),
    ("sha512", "new SHA512Digest()", [("SHA-512", {})]), ("sha3_256", "new SHA3Digest(256)", [("SHA3-256", {})]), ("shake128", "new SHAKEDigest(128)", [("SHAKE128", {})]),
    ("blake2b", "new Blake2bDigest(512)", [("BLAKE2b", {})]), ("blake2s", "new Blake2sDigest(256)", [("BLAKE2s", {})]), ("blake3", "new Blake3Digest()", [("BLAKE3", {})]),
    ("ripemd160", "new RIPEMD160Digest()", [("RIPEMD-160", {})]), ("whirlpool", "new WhirlpoolDigest()", [("Whirlpool", {})]), ("sm3", "new SM3Digest()", [("SM3", {})]),
    ("streebog256", "new GOST3411_2012_256Digest()", [("Streebog-256", {})]), ("streebog512", "new GOST3411_2012_512Digest()", [("Streebog-512", {})]), ("tiger", "new TigerDigest()", [("Tiger", {})]),
]:
    add("bc_dig_" + key, f'Digest d = {expr}; d.update(new byte[4], 0, 4); d.doFinal(new byte[64], 0);', gt, expr, BCI, 8, True)
add("bc_gcm_aes", 'GCMBlockCipher c = new GCMBlockCipher(new AESEngine()); c.init(true, new AEADParameters(new KeyParameter(new byte[16]), 128, new byte[12]));', [("AES-GCM", {})], 'new GCMBlockCipher(new AESEngine())', BCI, 8, True)
add("bc_ccm_aes", 'CCMBlockCipher c = new CCMBlockCipher(new AESEngine()); c.init(true, new AEADParameters(new KeyParameter(new byte[16]), 128, new byte[12]));', [("AES-CCM", {})], 'new CCMBlockCipher(new AESEngine())', BCI, 8, True)
add("bc_ocb_aes", 'OCBBlockCipher c = new OCBBlockCipher(new AESEngine(), new AESEngine()); c.init(true, new AEADParameters(new KeyParameter(new byte[16]), 128, new byte[12]));', [("AES-OCB", {})], 'new OCBBlockCipher(new AESEngine(), new AESEngine())', BCI, 8, True)
add("bc_siv_aes", 'SICBlockCipher c = new SICBlockCipher(new AESEngine()); c.init(true, new ParametersWithIV(new KeyParameter(new byte[16]), new byte[16]));', [("AES-CTR", {})], 'new SICBlockCipher(new AESEngine())', BCI, 8, True)
add("bc_chacha20poly1305", 'ChaCha20Poly1305 c = new ChaCha20Poly1305(); c.init(true, new AEADParameters(new KeyParameter(new byte[32]), 128, new byte[12]));', [("ChaCha20-Poly1305", {})], 'new ChaCha20Poly1305()', BCI, 8, True)
add("bc_chacha7539", 'ChaCha7539Engine c = new ChaCha7539Engine(); c.init(true, new ParametersWithIV(new KeyParameter(new byte[32]), new byte[12]));', [("ChaCha20", {})], 'new ChaCha7539Engine()', BCI, 8, True)
add("bc_salsa20", 'Salsa20Engine c = new Salsa20Engine(); c.init(true, new ParametersWithIV(new KeyParameter(new byte[32]), new byte[8]));', [("Salsa20", {})], 'new Salsa20Engine()', BCI, 8, True)
add("bc_xsalsa20", 'XSalsa20Engine c = new XSalsa20Engine(); c.init(true, new ParametersWithIV(new KeyParameter(new byte[32]), new byte[24]));', [("Salsa20", {})], 'new XSalsa20Engine()', BCI, 8, True)
add("bc_rc4", 'RC4Engine c = new RC4Engine(); c.init(true, new KeyParameter(new byte[16]));', [("RC4", {})], 'new RC4Engine()', BCI, 8, True)
add("bc_poly1305", 'Poly1305 m = new Poly1305(); m.init(new KeyParameter(new byte[32]));', [("Poly1305", {})], 'new Poly1305()', BCI, 8, True)
add("bc_hmac_sha256", 'HMac m = new HMac(new SHA256Digest()); m.init(new KeyParameter(new byte[16]));', [("HMAC", {"hash": "SHA-256"}), ("SHA-256", {})], 'new HMac(new SHA256Digest())', BCI, 8, True)
add("bc_cmac_aes", 'CMac m = new CMac(new AESEngine()); m.init(new KeyParameter(new byte[16]));', [("CMAC", {})], 'new CMac(new AESEngine())', BCI, 8, True)
add("bc_gmac_aes", 'GMac m = new GMac(new GCMBlockCipher(new AESEngine())); m.init(new ParametersWithIV(new KeyParameter(new byte[16]), new byte[12]));', [("GMAC", {})], 'new GMac(new GCMBlockCipher(new AESEngine()))', BCI, 8, True)
add("bc_siphash", 'SipHash m = new SipHash(); m.init(new KeyParameter(new byte[16]));', [("SipHash", {})], 'new SipHash()', BCI, 8, True)
add("bc_pbkdf2", 'PKCS5S2ParametersGenerator g = new PKCS5S2ParametersGenerator(new SHA256Digest()); g.init(new byte[4], new byte[8], 10000);', [("PBKDF2", {"hash": "SHA-256"}), ("SHA-256", {})], 'new PKCS5S2ParametersGenerator(new SHA256Digest())', BCI, 8, True)
add("bc_hkdf", 'HKDFBytesGenerator g = new HKDFBytesGenerator(new SHA256Digest()); g.init(new HKDFParameters(new byte[16], null, null));', [("HKDF", {"hash": "SHA-256"}), ("SHA-256", {})], 'new HKDFBytesGenerator(new SHA256Digest())', BCI, 8, True)
add("bc_scrypt", 'byte[] k = SCrypt.generate(new byte[4], new byte[8], 1024, 8, 1, 32);', [("scrypt", {})], 'SCrypt.generate(', BCI, 8, True)
add("bc_bcrypt", 'byte[] k = BCrypt.generate(new byte[4], new byte[16], 10);', [("bcrypt", {})], 'BCrypt.generate(', BCI, 8, True)
add("bc_argon2", 'Argon2BytesGenerator g = new Argon2BytesGenerator(); g.init(new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id).withSalt(new byte[16]).build());', [("Argon2id", {})], 'Argon2Parameters.ARGON2_id', BCI, 8, True)
add("bc_kbkdf", 'KDFCounterBytesGenerator g = new KDFCounterBytesGenerator(new HMac(new SHA256Digest()));', [("KBKDF", {}), ("HMAC", {"hash": "SHA-256"}), ("SHA-256", {})], 'new KDFCounterBytesGenerator(new HMac(new SHA256Digest()))', BCI, 8, True)
add("bc_rsa_keygen_2048", 'RSAKeyPairGenerator g = new RSAKeyPairGenerator(); g.init(new RSAKeyGenerationParameters(java.math.BigInteger.valueOf(65537), new java.security.SecureRandom(), 2048, 80));', [("RSA", {"key_bits": 2048})], 'new RSAKeyGenerationParameters(java.math.BigInteger.valueOf(65537), new java.security.SecureRandom(), 2048, 80)', BCI, 8, True)
add("bc_ed25519", 'Ed25519Signer s = new Ed25519Signer();', [("Ed25519", {})], 'new Ed25519Signer()', BCI, 8, True)
add("bc_x25519", 'X25519Agreement a = new X25519Agreement();', [("X25519", {})], 'new X25519Agreement()', BCI + ["org.bouncycastle.crypto.agreement.*"], 8, True)
add("bc_ecdsa_p256", 'ECDSASigner s = new ECDSASigner();', [("ECDSA", {})], 'new ECDSASigner()', BCI, 8, True)
add("bc_sm2", 'SM2Signer s = new SM2Signer();', [("SM2", {})], 'new SM2Signer()', BCI, 8, True)
add("bc_ctr_drbg", 'CTRSP800DRBG d = null; EntropySourceProvider p = null;', [("CTR-DRBG", {})], 'CTRSP800DRBG', BCI + ["org.bouncycastle.crypto.prng.drbg.*", "org.bouncycastle.crypto.prng.*"], 8, True)
add("bc_hash_drbg", 'HashSP800DRBG d = null;', [("Hash-DRBG", {})], 'HashSP800DRBG', BCI + ["org.bouncycastle.crypto.prng.drbg.*"], 8, True)
add("bc_hmac_drbg", 'HMacSP800DRBG d = null;', [("HMAC-DRBG", {})], 'HMacSP800DRBG', BCI + ["org.bouncycastle.crypto.prng.drbg.*"], 8, True)
# post-quantum (bcprov 1.80 names)
add("bc_mlkem", 'MLKEMGenerator g = new MLKEMGenerator(new java.security.SecureRandom()); MLKEMParameters p = MLKEMParameters.ml_kem_768;', [("ML-KEM-768", {})], 'MLKEMParameters.ml_kem_768', ["org.bouncycastle.pqc.crypto.mlkem.*"], 11, True)
add("bc_mlkem512", 'MLKEMParameters p = MLKEMParameters.ml_kem_512;', [("ML-KEM-512", {})], 'MLKEMParameters.ml_kem_512', ["org.bouncycastle.pqc.crypto.mlkem.*"], 11, True)
add("bc_mlkem1024", 'MLKEMParameters p = MLKEMParameters.ml_kem_1024;', [("ML-KEM-1024", {})], 'MLKEMParameters.ml_kem_1024', ["org.bouncycastle.pqc.crypto.mlkem.*"], 11, True)
add("bc_mldsa65", 'MLDSAParameters p = MLDSAParameters.ml_dsa_65;', [("ML-DSA-65", {})], 'MLDSAParameters.ml_dsa_65', ["org.bouncycastle.pqc.crypto.mldsa.*"], 11, True)
add("bc_mldsa44", 'MLDSAParameters p = MLDSAParameters.ml_dsa_44;', [("ML-DSA-44", {})], 'MLDSAParameters.ml_dsa_44', ["org.bouncycastle.pqc.crypto.mldsa.*"], 11, True)
add("bc_mldsa87", 'MLDSAParameters p = MLDSAParameters.ml_dsa_87;', [("ML-DSA-87", {})], 'MLDSAParameters.ml_dsa_87', ["org.bouncycastle.pqc.crypto.mldsa.*"], 11, True)
add("bc_slhdsa", 'SLHDSAParameters p = SLHDSAParameters.sha2_128s;', [("SLH-DSA-SHA2-128s", {})], 'SLHDSAParameters.sha2_128s', ["org.bouncycastle.pqc.crypto.slhdsa.*"], 11, True)
add("bc_falcon", 'FalconParameters p = FalconParameters.falcon_512;', [("Falcon-512", {})], 'FalconParameters.falcon_512', ["org.bouncycastle.pqc.crypto.falcon.*"], 11, True)
add("bc_falcon1024", 'FalconParameters p = FalconParameters.falcon_1024;', [("Falcon-1024", {})], 'FalconParameters.falcon_1024', ["org.bouncycastle.pqc.crypto.falcon.*"], 11, True)

# ---- hard cases: algorithm names obtained indirectly ---------------------------------------------------------------
BASES = {  # key: (template with %E% for the name expression, class for reflection, [(value, gt), (alt, gt_alt)])
    "md": ('MessageDigest.getInstance(%E%).digest(new byte[4]);', "java.security.MessageDigest", [("SHA-256", [("SHA-256", {})]), ("SHA-1", [("SHA-1", {})])]),
    "md2": ('MessageDigest.getInstance(%E%).digest(new byte[4]);', "java.security.MessageDigest", [("MD5", [("MD5", {})]), ("SHA-512", [("SHA-512", {})])]),
    "mac": ('Mac m = Mac.getInstance(%E%); m.init(new SecretKeySpec(new byte[16], "RAW"));', "javax.crypto.Mac", [("HmacSHA256", [("HMAC", {"hash": "SHA-256"}), ("SHA-256", {})]), ("HmacSHA1", [("HMAC", {"hash": "SHA-1"}), ("SHA-1", {})])]),
    "cipher": ('Cipher c = Cipher.getInstance(%E%);', "javax.crypto.Cipher", [("AES/CBC/PKCS5Padding", [("AES", {"mode": "CBC", "padding": "PKCS7"})]), ("DESede/CBC/PKCS5Padding", [("3DES", {"mode": "CBC", "padding": "PKCS7"})])]),
    "kpg": ('KeyPairGenerator g = KeyPairGenerator.getInstance(%E%);', "java.security.KeyPairGenerator", [("RSA", [("RSA", {})]), ("DSA", [("DSA", {})])]),
    "sig": ('Signature s = Signature.getInstance(%E%);', "java.security.Signature", [("SHA256withRSA", [("SHA-256", {}), ("RSA", {"padding": "PKCS1"})]), ("SHA1withDSA", [("SHA-1", {}), ("DSA", {})])]),
}


def hard(style, base):
    tpl, cls, ((v, g), (alt, galt)) = BASES[base]
    k = f"hard_{style}_{base}"
    members, pre = "", ""
    q = lambda s: '"' + s + '"'
    gt = list(g)
    if style == "constant":
        members, e = f'static final String ALG_{base.upper()} = {q(v)};', f"ALG_{base.upper()}"
    elif style == "concat":
        h = len(v) // 2
        e = f'{q(v[:h])} + {q(v[h:])}'
    elif style == "ternary":
        e = f'(System.nanoTime() > 0 ? {q(v)} : {q(alt)})'
        gt = gt + [x for x in galt if x not in gt]
    elif style == "method":
        members, e = f'static String name_{base}() {{ return {q(v)}; }}', f"name_{base}()"
    elif style == "field":
        members, e = f'final String field_{base} = {q(v)};', f"new BenchApp().field_{base}"
    elif style == "properties":
        pre = f'Properties props = new Properties(); props.load(new java.io.StringReader("alg={v}")); '
        e = 'props.getProperty("alg")'
    elif style == "lambda":
        pre = f'java.util.function.Supplier<String> sup = () -> {q(v)}; '
        e = "sup.get()"
    elif style == "stringbuilder":
        pre = f'StringBuilder sb = new StringBuilder(); sb.append({q(v[:3])}); sb.append({q(v[3:])}); '
        e = "sb.toString()"
    elif style == "reflection":
        body = f'Object o = Class.forName("{cls}").getMethod("getInstance", String.class).invoke(null, {q(v)});'
        add(k, body, gt, f'getMethod("getInstance", String.class).invoke(null, {q(v)})', JCA, 8, False, "")
        SN[k]["hard"] = style
        return
    body = pre + tpl.replace("%E%", e)
    add(k, body, gt, "getInstance(", JCA, 8, False, members)
    SN[k]["hard"] = style


for st in ("constant", "concat", "ternary", "method", "field", "properties", "lambda", "stringbuilder", "reflection"):
    for b in ("md", "md2", "mac", "cipher", "kpg", "sig"):
        hard(st, b)

