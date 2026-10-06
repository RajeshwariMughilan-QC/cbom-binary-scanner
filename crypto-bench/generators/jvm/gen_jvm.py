#!/usr/bin/env python3
"""JVM inputs (spec 5.6): JCA/JCE programs incl. hard-case algorithm-name expressions, BouncyCastle lightweight API,
compiled with javac --release 8/11/17 and packaged as .class, .jar, fat jar, .war, plus ProGuard-obfuscated jars.
Runs in WSL (OpenJDK 17).  JDK 21 is not available here, so --release 21 and javax.crypto.KEM are documented gaps.
"""
import io
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter, F, VOCAB, run  # noqa: E402

W = Path(os.environ.get("BJVM", "/root/bjvm"))
shutil.rmtree(W, ignore_errors=True)
W.mkdir(parents=True)
em = Emitter("jvm")
BC_VER = "1.80"
BC_URL = f"https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/{BC_VER}/bcprov-jdk18on-{BC_VER}.jar"
BC = Path("/root/bcache/bcprov.jar")
BC.parent.mkdir(exist_ok=True)
if not BC.exists():
    run(["curl", "-sfL", "-o", str(BC), BC_URL])
PG = Path("/root/bcache/proguard-base.jar")
PG_VER = "7.5.0"
if not PG.exists():
    run(["bash", "-c", f"curl -sfL -o {PG} https://repo1.maven.org/maven2/com/guardsquare/proguard-base/{PG_VER}/proguard-base-{PG_VER}.jar; curl -sfL -o /root/bcache/proguard-core.jar https://repo1.maven.org/maven2/com/guardsquare/proguard-core/9.1.1/proguard-core-9.1.1.jar; curl -sfL -o /root/bcache/kotlin-stdlib.jar https://repo1.maven.org/maven2/org/jetbrains/kotlin/kotlin-stdlib/1.9.22/kotlin-stdlib-1.9.22.jar; curl -sfL -o /root/bcache/gson.jar https://repo1.maven.org/maven2/com/google/code/gson/gson/2.10.1/gson-2.10.1.jar"], check=False)
JAVA_VER = run(["bash", "-c", "javac -version 2>&1"]).stdout.strip()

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

# ---------------------------------------------------------------------------------------------------------------
def source(keys):
    imps, mem, calls, bodies = set(), [], [], []
    for k in keys:
        s = SN[k]
        imps.update(s["imports"])
        if s["members"]:
            mem.append(s["members"])
        bodies.append(f'  static void s_{k}() throws Exception {{\n    {s["body"]}\n  }}')
        calls.append(f"    s_{k}();")
    head = "\n".join(f"import {i};" for i in sorted(imps)) + "\n"
    return head + "public class BenchApp {\n" + "\n".join(mem) + "\n" + "\n".join(bodies) + "\n  public static void main(String[] a) throws Exception {\n    try {\n" + "\n".join(calls) + "\n    } catch (Exception e) { System.out.println(e.getClass().getName()); }\n  }\n}\n"


def line_of(src, needle):
    for i, l in enumerate(src.splitlines(), 1):
        if needle in l:
            return i
    return 1


def compile_ok(keys, rel, outdir):
    src = source(keys)
    d = outdir
    shutil.rmtree(d, ignore_errors=True)
    (d / "src").mkdir(parents=True)
    (d / "classes").mkdir()
    (d / "src" / "BenchApp.java").write_text(src)
    needs_bc = any(SN[k]["bc"] for k in keys)
    cp = f"-cp {BC}" if needs_bc else ""
    r = subprocess.run(f"javac -nowarn -g:none --release {rel} {cp} -d {d}/classes {d}/src/BenchApp.java", shell=True, capture_output=True, text=True, env={**os.environ, "SOURCE_DATE_EPOCH": "1700000000"})
    return r.returncode == 0, src, r.stderr[-600:]


def jar_of(d, name, fat=False, war=False):
    out = d / name
    if war:
        stage = d / "war"
        shutil.rmtree(stage, ignore_errors=True)
        (stage / "WEB-INF" / "classes").mkdir(parents=True)
        shutil.copytree(d / "classes", stage / "WEB-INF" / "classes", dirs_exist_ok=True)
        (stage / "WEB-INF" / "web.xml").write_text('<?xml version="1.0"?>\n<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee" version="4.0"></web-app>\n')
        run(f"cd {stage} && find . -type f | sort | zip -X -q -@ {out}")
    else:
        stage = d / "jar"
        shutil.rmtree(stage, ignore_errors=True)
        shutil.copytree(d / "classes", stage)
        if fat:
            run(f"cd {stage} && unzip -q -o {BC} -x 'META-INF/*' 'module-info.class' 'META-INF/versions/*'")
        (stage / "META-INF").mkdir(exist_ok=True)
        (stage / "META-INF" / "MANIFEST.MF").write_text("Manifest-Version: 1.0\nMain-Class: BenchApp\n")
        run(f"cd {stage} && find . -type f | sort | zip -X -q -@ {out}")
        # normalise zip timestamps for reproducibility
    run(f"touch -d @1700000000 {out}")
    return out


def bc_listing():
    names = []
    with zipfile.ZipFile(BC) as z:
        for n in z.namelist():
            m = re.match(r"org/bouncycastle/(?:crypto|pqc/crypto)/(?:engines|digests|macs|modes|generators|signers|agreement|kems|prng/drbg)/(\w+)\.class", n)
            if m:
                names.append(re.sub(r"(Engine|Digest|Signer|Generator|Agreement|BlockCipher|Mac|Wrapper)$", "", m.group(1)))
    ids = set()
    for n in names:
        for c in VOCAB.resolve(n):
            if c.kind == "crypto" and c.family not in ("Protocol", "Format"):
                ids.add(c.id)
    return sorted(ids)


BCLIST = None


def emit_program(keys, name, group, rel, pack, outdir, tags_extra=()):
    global BCLIST
    ok, src, err = compile_ok(keys, rel, outdir)
    if not ok:
        print("compile failed", name, rel, err.splitlines()[:2])
        return False
    needs_bc = any(SN[k]["bc"] for k in keys)
    findings, seen = [], set()
    for k in keys:
        for alg, params in SN[k]["gt"]:
            key = (alg, json.dumps(params, sort_keys=True))
            if key in seen:
                continue
            seen.add(key)
            findings.append(F(alg, "called", f"BenchApp.java:{line_of(src, SN[k]['call'])}: {SN[k]['call']}", "jvm-api", **params))
    iid_base = f"jvm/java{rel}/{name}"
    tags = [f"release-{rel}"] + [SN[k]["hard"] for k in keys if "hard" in SN[k]] + list(tags_extra)
    tags = [("hard:" + t if t in ("constant", "concat", "ternary", "method", "field", "properties", "lambda", "stringbuilder", "reflection") else t) for t in tags]
    also = []
    if pack == "fatjar" and needs_bc:
        BCLIST = BCLIST or bc_listing()
        also = BCLIST
    lib = [{"name": "Bouncy Castle (bcprov-jdk18on)", "version": BC_VER}] if needs_bc else []
    common = dict(type="jvm", group=group, categories=["jvm-api"] + (["library-version"] if pack == "fatjar" and needs_bc else []), findings=findings,
                  derivation=f"BenchApp.java generated by generators/jvm/gen_jvm.py from snippet templates; each finding is the JCA/BC call named at the evidence line. Compiled with {JAVA_VER} --release {rel}.",
                  libraries=lib, tags=tags + [pack], also_present=also, build={"javac": JAVA_VER, "release": rel, "packaging": pack}, licences=["generated"] + (["MIT (Bouncy Castle, linked not bundled)"] if needs_bc and pack != "fatjar" else (["MIT (Bouncy Castle, bundled)"] if needs_bc else [])))
    if pack == "class":
        em.emit(f"{iid_base}.class", outdir / "classes" / "BenchApp.class", recipe=f"generators/jvm/gen_jvm.py javac --release {rel}", reproducible=True, **common)
    elif pack == "jar":
        em.emit(f"{iid_base}.jar", jar_of(outdir, "app.jar"), recipe=f"generators/jvm/gen_jvm.py javac --release {rel}; jar", reproducible=True, **common)
    elif pack == "fatjar":
        em.emit(f"{iid_base}.fat.jar", jar_of(outdir, "fat.jar", fat=True), recipe=f"generators/jvm/gen_jvm.py javac --release {rel}; unzip bcprov into the jar", reproducible=True, **common)
    elif pack == "war":
        em.emit(f"{iid_base}.war", jar_of(outdir, "app.war", war=True), recipe=f"generators/jvm/gen_jvm.py javac --release {rel}; WEB-INF/classes war", reproducible=True, **common)
    return True


def chunks(keys):
    sizes = [1, 2, 3, 1, 2]
    out, i = [], 0
    while i < len(keys):
        n = sizes[len(out) % len(sizes)]
        out.append(keys[i:i + n])
        i += n
    return out


plain = sorted(k for k in SN if "hard" not in SN[k] and not SN[k]["bc"])
bcs = sorted(k for k in SN if SN[k]["bc"])
hards = sorted(k for k in SN if "hard" in SN[k])
programs = [(c, "p") for c in chunks(plain)] + [(c, "bc") for c in chunks(bcs)] + [([k], "h") for k in hards]
count = 0
for i, (keys, kind) in enumerate(programs):
    name = f"{kind}{i:03d}_" + "+".join(keys)[:60]
    rel_min = max(SN[k]["rel"] for k in keys)
    rels = [r for r in (8, 11, 17) if r >= rel_min]
    group = f"jvm/{name}"
    for rel in rels:
        d = W / name / f"r{rel}"
        packs = ["class"] + (["jar"] if rel == 17 or i % 3 == 0 else [])
        if rel == 17 and i % 4 == 0:
            packs += ["war"]
        if rel == 17 and kind == "bc" and i % 2 == 0:
            packs += ["fatjar"]
        first = True
        for pack in packs:
            if first:
                ok = emit_program(keys, name, group, rel, pack, d)
                first = False
                if not ok:
                    break
            else:
                emit_program(keys, name, group, rel, pack, d)
            count += 1

# ---- ProGuard-obfuscated jars (renaming + shrinking; ProGuard has no string encryption) ---------------------------------
pgclasspath = ":".join(str(p) for p in Path("/root/bcache").glob("*.jar") if p.name in ("proguard-base.jar", "proguard-core.jar", "kotlin-stdlib.jar", "gson.jar"))
if PG.exists() and pgclasspath:
    sample = [k for k in hards if k.startswith(("hard_literal", "hard_constant", "hard_concat", "hard_method"))][:0] + hards[::6][:12] + plain[::5][:12]
    for k in sample:
        keys = [k]
        d = W / "pg" / k
        ok, src, err = compile_ok(keys, 17, d)
        if not ok:
            continue
        jar = jar_of(d, "in.jar")
        cfg = d / "pg.conf"
        cfg.write_text(f"-injars {jar}\n-outjars {d}/out.jar\n-libraryjars {os.environ.get('JAVA_HOME', '/usr/lib/jvm/java-17-openjdk-amd64')}/jmods/java.base.jmod(!**.jar;!module-info.class)\n"
                       f"-libraryjars {os.environ.get('JAVA_HOME', '/usr/lib/jvm/java-17-openjdk-amd64')}/jmods/java.logging.jmod(!**.jar;!module-info.class)\n-dontwarn\n-keep public class BenchApp {{ public static void main(java.lang.String[]); }}\n-repackageclasses ''\n-allowaccessmodification\n")
        r = subprocess.run(f"java -cp {pgclasspath} proguard.ProGuard @{cfg}", shell=True, capture_output=True, text=True)
        if r.returncode or not (d / "out.jar").exists():
            print("proguard failed", k, (r.stdout + r.stderr)[-300:])
            continue
        findings = [F(alg, "called", f"BenchApp.java: {SN[k]['call']} (obfuscated by ProGuard {PG_VER}: renaming/shrinking, string constants kept in clear)", "jvm-api", **p) for alg, p in SN[k]["gt"]]
        em.emit(f"jvm/obfuscated/proguard/{k}.jar", d / "out.jar", type="jvm", group=f"jvm/pg/{k}", categories=["jvm-api"], findings=findings,
                derivation=f"Same program as jvm snippet {k}, compiled --release 17 and processed by ProGuard {PG_VER} (renaming, shrinking, repackaging).",
                recipe="generators/jvm/gen_jvm.py ProGuard", tags=["obfuscated", "proguard", "release-17"], build={"proguard": PG_VER}, licences=["generated"], reproducible=False, repro_note="ProGuard output order is not guaranteed stable")
em.flush()
print("emitted", len(em.ids), "jvm inputs")
