#!/usr/bin/env python3
"""JVM library inputs (GAPS.md step 4): the Java crypto libraries our scanner has rules for, beyond JCA and Bouncy Castle.

Tink 1.15.0, Jasypt 1.9.3, Spring Security crypto 6.3.4 (+ bcprov 1.80 for its Argon2 / SCrypt encoders),
Nimbus JOSE+JWT 9.41.2, jose4j 0.9.6, Apache Commons Crypto 1.2.0 -- all Apache-2.0, pinned in a pom; Maven
resolves their dependencies inside maven:3.9.9-eclipse-temurin-21.

Each app (1-3 snippets of one library) is compiled with javac --release 17 and RUN before emission, then emitted
as the .class, a thin .jar, and every 3rd as a fat .jar with the libraries unpacked inside (the libraries' other
algorithms are `also_present`, not scored).  Hiding variants for Java already exist (gen_jvm.py `hard:*`,
ProGuard); this module adds library coverage.
"""
import json
import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter  # noqa: E402
from script_common import Snippets, docker, present  # noqa: E402

ROOT = HERE.parent.parent
W = Path(os.environ.get("BJVMLIBGEN", ROOT / "build" / "jvmlib_work"))
IMG = "maven:3.9.9-eclipse-temurin-21"
DEPS = {  # artifact: (groupId, version, licence, families present when the jar is inside)
    "tink": ("com.google.crypto.tink", "1.15.0", "Apache-2.0", ["AES", "ChaCha", "XChaCha", "ECDSA", "ECDH", "EdDSA", "XDH", "RSA", "HMAC", "HKDF", "SHA-2", "AES-SIV", "HPKE", "RNG"]),
    "jasypt": ("org.jasypt", "1.9.3", "Apache-2.0", ["PBKDF1", "PBKDF2", "MD5", "SHA-1", "SHA-2", "DES", "3DES", "AES", "RC2", "RC4", "HMAC", "RNG"]),
    "spring-security-crypto": ("org.springframework.security", "6.3.4", "Apache-2.0", ["bcrypt", "Argon2", "scrypt", "PBKDF2", "AES", "HMAC", "SHA-2", "SHA-1", "MD5", "RNG"]),
    "nimbus-jose-jwt": ("com.nimbusds", "9.41.2", "Apache-2.0", ["RSA", "ECDSA", "ECDH", "EdDSA", "XDH", "HMAC", "AES", "SHA-2", "PBKDF2", "ChaCha", "XChaCha", "EC-curve"]),
    "jose4j": ("org.bitbucket.b_c", "0.9.6", "Apache-2.0", ["RSA", "ECDSA", "ECDH", "EdDSA", "HMAC", "AES", "SHA-2", "PBKDF2", "EC-curve"]),
    "commons-crypto": ("org.apache.commons", "1.2.0", "Apache-2.0", ["AES", "RNG", "DRBG"]),
    "commons-logging": ("commons-logging", "1.3.4", "Apache-2.0", []),
    "slf4j-api": ("org.slf4j", "2.0.16", "MIT", []),                      # jose4j logs through it    # Spring's encoders log through it (optional dependency)
    "bcprov-jdk18on": ("org.bouncycastle", "1.80", "MIT", ["AES", "Argon2", "scrypt", "SHA-2", "SHA-3", "BLAKE2", "RSA", "ECDSA", "EdDSA", "HMAC"]),
}
LIBNAME = {"tink": "Tink", "jasypt": "Jasypt", "spring": "Spring Security Crypto", "nimbus": "Nimbus JOSE+JWT", "jose4j": "jose4j", "commons": "Apache Commons Crypto"}
ARTIFACT = {"tink": "tink", "jasypt": "jasypt", "spring": "spring-security-crypto", "nimbus": "nimbus-jose-jwt", "jose4j": "jose4j", "commons": "commons-crypto"}
IMPORTS = {
    "tink": ["com.google.crypto.tink.*", "com.google.crypto.tink.aead.AeadConfig", "com.google.crypto.tink.signature.SignatureConfig",
             "com.google.crypto.tink.mac.MacConfig", "com.google.crypto.tink.hybrid.HybridConfig", "com.google.crypto.tink.daead.DeterministicAeadConfig"],
    "jasypt": ["org.jasypt.encryption.pbe.StandardPBEStringEncryptor", "org.jasypt.iv.RandomIvGenerator", "org.jasypt.digest.StandardStringDigester",
               "org.jasypt.util.password.StrongPasswordEncryptor"],
    "spring": ["org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder", "org.springframework.security.crypto.argon2.Argon2PasswordEncoder",
               "org.springframework.security.crypto.scrypt.SCryptPasswordEncoder", "org.springframework.security.crypto.password.Pbkdf2PasswordEncoder",
               "org.springframework.security.crypto.encrypt.Encryptors"],
    "nimbus": ["com.nimbusds.jose.*", "com.nimbusds.jose.crypto.*", "com.nimbusds.jose.jwk.*", "com.nimbusds.jose.jwk.gen.*", "com.nimbusds.jwt.*"],
    "jose4j": ["org.jose4j.jws.*", "org.jose4j.jwe.*", "org.jose4j.jwk.*", "org.jose4j.keys.*"],
    "commons": ["org.apache.commons.crypto.cipher.CryptoCipher", "org.apache.commons.crypto.utils.Utils", "java.util.Properties",
                "javax.crypto.Cipher", "javax.crypto.spec.SecretKeySpec", "javax.crypto.spec.IvParameterSpec"],
}
CAT = ["jvm-api"]
S = Snippets()
S256 = ("SHA-256", {})
# ---- Tink (key templates by name)
for key, reg, tmpl, prim, gt in [
        ("tk_aesgcm", "AeadConfig", "AES256_GCM", "Aead", [("AES-256-GCM", {})]),
        ("tk_xchacha", "AeadConfig", "XCHACHA20_POLY1305", "Aead", [("XChaCha20-Poly1305", {})]),
        ("tk_aessiv", "DeterministicAeadConfig", "AES256_SIV", "DeterministicAead", [("AES-256-SIV", {})]),
        ("tk_ecdsa", "SignatureConfig", "ECDSA_P256", "PublicKeySign", [("ECDSA", {"curve": "secp256r1"}), S256]),
        ("tk_ed25519", "SignatureConfig", "ED25519", "PublicKeySign", [("Ed25519", {})]),
        ("tk_hmac", "MacConfig", "HMAC_SHA256_256BITTAG", "Mac", [("HMAC", {"hash": "SHA-256"}), S256]),
        ("tk_hpke", "HybridConfig", "DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM", "HybridEncrypt",
         [("HPKE", {}), ("X25519", {}), ("HKDF", {"hash": "SHA-256"}), ("AES-256-GCM", {})])]:
    use = {"Aead": 'p.encrypt(new byte[4], new byte[0]);', "DeterministicAead": 'p.encryptDeterministically(new byte[4], new byte[0]);',
           "PublicKeySign": 'p.sign(new byte[4]);', "Mac": 'p.computeMac(new byte[4]);', "HybridEncrypt": 'p.encrypt(new byte[4], new byte[0]);'}[prim]
    h = "h.getPublicKeysetHandle()" if prim == "HybridEncrypt" else "h"
    S.add(key, ["tink"], f'{{ {reg}.register(); KeysetHandle h = KeysetHandle.generateNew(KeyTemplates.get("{tmpl}")); {prim} p = {h}.getPrimitive({prim}.class); {use} }}',
          gt, f'KeyTemplates.get("{tmpl}")')
# ---- Jasypt
S.add("js_default", ["jasypt"], '{ StandardPBEStringEncryptor e = new StandardPBEStringEncryptor(); e.setPassword("pw"); e.encrypt("m"); }',
      [("PBKDF1", {}), ("MD5", {}), ("DES", {})], "new StandardPBEStringEncryptor(); e.setPassword")   # default PBEWithMD5AndDES
S.add("js_aes", ["jasypt"], '{ StandardPBEStringEncryptor e = new StandardPBEStringEncryptor(); e.setAlgorithm("PBEWITHHMACSHA512ANDAES_256"); '
      'e.setIvGenerator(new RandomIvGenerator()); e.setPassword("pw"); e.encrypt("m"); }',
      [("AES-256-CBC", {}), ("PBKDF2", {"hash": "SHA-512"}), ("SHA-512", {})], 'setAlgorithm("PBEWITHHMACSHA512ANDAES_256")')
S.add("js_digest_md5", ["jasypt"], '{ new StandardStringDigester().digest("m"); }', [("MD5", {})], "new StandardStringDigester().digest")   # default MD5
S.add("js_digest_sha256", ["jasypt"], '{ StandardStringDigester d = new StandardStringDigester(); d.setAlgorithm("SHA-256"); d.digest("m"); }', [S256], 'd.setAlgorithm("SHA-256")')
S.add("js_strong_pw", ["jasypt"], '{ new StrongPasswordEncryptor().encryptPassword("pw"); }', [S256], "new StrongPasswordEncryptor()")   # SHA-256, 100000 iterations
# ---- Spring Security crypto
S.add("sp_bcrypt", ["spring"], '{ new BCryptPasswordEncoder(12).encode("pw"); }', [("bcrypt", {})], "new BCryptPasswordEncoder(12)")
S.add("sp_argon2", ["spring"], '{ Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8().encode("pw"); }', [("Argon2id", {})], "Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8()")
S.add("sp_scrypt", ["spring"], '{ SCryptPasswordEncoder.defaultsForSpringSecurity_v5_8().encode("pw"); }', [("scrypt", {})], "SCryptPasswordEncoder.defaultsForSpringSecurity_v5_8()")
S.add("sp_pbkdf2", ["spring"], '{ Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8().encode("pw"); }', [("PBKDF2", {"hash": "SHA-256"}), S256],
      "Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8()")
S.add("sp_stronger", ["spring"], '{ Encryptors.stronger("pw", "5c0744940b5c369b").encrypt(new byte[4]); }', [("AES-256-GCM", {}), ("PBKDF2", {"hash": "SHA-1"}), ("SHA-1", {})],
      "Encryptors.stronger(")
S.add("sp_standard", ["spring"], '{ Encryptors.standard("pw", "5c0744940b5c369b").encrypt(new byte[4]); }', [("AES-256-CBC", {}), ("PBKDF2", {"hash": "SHA-1"}), ("SHA-1", {})],
      "Encryptors.standard(")
# ---- Nimbus JOSE+JWT
CLAIMS = 'new JWTClaimsSet.Builder().subject("s").build()'
S.add("nb_hs256", ["nimbus"], f'{{ SignedJWT j = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), {CLAIMS}); j.sign(new MACSigner(new byte[32])); }}',
      [("HMAC", {"hash": "SHA-256"}), S256], "JWSAlgorithm.HS256")
S.add("nb_rs256", ["nimbus"], f'{{ RSAKey k = new RSAKeyGenerator(2048).generate(); SignedJWT j = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), {CLAIMS}); j.sign(new RSASSASigner(k)); }}',
      [("RSA", {"key_bits": 2048, "padding": "PKCS1"}), S256], "new RSAKeyGenerator(2048)")
S.add("nb_es256", ["nimbus"], f'{{ ECKey k = new ECKeyGenerator(Curve.P_256).generate(); SignedJWT j = new SignedJWT(new JWSHeader(JWSAlgorithm.ES256), {CLAIMS}); j.sign(new ECDSASigner(k)); }}',
      [("ECDSA", {"curve": "secp256r1"}), S256], "new ECKeyGenerator(Curve.P_256)")
S.add("nb_ed25519", ["nimbus", "tink"], f'{{ OctetKeyPair k = new OctetKeyPairGenerator(Curve.Ed25519).generate(); SignedJWT j = new SignedJWT(new JWSHeader(JWSAlgorithm.EdDSA), {CLAIMS}); j.sign(new Ed25519Signer(k)); }}',
      [("Ed25519", {})], "new OctetKeyPairGenerator(Curve.Ed25519)")
S.add("nb_jwe", ["nimbus"], '{ RSAKey k = new RSAKeyGenerator(3072).generate(); JWEObject o = new JWEObject(new JWEHeader(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM), new Payload("m")); '
      'o.encrypt(new RSAEncrypter(k)); }', [("RSA", {"key_bits": 3072, "padding": "OAEP", "hash": "SHA-256"}), ("AES-256-GCM", {})], "JWEAlgorithm.RSA_OAEP_256")
# ---- jose4j
S.add("j4_hs256", ["jose4j"], '{ JsonWebSignature s = new JsonWebSignature(); s.setPayload("m"); s.setAlgorithmHeaderValue(AlgorithmIdentifiers.HMAC_SHA256); '
      's.setKey(new HmacKey(new byte[32])); s.getCompactSerialization(); }', [("HMAC", {"hash": "SHA-256"}), S256], "AlgorithmIdentifiers.HMAC_SHA256")
S.add("j4_es256", ["jose4j"], '{ EllipticCurveJsonWebKey k = EcJwkGenerator.generateJwk(EllipticCurves.P256); JsonWebSignature s = new JsonWebSignature(); s.setPayload("m"); '
      's.setAlgorithmHeaderValue(AlgorithmIdentifiers.ECDSA_USING_P256_CURVE_AND_SHA256); s.setKey(k.getPrivateKey()); s.getCompactSerialization(); }',
      [("ECDSA", {"curve": "secp256r1"}), S256], "EllipticCurves.P256")
S.add("j4_rs256", ["jose4j"], '{ RsaJsonWebKey k = RsaJwkGenerator.generateJwk(2048); JsonWebSignature s = new JsonWebSignature(); s.setPayload("m"); '
      's.setAlgorithmHeaderValue(AlgorithmIdentifiers.RSA_USING_SHA256); s.setKey(k.getPrivateKey()); s.getCompactSerialization(); }',
      [("RSA", {"key_bits": 2048, "padding": "PKCS1"}), S256], "RsaJwkGenerator.generateJwk(2048)")
S.add("j4_jwe", ["jose4j"], '{ JsonWebEncryption e = new JsonWebEncryption(); e.setPayload("m"); e.setAlgorithmHeaderValue(KeyManagementAlgorithmIdentifiers.DIRECT); '
      'e.setEncryptionMethodHeaderParameter(ContentEncryptionAlgorithmIdentifiers.AES_128_CBC_HMAC_SHA_256); e.setKey(new AesKey(new byte[32])); e.getCompactSerialization(); }',
      [("AES-128-CBC", {}), ("HMAC", {"hash": "SHA-256"}), S256], "AES_128_CBC_HMAC_SHA_256")
# ---- Apache Commons Crypto
S.add("cc_aescbc", ["commons"], '{ CryptoCipher c = Utils.getCipherInstance("AES/CBC/PKCS5Padding", new Properties()); '
      'c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[16], "AES"), new IvParameterSpec(new byte[16])); c.doFinal(new byte[16], 0, 16, new byte[32], 0); }',
      [("AES-128-CBC", {})], 'getCipherInstance("AES/CBC/PKCS5Padding"')
S.add("cc_aesctr", ["commons"], '{ CryptoCipher c = Utils.getCipherInstance("AES/CTR/NoPadding", new Properties()); '
      'c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(new byte[32], "AES"), new IvParameterSpec(new byte[16])); c.doFinal(new byte[16], 0, 16, new byte[16], 0); }',
      [("AES-256-CTR", {})], 'getCipherInstance("AES/CTR/NoPadding"')


def java_source(keys):
    imps = []
    for lib in S.libs_of(keys):
        for i in IMPORTS[lib]:
            if i not in imps:
                imps.append(i)
    lines = ["// generated by generators/jvm/gen_jvm_libs.py (crypto-bench); every call below is expected in the answer key"]
    lines += [f"import {i};" for i in imps]
    lines += ["", "public class BenchApp {", "    public static void main(String[] args) throws Exception {"]
    lines += ["        " + S[k]["code"] for k in keys]
    lines += ['        System.out.println("ok");', "    }", "}", ""]
    return "\n".join(lines)


def pom():
    deps = "".join(f"<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{v}</version></dependency>" for a, (g, v, _, _) in DEPS.items())
    return ('<?xml version="1.0" encoding="UTF-8"?><project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
            f'<groupId>bench</groupId><artifactId>jvmlibs</artifactId><version>1</version><dependencies>{deps}</dependencies></project>\n')


def main():
    shutil.rmtree(W, ignore_errors=True)
    (W / "apps").mkdir(parents=True)
    (W / "pom.xml").write_text(pom(), encoding="utf-8")
    print("maven: resolving pinned libraries ...", flush=True)
    docker(W, IMG, "mvn -q -B -Dmaven.repo.local=/w/.m2 dependency:copy-dependencies -DoutputDirectory=/w/lib && ls lib > lib.txt", timeout=3600)
    jv = docker(W, IMG, "javac -version 2>&1").stdout.strip()
    em = Emitter("jvm_libs")
    plan = []
    for pi, ks in enumerate(S.programs(sizes=(1, 2, 1, 2))):
        name = f"jl{pi:02d}_" + "+".join(ks)[:60]
        d = W / "apps" / name
        (d / "src").mkdir(parents=True)
        (d / "src" / "BenchApp.java").write_text(java_source(ks), encoding="utf-8", newline="\n")
        plan.append((pi, name, ks))
    print(f"{len(plan)} apps: javac --release 17, run, jar ...", flush=True)
    r = docker(W, IMG, "fail=0; for d in apps/*/; do javac -nowarn -Xlint:none --release 17 -cp 'lib/*' -d $d/classes $d/src/BenchApp.java 2>$d/javac.log "
                       "|| { echo \"JAVAC $d\"; tail -c 1500 $d/javac.log; fail=1; continue; }; "
                       "out=$(timeout 300 java -cp \"$d/classes:lib/*\" BenchApp 2>&1) || { echo \"RUN $d: $out\" | tail -c 1500; fail=1; continue; }; "
                       "(cd $d/classes && jar --create --file ../app.jar --main-class BenchApp .) ; done; exit $fail", check=False, timeout=7200)
    if r.returncode:
        raise RuntimeError("generated Java programs failed:\n" + r.stdout[-8000:] + r.stderr[-2000:])
    for pi, name, ks in plan:
        d = W / "apps" / name
        src = (d / "src" / "BenchApp.java").read_text(encoding="utf-8")
        libs = S.libs_of(ks)
        arts = [ARTIFACT[l] for l in libs]
        if "spring" in libs and any(k in ("sp_argon2", "sp_scrypt") for k in ks):
            arts.append("bcprov-jdk18on")       # Spring's Argon2 / SCrypt encoders run on Bouncy Castle
        if "spring" in libs:
            arts.append("commons-logging")
        if "jose4j" in libs:
            arts.append("slf4j-api")
        libd = [{"name": LIBNAME[l], "version": DEPS[ARTIFACT[l]][1]} for l in libs]
        common = dict(group=f"jvmlib/{name}", categories=CAT, libraries=libd, licences=["generated"] + [f"{a} {DEPS[a][1]} ({DEPS[a][2]})" for a in arts])
        fs = S.findings(ks, src, "BenchApp.java", "jvm-api")
        rec = f"generators/jvm/gen_jvm_libs.py (javac --release 17, {jv}; run before emission)"
        der = "Program generated from snippet templates, compiled and run against the pinned libraries; each finding is the call at the evidence line."
        em.emit(f"jvm/libs/class/{name}.class", d / "classes" / "BenchApp.class", type="jvm", findings=fs, recipe=rec, derivation=der, tags=["class", "release-17"], **common)
        em.emit(f"jvm/libs/jar/{name}.jar", d / "app.jar", type="jvm", findings=fs, recipe=rec + "; jar", derivation=der, tags=["jar", "release-17"], **common)
        if pi % 3 == 0:
            jars = " ".join(f"lib/{j}" for j in sorted(os.listdir(W / "lib")) if any(j.startswith(a + "-") for a in arts) or
                            (("tink" in arts) and (j.startswith("protobuf-java-") or j.startswith("gson-"))))
            docker(W, IMG, f"set -e; rm -rf apps/{name}/fat && mkdir -p apps/{name}/fat && cd apps/{name}/fat && for j in {' '.join('/w/' + x for x in jars.split())}; do jar xf $j; done; "
                           f"rm -rf META-INF/*.SF META-INF/*.RSA META-INF/*.DSA; cp -r ../classes/. . && jar --create --file ../fat.jar --main-class BenchApp . && cd /w && java -jar apps/{name}/fat.jar | grep -q ok")
            also = present(sorted({f for a in arts for f in DEPS[a][3]}))
            em.emit(f"jvm/libs/fatjar/{name}.fat.jar", d / "fat.jar", type="jvm", findings=fs, recipe=rec + "; fat jar (libraries unpacked inside)",
                    derivation=der + " The libraries are inside the jar: their other algorithms are present, not scored.", also_present=also, tags=["jar", "fatjar", "release-17"], **common)
    em.flush()
    print("emitted", len(em.ids), "jvm library inputs")


if __name__ == "__main__":
    main()
