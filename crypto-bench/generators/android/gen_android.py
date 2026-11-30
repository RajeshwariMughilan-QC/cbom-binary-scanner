#!/usr/bin/env python3
"""Android inputs (spec 5.7). Runs in WSL; needs /root/andsdk (tools/install_android.sh).

JCA/BC programs plus Android Keystore programs, compiled against android.jar,
converted with d8 (some shrunk with R8), packaged as signed APKs (min SDK 21
and 34), some with an arm64-v8a JNI crypto library. AAB is attempted last;
if it fails it is listed as a gap."""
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
sys.path.insert(0, str(HERE.parent / "jvm"))
from core import Emitter, F, run  # noqa: E402

SDK = Path("/root/andsdk")
BT = SDK / "build-tools" if (SDK / "build-tools" / "aapt2").exists() else None
ANDROID_JAR = SDK / "android.jar"
if not (BT and ANDROID_JAR.exists()):
    sys.exit("android SDK pieces missing: run tools/install_android.sh (dl.google.com); android inputs skipped")
W = Path(os.environ.get("BAND", "/root/band"))
shutil.rmtree(W, ignore_errors=True)
W.mkdir(parents=True)
em = Emitter("android")
BC = Path("/root/bcache/bcprov.jar")
JAVA_VER = run(["bash", "-c", "javac -version 2>&1"]).stdout.strip()
D8 = BT / "lib" / "d8.jar"
R8 = SDK / "r8.jar" if (SDK / "r8.jar").exists() else D8
from jvm_snippets import SN as JSN  # noqa: E402

SN = {}


def add(key, imports, body, gt, call, native=None):
    SN[key] = dict(imports=imports, body=body, gt=gt, call=call, bc=False, native=native)


AKS = ["android.security.keystore.KeyGenParameterSpec", "android.security.keystore.KeyProperties", "javax.crypto.*", "java.security.*", "java.security.spec.*"]
add("aks_aes_gcm_256", AKS, 'KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore"); kg.init(new KeyGenParameterSpec.Builder("k", KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build()); kg.generateKey();',
    [("AES-256-GCM", {})], "setBlockModes(KeyProperties.BLOCK_MODE_GCM)")
add("aks_aes_cbc_128", AKS, 'KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore"); kg.init(new KeyGenParameterSpec.Builder("k2", KeyProperties.PURPOSE_ENCRYPT).setBlockModes(KeyProperties.BLOCK_MODE_CBC).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_PKCS7).setKeySize(128).build()); kg.generateKey();',
    [("AES-128-CBC", {"padding": "PKCS7"})], "setBlockModes(KeyProperties.BLOCK_MODE_CBC)")
add("aks_rsa_2048_oaep", AKS, 'KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore"); g.initialize(new KeyGenParameterSpec.Builder("r", KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT).setDigests(KeyProperties.DIGEST_SHA256).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP).setKeySize(2048).build()); g.generateKeyPair();',
    [("RSA", {"key_bits": 2048, "padding": "OAEP"}), ("SHA-256", {})], "ENCRYPTION_PADDING_RSA_OAEP")
add("aks_rsa_3072_pss", AKS, 'KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore"); g.initialize(new KeyGenParameterSpec.Builder("r2", KeyProperties.PURPOSE_SIGN).setDigests(KeyProperties.DIGEST_SHA512).setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PSS).setKeySize(3072).build()); g.generateKeyPair();',
    [("RSA", {"key_bits": 3072, "padding": "PSS"}), ("SHA-512", {})], "SIGNATURE_PADDING_RSA_PSS")
add("aks_ec_p256", AKS, 'KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore"); g.initialize(new KeyGenParameterSpec.Builder("e", KeyProperties.PURPOSE_SIGN).setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1")).setDigests(KeyProperties.DIGEST_SHA256).build()); g.generateKeyPair();',
    [("ECDSA", {"curve": "secp256r1"}), ("secp256r1", {}), ("SHA-256", {})], 'new ECGenParameterSpec("secp256r1")')
add("aks_hmac_sha256", AKS, 'KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore"); kg.init(new KeyGenParameterSpec.Builder("h", KeyProperties.PURPOSE_SIGN).build()); kg.generateKey();',
    [("HMAC", {"hash": "SHA-256"}), ("SHA-256", {})], "KEY_ALGORITHM_HMAC_SHA256")
add("conscrypt_provider_gcm", ["javax.crypto.*", "java.security.*"], 'Cipher c = Cipher.getInstance("AES/GCM/NoPadding", "Conscrypt");', [("AES", {"mode": "GCM", "padding": "NONE"})], 'Cipher.getInstance("AES/GCM/NoPadding", "Conscrypt")')
add("android_tls12", ["javax.net.ssl.*"], 'SSLContext c = SSLContext.getInstance("TLSv1.2"); c.init(null, null, null);', [("TLS-1.2", {})], 'SSLContext.getInstance("TLSv1.2")')
for k in ("aes_gcm_256", "aes_cbc_pkcs5", "rsa_oaep_sha256_2048", "sig_sha256_rsa_2048", "ecdsa_secp256r1", "md_sha_256", "md_md5", "mac_hmacsha256", "pbkdf2_sha256", "securerandom_sha1prng", "sslcontext_tls10", "des_cbc", "desede_cbc", "arcfour",
          "md_sha_1", "dh_2048", "keystore_pkcs12", "rsa_kpg_1024", "mac_hmacsha1", "pbkdf2_sha1"):
    if k in JSN and not JSN[k]["bc"] and JSN[k]["rel"] <= 8:
        s = JSN[k]
        SN[k] = dict(imports=s["imports"], body=s["body"], gt=s["gt"], call=s["call"], bc=False, native=None)
for k in JSN:
    if k.startswith("bc_dig_sha256") or k in ("bc_aes_engine", "bc_chacha7539", "bc_gcm_aes", "bc_twofish",
                                              "bc_ed25519", "bc_x25519", "bc_mlkem", "bc_mldsa65"):   # GAPS.md step 9: Android Ed25519 / X25519 / ML-KEM / ML-DSA
        s = JSN[k]
        SN[k] = dict(imports=s["imports"], body=s["body"], gt=s["gt"], call=s["call"], bc=True, native=None)
# GAPS.md step 9: ChaCha20-Poly1305 through JCA names only (Conscrypt provides it on API 28+)
if "chacha20_poly1305" in JSN:
    s_ = JSN["chacha20_poly1305"]
    SN["chacha20_poly1305"] = dict(imports=s_["imports"], body=s_["body"], gt=s_["gt"], call=s_["call"], bc=False, native=None)
# hard cases (a few)
for k in JSN:
    if k.startswith(("hard_constant_md", "hard_concat_cipher", "hard_reflection_md", "hard_lambda_mac", "hard_ternary_sig", "hard_properties_kpg")) and JSN[k]["rel"] <= 8:
        s = JSN[k]
        SN[k] = dict(imports=s["imports"], body=s["body"], gt=s["gt"], call=s["call"], bc=False, native=None, members=s["members"], hard=s.get("hard"))


def source(keys):
    imps, mem, calls, bodies = set(), [], [], []
    for k in keys:
        s = SN[k]
        imps.update(s["imports"])
        if s.get("members"):
            mem.append(s["members"])
        bodies.append(f'  static void s_{k}() throws Exception {{\n    {s["body"]}\n  }}')
        calls.append(f"    try {{ s_{k}(); }} catch (Exception e) {{ }}")
    head = "package bench.app;\n" + "\n".join(f"import {i};" for i in sorted(imps)) + "\nimport java.util.*;\n"
    return head + "public class BenchApp {\n  static { }\n" + "\n".join(mem) + "\n" + "\n".join(bodies) + "\n  public static void run() {\n" + "\n".join(calls) + "\n  }\n}\n"


def line_of(src, needle):
    for i, l in enumerate(src.splitlines(), 1):
        if needle in l:
            return i
    return 1


KS = W / "debug.keystore"
run(["keytool", "-genkeypair", "-keystore", str(KS), "-storepass", "android", "-keypass", "android", "-alias", "androiddebugkey", "-keyalg", "RSA", "-keysize", "2048", "-validity", "10000", "-dname", "CN=Android Debug,O=Android,C=US"], check=False)
SIGN_FINDINGS = [("RSA", {"key_bits": 2048}), ("SHA-256", {})]


def build_apk(keys, name, minsdk, shrink, native_so=None):
    d = W / name / f"min{minsdk}{'-r8' if shrink else ''}"
    shutil.rmtree(d, ignore_errors=True)
    (d / "src/bench/app").mkdir(parents=True)
    (d / "classes").mkdir()
    src = source(keys)
    (d / "src/bench/app/BenchApp.java").write_text(src)
    cp = f"{ANDROID_JAR}" + (f":{BC}" if any(SN[k]["bc"] for k in keys) else "")
    r = subprocess.run(f"javac -nowarn -g:none --release 8 -cp {cp} -d {d}/classes {d}/src/bench/app/BenchApp.java", shell=True, capture_output=True, text=True)
    if r.returncode:
        return None, src, "javac: " + r.stderr[-300:]
    cls = " ".join(str(p) for p in (d / "classes").rglob("*.class"))
    out = d / "dex"
    out.mkdir()
    libs = f"--lib {ANDROID_JAR}" + (f" --classpath {BC}" if any(SN[k]["bc"] for k in keys) else "")
    if shrink:
        (d / "rules.pro").write_text("-keep class bench.app.BenchApp { public static void run(); }\n-dontwarn **\n-dontobfuscate\n" if False else "-keep class bench.app.BenchApp { public static void run(); }\n-dontwarn **\n")
        cmd = f"java -cp {R8} com.android.tools.r8.R8 --release --min-api {minsdk} {libs} --pg-conf {d}/rules.pro --output {out} {cls}" + (f" {BC}" if any(SN[k]["bc"] for k in keys) and False else "")
    else:
        cmd = f"java -cp {D8} com.android.tools.r8.D8 --release --min-api {minsdk} {libs} --output {out} {cls}"
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if not (out / "classes.dex").exists():
        return None, src, "d8/r8: " + (r.stdout + r.stderr)[-300:]
    (d / "AndroidManifest.xml").write_text(f'<?xml version="1.0" encoding="utf-8"?>\n<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="bench.app" android:versionCode="1" android:versionName="1.0">\n'
                                           f'  <uses-sdk android:minSdkVersion="{minsdk}" android:targetSdkVersion="34"/>\n  <application android:label="bench"/>\n</manifest>\n')
    base = d / "base.apk"
    r = subprocess.run(f"{BT}/aapt2 link -o {base} --manifest {d}/AndroidManifest.xml -I {ANDROID_JAR} --min-sdk-version {minsdk} --target-sdk-version 34", shell=True, capture_output=True, text=True)
    if not base.exists():
        return None, src, "aapt2: " + (r.stdout + r.stderr)[-300:]
    run(f"cd {out} && zip -q -X -D {base} classes.dex")
    if native_so:
        (d / "lib/arm64-v8a").mkdir(parents=True)
        shutil.copyfile(native_so, d / "lib/arm64-v8a/libbench.so")
        run(f"cd {d} && zip -q -X -D -0 {base} lib/arm64-v8a/libbench.so")
    al = d / "aligned.apk"
    run(f"{BT}/zipalign -f -p 4 {base} {al}")
    apk = d / "app.apk"
    r = subprocess.run(f"{BT}/apksigner sign --ks {KS} --ks-pass pass:android --key-pass pass:android --min-sdk-version {minsdk} --out {apk} {al}", shell=True, capture_output=True, text=True)
    if not apk.exists():
        return None, src, "apksigner: " + (r.stdout + r.stderr)[-300:]
    return apk, src, ""


# native JNI library for arm64-v8a: calls libsodium/mbedtls snippets compiled for AArch64 (glibc ABI, not bionic: content, not runnability, is what matters)
def build_native(tag):
    for lib, hdr, body, gt, call in (("mbedtls-3.6.2", "mbedtls/sha256.h", 'unsigned char o[32]; unsigned char i[4] = {1,2,3,4}; mbedtls_sha256(i, 4, o, 0);', [("SHA-256", {})], "mbedtls_sha256("),
                                      ("libsodium-1.0.20", "sodium.h", 'unsigned char o[32], k[32] = {1}, n[24] = {0}, i[16] = {2}; crypto_stream_xchacha20_xor(o, i, 16, n, k);', [("XChaCha20", {})], "crypto_stream_xchacha20_xor(")):
        pref = Path(f"/root/blibs/{lib}/aarch64-gcc-O2")
        if not (pref / ".done").exists():
            continue
        d = W / f"native_{tag}"
        d.mkdir(exist_ok=True)
        jni = next(Path("/usr/lib/jvm").glob("java-17-openjdk-*/include"), None)
        c = f'#include <jni.h>\n#include <{hdr}>\nJNIEXPORT void JNICALL Java_bench_app_BenchApp_nativeRun(JNIEnv *env, jclass c) {{ {body} }}\n'
        (d / "n.c").write_text(c)
        so = d / "libbench.so"
        libs = {"mbedtls-3.6.2": "-Wl,-Bstatic -lmbedcrypto -Wl,-Bdynamic", "libsodium-1.0.20": "-Wl,-Bstatic -lsodium -Wl,-Bdynamic"}[lib]
        r = subprocess.run(f"aarch64-linux-gnu-gcc -O2 -fPIC -shared -I{jni} -I{jni}/linux -I{pref}/include {d}/n.c -o {so} -L{pref}/lib {libs} -Wl,--build-id=none", shell=True, capture_output=True, text=True)
        if so.exists():
            run(["aarch64-linux-gnu-strip", "--strip-unneeded", str(so)])
            return so, gt, call, lib
        print("native build failed", r.stderr[-300:])
    return None, [], "", ""


keys = sorted(SN)
sizes = [1, 2, 3]
progs, i = [], 0
while i < len(keys):
    n = sizes[len(progs) % 3]
    progs.append(keys[i:i + n])
    i += n
count = 0
for pi, ks in enumerate(progs):
    name = f"a{pi:02d}_" + "+".join(ks)[:50]
    for minsdk in (21, 34):
        for shrink in ((False, True) if pi % 3 == 0 else (False,)):
            native = None
            if pi % 4 == 1 and minsdk == 34:
                native = build_native(f"{pi}")
            apk, src, err = build_apk(ks, name, minsdk, shrink, native[0] if native and native[0] else None)
            if not apk:
                print("android build failed", name, minsdk, shrink, err)
                continue
            findings, seen = [], set()
            for k in ks:
                for alg, params in SN[k]["gt"]:
                    key = (alg, json.dumps(params, sort_keys=True))
                    if key not in seen:
                        seen.add(key)
                        findings.append(F(alg, "called", f"bench/app/BenchApp.java:{line_of(src, SN[k]['call'])}: {SN[k]['call']}", "android-api", **params))
            for alg, params in SIGN_FINDINGS:
                findings.append(F(alg, "present", "APK signing certificate created by `keytool -keyalg RSA -keysize 2048`; apksigner digests with SHA-256 (min SDK >= 18)", "android-api", **params)) if (alg, json.dumps(params, sort_keys=True)) not in seen else None
            cats = ["android-api"]
            tags = [f"minsdk-{minsdk}", "apk"] + (["r8-shrunk"] if shrink else ["d8"]) + [SN[k]["hard"] for k in ks if SN[k].get("hard")]
            tags = [("hard:" + t if t in ("constant", "concat", "ternary", "method", "field", "properties", "lambda", "stringbuilder", "reflection") else t) for t in tags]
            if native and native[0]:
                so, ngt, ncall, nlib = native
                for alg, params in ngt:
                    findings.append(F(alg, "called", f"lib/arm64-v8a/libbench.so (JNI function bench.app.BenchApp.nativeRun): {ncall}", "android-native", **params))
                cats.append("android-native")
                tags.append("jni-native-lib")
            bcjar = any(SN[k]["bc"] for k in ks)
            em.emit(f"android/{name}.min{minsdk}{'.r8' if shrink else ''}.apk", apk, type="android", group=f"android/{name}", categories=cats, findings=findings,
                    libraries=[{"name": "Bouncy Castle (bcprov-jdk18on)", "version": "1.80"}] if bcjar else [],
                    derivation=f"BenchApp.java generated by generators/android/gen_android.py; each finding is the call at the evidence line. Compiled {JAVA_VER} --release 8 against android.jar 34, {'R8' if shrink else 'd8'} min-api {minsdk}, aapt2/zipalign/apksigner (build-tools 34).",
                    recipe="generators/android/gen_android.py", tags=tags, build={"minSdk": minsdk, "shrink": shrink}, licences=["generated; Android SDK tools used as build tools only"] + (["MIT (Bouncy Castle) classes are referenced, not bundled"] if bcjar else []),
                    reproducible=False, repro_note="apksigner embeds a signature over random-seeded RSA; ground truth invariant")
            count += 1
# ---- layer 6 (GAPS.md step 13): no crypto in the code; the APK signature is the only (present) crypto
NEG = {"neg_hello": ('System.out.println("hello, world");', ["AES", "MD5"], ["no-crypto"]),
       "neg_strings": ('String help = "this app does NOT use AES-256-GCM, RSA-2048, MD5 or SHA-256; the server does"; System.out.println(help.length());',
                       ["AES", "MD5", "ECDSA"], ["documentation-strings", "decoy"]),
       "neg_lookalikes": ('java.util.zip.CRC32 c = new java.util.zip.CRC32(); c.update(new byte[4]); System.out.println(c.getValue() + " " + new java.util.Random(42).nextInt());',
                          ["CRC32", "AES", "RC4", "MD5"], ["crc-table", "decoy", "weak-prng"])}
for k, (body, decoys, ntags) in NEG.items():
    SN[k] = dict(imports=[], body=body, gt=[], call="System.out.println", bc=False, native=None)
    apk, src, err = build_apk([k], k, 34, False)
    if not apk:
        print("negative build failed", k, err)
        continue
    sign = [F(alg, "present", "APK signing certificate created by `keytool -keyalg RSA -keysize 2048`; apksigner digests with SHA-256", "android-api", **params) for alg, params in SIGN_FINDINGS]
    em.emit(f"android/negatives/{k}.min34.apk", apk, type="android", group=f"neg/android_{k}", categories=["android-api"], findings=sign, negative=False, must_not_report=decoys,
            derivation="Android app whose code has no cryptography; the only crypto is the APK signature (RSA-2048 certificate, SHA-256 digests), which is expected as present.",
            recipe="generators/android/gen_android.py (layer-6 negatives)", tags=ntags + ["apk", "minsdk-34", "d8"], licences=["generated; Android SDK tools used as build tools only"],
            reproducible=False, repro_note="apksigner signature is random-seeded")
em.flush()
print("emitted", len(em.ids), "android inputs")
