#!/usr/bin/env python3
"""Windows PE inputs (spec 5.3): programs using CNG (BCryptOpenAlgorithmProvider with each BCRYPT_*_ALGORITHM identifier),
legacy CryptoAPI (CryptAcquireContext, CALG_*) and NCrypt, cross-compiled with mingw-w64 (x86-64 and i686, EXE and DLL,
unstripped and stripped).  clang-cl/MSVC are not available here (see DECISIONS).  Runs in WSL."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter, F, run  # noqa: E402

W = Path(os.environ.get("BPE", "/root/bpe"))
shutil.rmtree(W, ignore_errors=True)
W.mkdir(parents=True)
em = Emitter("windows_pe")
MINGW = run(["x86_64-w64-mingw32-gcc", "--version"]).stdout.splitlines()[0]
SN = {}


def add(key, api, body, gt, call):
    SN[key] = dict(api=api, body=body, gt=gt, call=call)


CNG_PRE = '#include <windows.h>\n#include <bcrypt.h>\n#include <stdio.h>\n'
CNG_OPEN = lambda ident, extra="": f'BCRYPT_ALG_HANDLE h = NULL; NTSTATUS st = BCryptOpenAlgorithmProvider(&h, {ident}, NULL, {extra or 0}); if (st == 0) BCryptCloseAlgorithmProvider(h, 0);'
for key, ident, gt in [
    ("cng_aes", "BCRYPT_AES_ALGORITHM", [("AES", {})]), ("cng_3des", "BCRYPT_3DES_ALGORITHM", [("3DES", {})]), ("cng_des", "BCRYPT_DES_ALGORITHM", [("DES", {})]),
    ("cng_rc2", "BCRYPT_RC2_ALGORITHM", [("RC2", {})]), ("cng_rc4", "BCRYPT_RC4_ALGORITHM", [("RC4", {})]), ("cng_md5", "BCRYPT_MD5_ALGORITHM", [("MD5", {})]),
    ("cng_md4", "BCRYPT_MD4_ALGORITHM", [("MD4", {})]), ("cng_sha1", "BCRYPT_SHA1_ALGORITHM", [("SHA-1", {})]), ("cng_sha256", "BCRYPT_SHA256_ALGORITHM", [("SHA-256", {})]),
    ("cng_sha384", "BCRYPT_SHA384_ALGORITHM", [("SHA-384", {})]), ("cng_sha512", "BCRYPT_SHA512_ALGORITHM", [("SHA-512", {})]),
    ("cng_rsa", "BCRYPT_RSA_ALGORITHM", [("RSA", {})]), ("cng_dsa", "BCRYPT_DSA_ALGORITHM", [("DSA", {})]), ("cng_dh", "BCRYPT_DH_ALGORITHM", [("DH", {})]),
    ("cng_ecdh_p256", "BCRYPT_ECDH_P256_ALGORITHM", [("ECDH", {"curve": "secp256r1"}), ("secp256r1", {})]), ("cng_ecdh_p384", "BCRYPT_ECDH_P384_ALGORITHM", [("ECDH", {"curve": "secp384r1"}), ("secp384r1", {})]),
    ("cng_ecdh_p521", "BCRYPT_ECDH_P521_ALGORITHM", [("ECDH", {"curve": "secp521r1"}), ("secp521r1", {})]),
    ("cng_ecdsa_p256", "BCRYPT_ECDSA_P256_ALGORITHM", [("ECDSA", {"curve": "secp256r1"}), ("secp256r1", {})]), ("cng_ecdsa_p384", "BCRYPT_ECDSA_P384_ALGORITHM", [("ECDSA", {"curve": "secp384r1"}), ("secp384r1", {})]),
    ("cng_ecdsa_p521", "BCRYPT_ECDSA_P521_ALGORITHM", [("ECDSA", {"curve": "secp521r1"}), ("secp521r1", {})]),
    ("cng_pbkdf2", "BCRYPT_PBKDF2_ALGORITHM", [("PBKDF2", {})]), ("cng_kbkdf", "BCRYPT_SP800108_CTR_HMAC_ALGORITHM", [("KBKDF", {})]),
    ("cng_rng", "BCRYPT_RNG_ALGORITHM", [("OS-RNG", {})]), ("cng_aes_cmac", "BCRYPT_AES_CMAC_ALGORITHM", [("CMAC", {})]), ("cng_aes_gmac", "BCRYPT_AES_GMAC_ALGORITHM", [("GMAC", {})]),
    ("cng_xts_aes", "BCRYPT_XTS_AES_ALGORITHM", [("AES", {"mode": "XTS"})]),
]:
    add(key, "cng", CNG_OPEN(ident), gt, ident)
add("cng_aes_hmac_sha256", "cng", CNG_OPEN("BCRYPT_SHA256_ALGORITHM", "BCRYPT_ALG_HANDLE_HMAC_FLAG"), [("HMAC", {"hash": "SHA-256"}), ("SHA-256", {})], "BCRYPT_ALG_HANDLE_HMAC_FLAG")
add("cng_aes_gcm", "cng", 'BCRYPT_ALG_HANDLE h = NULL; if (BCryptOpenAlgorithmProvider(&h, BCRYPT_AES_ALGORITHM, NULL, 0) == 0) { BCryptSetProperty(h, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0); BCryptCloseAlgorithmProvider(h, 0); }',
    [("AES", {"mode": "GCM"})], "BCRYPT_CHAIN_MODE_GCM")
add("cng_aes_cbc", "cng", 'BCRYPT_ALG_HANDLE h = NULL; if (BCryptOpenAlgorithmProvider(&h, BCRYPT_AES_ALGORITHM, NULL, 0) == 0) { BCryptSetProperty(h, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0); BCryptCloseAlgorithmProvider(h, 0); }',
    [("AES", {"mode": "CBC"})], "BCRYPT_CHAIN_MODE_CBC")
add("cng_aes_ccm", "cng", 'BCRYPT_ALG_HANDLE h = NULL; if (BCryptOpenAlgorithmProvider(&h, BCRYPT_AES_ALGORITHM, NULL, 0) == 0) { BCryptSetProperty(h, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CCM, sizeof(BCRYPT_CHAIN_MODE_CCM), 0); BCryptCloseAlgorithmProvider(h, 0); }',
    [("AES", {"mode": "CCM"})], "BCRYPT_CHAIN_MODE_CCM")
add("cng_aes_ecb", "cng", 'BCRYPT_ALG_HANDLE h = NULL; if (BCryptOpenAlgorithmProvider(&h, BCRYPT_AES_ALGORITHM, NULL, 0) == 0) { BCryptSetProperty(h, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB, sizeof(BCRYPT_CHAIN_MODE_ECB), 0); BCryptCloseAlgorithmProvider(h, 0); }',
    [("AES", {"mode": "ECB"})], "BCRYPT_CHAIN_MODE_ECB")
add("cng_genrandom", "cng", 'UCHAR b[32]; BCryptGenRandom(NULL, b, sizeof b, BCRYPT_USE_SYSTEM_PREFERRED_RNG);', [("OS-RNG", {})], "BCryptGenRandom(")
CAPI_PRE = '#include <windows.h>\n#include <wincrypt.h>\n#include <stdio.h>\n'
for key, calg, gt in [("capi_md5", "CALG_MD5", [("MD5", {})]), ("capi_sha1", "CALG_SHA1", [("SHA-1", {})]), ("capi_sha256", "CALG_SHA_256", [("SHA-256", {})]), ("capi_sha384", "CALG_SHA_384", [("SHA-384", {})]), ("capi_sha512", "CALG_SHA_512", [("SHA-512", {})]), ("capi_md2", "CALG_MD2", [("MD2", {})]), ("capi_md4", "CALG_MD4", [("MD4", {})])]:
    add(key, "capi", f'HCRYPTPROV p = 0; HCRYPTHASH h = 0; if (CryptAcquireContext(&p, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {{ CryptCreateHash(p, {calg}, 0, 0, &h); CryptDestroyHash(h); CryptReleaseContext(p, 0); }}', gt, calg)
for key, calg, flags, gt in [("capi_aes128", "CALG_AES_128", "0", [("AES-128", {})]), ("capi_aes256", "CALG_AES_256", "0", [("AES-256", {})]), ("capi_aes192", "CALG_AES_192", "0", [("AES-192", {})]), ("capi_3des", "CALG_3DES", "0", [("3DES", {})]),
                             ("capi_des", "CALG_DES", "0", [("DES", {})]), ("capi_rc4", "CALG_RC4", "0", [("RC4", {})]), ("capi_rc2", "CALG_RC2", "0", [("RC2", {})]),
                             ("capi_rsa2048", "AT_KEYEXCHANGE", "(2048u << 16)", [("RSA", {"key_bits": 2048})]), ("capi_rsa1024", "AT_KEYEXCHANGE", "(1024u << 16)", [("RSA", {"key_bits": 1024})]), ("capi_rsa4096_sig", "AT_SIGNATURE", "(4096u << 16)", [("RSA", {"key_bits": 4096})])]:
    add(key, "capi", f'HCRYPTPROV p = 0; HCRYPTKEY k = 0; if (CryptAcquireContext(&p, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {{ CryptGenKey(p, {calg}, {flags}, &k); CryptDestroyKey(k); CryptReleaseContext(p, 0); }}', gt, calg if "AT_" not in calg else flags)
add("capi_dss", "capi", 'HCRYPTPROV p = 0; if (CryptAcquireContext(&p, NULL, NULL, PROV_DSS, CRYPT_VERIFYCONTEXT)) CryptReleaseContext(p, 0);', [("DSA", {})], "PROV_DSS")
add("capi_hmac", "capi", 'HCRYPTPROV p = 0; HCRYPTHASH h = 0; if (CryptAcquireContext(&p, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) { CryptCreateHash(p, CALG_HMAC, 0, 0, &h); }', [("HMAC", {})], "CALG_HMAC")
add("capi_genrandom", "capi", 'HCRYPTPROV p = 0; BYTE b[16]; if (CryptAcquireContext(&p, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) { CryptGenRandom(p, sizeof b, b); }', [("OS-RNG", {})], "CryptGenRandom(")
NC_PRE = '#include <windows.h>\n#include <bcrypt.h>\n#include <ncrypt.h>\n#include <stdio.h>\n'
for key, ident, gt in [("ncrypt_rsa", "BCRYPT_RSA_ALGORITHM", [("RSA", {})]), ("ncrypt_ecdsa_p256", "BCRYPT_ECDSA_P256_ALGORITHM", [("ECDSA", {"curve": "secp256r1"}), ("secp256r1", {})]), ("ncrypt_ecdh_p384", "BCRYPT_ECDH_P384_ALGORITHM", [("ECDH", {"curve": "secp384r1"}), ("secp384r1", {})]),
                        ("ncrypt_dsa", "BCRYPT_DSA_ALGORITHM", [("DSA", {})])]:
    add(key, "ncrypt", f'NCRYPT_PROV_HANDLE p = 0; NCRYPT_KEY_HANDLE k = 0; if (NCryptOpenStorageProvider(&p, MS_KEY_STORAGE_PROVIDER, 0) == 0) {{ NCryptCreatePersistedKey(p, &k, {ident}, NULL, 0, 0); NCryptFreeObject(p); }}', gt, ident)
PRE = {"cng": CNG_PRE, "capi": CAPI_PRE, "ncrypt": NC_PRE}
LIBS = {"cng": "-lbcrypt", "capi": "-ladvapi32", "ncrypt": "-lncrypt -lbcrypt"}


def line_of(src, needle):
    for i, l in enumerate(src.splitlines(), 1):
        if needle in l:
            return i
    return 1


keys = sorted(SN)
groups = {}
for k in keys:
    groups.setdefault(SN[k]["api"], []).append(k)
progs = []
for api, ks in groups.items():
    i = 0
    sizes = [1, 2, 1, 3]
    while i < len(ks):
        n = sizes[len(progs) % 4]
        progs.append((api, ks[i:i + n]))
        i += n
count = 0
for pi, (api, ks) in enumerate(progs):
    name = f"w{pi:02d}_" + "+".join(ks)[:55]
    src = PRE[api]
    for k in ks:
        src += f"static void run_{k}(void) {{ {SN[k]['body']} }}\n"
    src += "int main(void) {\n" + "".join(f"  run_{k}();\n" for k in ks) + '  puts("done");\n  return 0;\n}\n'
    dllsrc = src.replace("int main(void) {", "__declspec(dllexport) int bench_entry(void) {").replace('  puts("done");\n', "")
    findings, seen = [], set()
    for k in ks:
        for alg, params in SN[k]["gt"]:
            key = (alg, json.dumps(params, sort_keys=True))
            if key not in seen:
                seen.add(key)
                findings.append(F(alg, "called", f"source line {line_of(src, SN[k]['call'])}: {SN[k]['call']}", "native-api", **params))
    d = W / name
    d.mkdir()
    (d / "app.c").write_text(src)
    (d / "dll.c").write_text(dllsrc)
    for arch, cc, strip_bin, bits in (("x86_64", "x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-strip", 64), ("i386", "i686-w64-mingw32-gcc", "i686-w64-mingw32-strip", 32)):
        if arch == "i386" and pi % 2:
            continue
        for kind in ("exe", "dll"):
            if kind == "dll" and pi % 2:
                continue
            for strip in (False, True):
                out = d / f"{name}.{arch}{'.stripped' if strip else ''}.{kind}"
                srcf = d / ("app.c" if kind == "exe" else "dll.c")
                cmd = f"{cc} -O2 -g0 {'-shared ' if kind == 'dll' else ''}-ffile-prefix-map={d}=. {srcf} -o {out} {LIBS[api]} -Wl,--no-insert-timestamp"
                r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                if r.returncode:
                    print("mingw failed", name, arch, r.stderr[-300:])
                    continue
                if strip:
                    run([strip_bin, "--strip-all", str(out)])
                cats = ["native-api", "native-constants"] + ([] if strip else ["native-symbols"])
                em.emit(f"windows/{api}/{name}.{arch}{'.stripped' if strip else ''}.{kind}", out, type="native-pe", group=f"pe/{name}", categories=cats, findings=findings,
                        derivation=f"C source generated by generators/windows/gen_pe.py; each finding is the {api.upper()} identifier named at the evidence line. Cross-compiled with {MINGW} ({arch} {kind}).",
                        recipe=f"generators/windows/gen_pe.py ({cc})", arch=arch, stripped=strip, tags=[api, kind, f"{bits}-bit", "stripped" if strip else "unstripped", "mingw-w64"], build={"compiler": "mingw-w64", "arch": arch, "kind": kind},
                        licences=["generated (links only Windows import libraries, no Microsoft binaries redistributed)"], reproducible=True)
                count += 1
# reference-only list: system binaries are never redistributed (spec 5.3)
ref = {"reference_only": [{"name": n, "note": "user supplies the file locally; the benchmark stores only name, expected version and a hash recorded by the user"} for n in
                          ["certutil.exe", "bcrypt.dll", "ncrypt.dll", "schannel.dll", "OpenSSH\\ssh.exe", "curl.exe"]]}
(HERE.parent.parent / "ground_truth" / "reference_only_windows_binaries.json").write_text(json.dumps(ref, indent=1))
em.flush()
print("emitted", len(em.ids), "windows PE inputs")
