#!/usr/bin/env python3
"""Go programs (spec 5.5): stdlib crypto/* and golang.org/x/crypto, built with Go 1.15/1.18/1.21/1.23/1.26,
with and without -ldflags "-s -w" and -trimpath, CGO on/off, GOOS linux/windows/darwin, GOARCH amd64/arm64.
Runs in WSL; toolchains are the official tarballs in /root/gos (tools/install_go.sh)."""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter, F, run  # noqa: E402

W = Path(os.environ.get("BGO", "/root/bgo"))
if os.environ.get("BGO_ONLY") != "hello":
    shutil.rmtree(W, ignore_errors=True)
W.mkdir(parents=True, exist_ok=True)
em = Emitter("go")
GOS = {"1.15": "go1.15.15", "1.18": "go1.18.10", "1.21": "go1.21.13", "1.23": "go1.23.12", "1.26": "go1.26.8"}
XC = {"1.15": "v0.0.0-20210921155107-089bfa567519", "1.18": "v0.17.0", "1.21": "v0.17.0", "1.23": "v0.31.0", "1.26": "v0.31.0"}
MIN = {"1.15": 15, "1.18": 18, "1.21": 21, "1.23": 23, "1.26": 26}

SN = {}


def add(key, imports, body, gt, call, minv=15, x=False):
    SN[key] = dict(imports=imports, body=body, gt=gt, call=call, minv=minv, x=x)


STD = ['"crypto/aes"', '"crypto/cipher"']
add("aes_gcm", STD, 'b, _ := aes.NewCipher(make([]byte, 32)); g, _ := cipher.NewGCM(b); g.Seal(nil, make([]byte, 12), []byte("x"), nil)', [("AES", {"mode": "GCM"})], "cipher.NewGCM(b)")
add("aes_cbc", STD, 'b, _ := aes.NewCipher(make([]byte, 16)); m := cipher.NewCBCEncrypter(b, make([]byte, 16)); m.CryptBlocks(make([]byte, 16), make([]byte, 16))', [("AES", {"mode": "CBC"})], "cipher.NewCBCEncrypter(b")
add("aes_ctr", STD, 'b, _ := aes.NewCipher(make([]byte, 16)); s := cipher.NewCTR(b, make([]byte, 16)); s.XORKeyStream(make([]byte, 16), make([]byte, 16))', [("AES", {"mode": "CTR"})], "cipher.NewCTR(b")
add("aes_ofb", STD, 'b, _ := aes.NewCipher(make([]byte, 16)); s := cipher.NewOFB(b, make([]byte, 16)); s.XORKeyStream(make([]byte, 16), make([]byte, 16))', [("AES", {"mode": "OFB"})], "cipher.NewOFB(b")
add("aes_cfb", STD, 'b, _ := aes.NewCipher(make([]byte, 16)); s := cipher.NewCFBEncrypter(b, make([]byte, 16)); s.XORKeyStream(make([]byte, 16), make([]byte, 16))', [("AES", {"mode": "CFB"})], "cipher.NewCFBEncrypter(b")
add("des", ['"crypto/des"'], 'b, _ := des.NewCipher(make([]byte, 8)); b.Encrypt(make([]byte, 8), make([]byte, 8))', [("DES", {})], "des.NewCipher(")
add("des3", ['"crypto/des"'], 'b, _ := des.NewTripleDESCipher(make([]byte, 24)); b.Encrypt(make([]byte, 8), make([]byte, 8))', [("3DES", {})], "des.NewTripleDESCipher(")
add("rc4", ['"crypto/rc4"'], 'c, _ := rc4.NewCipher(make([]byte, 16)); c.XORKeyStream(make([]byte, 8), make([]byte, 8))', [("RC4", {})], "rc4.NewCipher(")
for k, imp, call, alg in [("md5", '"crypto/md5"', "md5.Sum(", "MD5"), ("sha1", '"crypto/sha1"', "sha1.Sum(", "SHA-1"), ("sha256", '"crypto/sha256"', "sha256.Sum256(", "SHA-256"), ("sha224", '"crypto/sha256"', "sha256.Sum224(", "SHA-224"),
                          ("sha512", '"crypto/sha512"', "sha512.Sum512(", "SHA-512"), ("sha384", '"crypto/sha512"', "sha512.Sum384(", "SHA-384"), ("sha512_256", '"crypto/sha512"', "sha512.Sum512_256(", "SHA-512/256")]:
    add(k, [imp], f'_ = {call}[]byte("benchmark"))', [(alg, {})], call)
add("hmac_sha256", ['"crypto/hmac"', '"crypto/sha256"'], 'm := hmac.New(sha256.New, []byte("key")); m.Write([]byte("x")); m.Sum(nil)', [("HMAC", {"hash": "SHA-256"}), ("SHA-256", {})], "hmac.New(sha256.New")
add("hmac_sha1", ['"crypto/hmac"', '"crypto/sha1"'], 'm := hmac.New(sha1.New, []byte("key")); m.Write([]byte("x")); m.Sum(nil)', [("HMAC", {"hash": "SHA-1"}), ("SHA-1", {})], "hmac.New(sha1.New")
add("hmac_md5", ['"crypto/hmac"', '"crypto/md5"'], 'm := hmac.New(md5.New, []byte("key")); m.Write([]byte("x")); m.Sum(nil)', [("HMAC", {"hash": "MD5"}), ("MD5", {})], "hmac.New(md5.New")
for bits in (1024, 2048, 3072, 4096):
    add(f"rsa_{bits}", ['"crypto/rsa"', '"crypto/rand"'], f'_, _ = rsa.GenerateKey(rand.Reader, {bits})', [("RSA", {"key_bits": bits}), ("OS-RNG", {})], f"rsa.GenerateKey(rand.Reader, {bits})")
add("rsa_oaep", ['"crypto/rsa"', '"crypto/rand"', '"crypto/sha256"'], 'k, _ := rsa.GenerateKey(rand.Reader, 2048); _, _ = rsa.EncryptOAEP(sha256.New(), rand.Reader, &k.PublicKey, []byte("m"), nil)', [("RSA", {"key_bits": 2048, "padding": "OAEP"}), ("SHA-256", {}), ("OS-RNG", {})], "rsa.EncryptOAEP(sha256.New()")
add("rsa_pss", ['"crypto/rsa"', '"crypto/rand"', '"crypto"', '"crypto/sha256"'], 'k, _ := rsa.GenerateKey(rand.Reader, 3072); h := sha256.Sum256([]byte("m")); _, _ = rsa.SignPSS(rand.Reader, k, crypto.SHA256, h[:], nil)', [("RSA", {"key_bits": 3072, "padding": "PSS"}), ("SHA-256", {}), ("OS-RNG", {})], "rsa.SignPSS(")
add("rsa_pkcs1v15", ['"crypto/rsa"', '"crypto/rand"', '"crypto"', '"crypto/sha256"'], 'k, _ := rsa.GenerateKey(rand.Reader, 2048); h := sha256.Sum256([]byte("m")); _, _ = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, h[:])', [("RSA", {"key_bits": 2048, "padding": "PKCS1"}), ("SHA-256", {}), ("OS-RNG", {})], "rsa.SignPKCS1v15(")
for nm, cur, cn in (("p256", "P256", "secp256r1"), ("p384", "P384", "secp384r1"), ("p521", "P521", "secp521r1")):
    add(f"ecdsa_{nm}", ['"crypto/ecdsa"', '"crypto/elliptic"', '"crypto/rand"'], f'_, _ = ecdsa.GenerateKey(elliptic.{cur}(), rand.Reader)', [("ECDSA", {"curve": cn}), (cn, {}), ("OS-RNG", {})], f"elliptic.{cur}()")
add("ecdh_p256", ['"crypto/ecdh"', '"crypto/rand"'], 'k, _ := ecdh.P256().GenerateKey(rand.Reader); _ = k', [("ECDH", {"curve": "secp256r1"}), ("secp256r1", {}), ("OS-RNG", {})], "ecdh.P256()", 20)
add("x25519_std", ['"crypto/ecdh"', '"crypto/rand"'], 'k, _ := ecdh.X25519().GenerateKey(rand.Reader); _ = k', [("X25519", {}), ("OS-RNG", {})], "ecdh.X25519()", 20)
add("ed25519", ['"crypto/ed25519"', '"crypto/rand"'], '_, k, _ := ed25519.GenerateKey(rand.Reader); ed25519.Sign(k, []byte("m"))', [("Ed25519", {}), ("OS-RNG", {})], "ed25519.GenerateKey(rand.Reader)", 13)
add("dsa", ['"crypto/dsa"', '"crypto/rand"'], 'var p dsa.Parameters; _ = dsa.GenerateParameters(&p, rand.Reader, dsa.L2048N256)', [("DSA", {"key_bits": 2048}), ("OS-RNG", {})], "dsa.L2048N256")
add("rand_read", ['"crypto/rand"'], 'b := make([]byte, 32); _, _ = rand.Read(b)', [("OS-RNG", {})], "rand.Read(b)")
add("tls12", ['"crypto/tls"'], 'c := &tls.Config{MinVersion: tls.VersionTLS12}; _ = c', [("TLS-1.2", {})], "tls.VersionTLS12")
add("tls10", ['"crypto/tls"'], 'c := &tls.Config{MinVersion: tls.VersionTLS10}; _ = c', [("TLS-1.0", {})], "tls.VersionTLS10")
add("tls13", ['"crypto/tls"'], 'c := &tls.Config{MinVersion: tls.VersionTLS13}; _ = c', [("TLS-1.3", {})], "tls.VersionTLS13")
add("mlkem768", ['"crypto/mlkem"'], 'k, _ := mlkem.GenerateKey768(); _ = k', [("ML-KEM-768", {})], "mlkem.GenerateKey768()", 24)
add("mlkem1024", ['"crypto/mlkem"'], 'k, _ := mlkem.GenerateKey1024(); _ = k', [("ML-KEM-1024", {})], "mlkem.GenerateKey1024()", 24)
add("sha3_std", ['"crypto/sha3"'], '_ = sha3.Sum256([]byte("m"))', [("SHA3-256", {})], "sha3.Sum256(", 24)
add("hkdf_std", ['"crypto/hkdf"', '"crypto/sha256"'], '_, _ = hkdf.Key(sha256.New, []byte("s"), nil, "info", 32)', [("HKDF", {"hash": "SHA-256"}), ("SHA-256", {})], "hkdf.Key(sha256.New", 24)
add("pbkdf2_std", ['"crypto/pbkdf2"', '"crypto/sha256"'], '_, _ = pbkdf2.Key(sha256.New, "pw", []byte("salt"), 10000, 32)', [("PBKDF2", {"hash": "SHA-256"}), ("SHA-256", {})], "pbkdf2.Key(sha256.New", 24)
# golang.org/x/crypto
add("x_chacha20poly1305", ['"golang.org/x/crypto/chacha20poly1305"'], 'a, _ := chacha20poly1305.New(make([]byte, 32)); a.Seal(nil, make([]byte, 12), []byte("m"), nil)', [("ChaCha20-Poly1305", {})], "chacha20poly1305.New(", 15, True)
add("x_xchacha20poly1305", ['"golang.org/x/crypto/chacha20poly1305"'], 'a, _ := chacha20poly1305.NewX(make([]byte, 32)); a.Seal(nil, make([]byte, 24), []byte("m"), nil)', [("XChaCha20-Poly1305", {})], "chacha20poly1305.NewX(", 15, True)
add("x_chacha20", ['"golang.org/x/crypto/chacha20"'], 'c, _ := chacha20.NewUnauthenticatedCipher(make([]byte, 32), make([]byte, 12)); c.XORKeyStream(make([]byte, 8), make([]byte, 8))', [("ChaCha20", {})], "chacha20.NewUnauthenticatedCipher(", 15, True)
add("x_salsa20", ['"golang.org/x/crypto/salsa20"'], 'var k [32]byte; salsa20.XORKeyStream(make([]byte, 8), make([]byte, 8), make([]byte, 8), &k)', [("Salsa20", {})], "salsa20.XORKeyStream(", 15, True)
add("x_secretbox", ['"golang.org/x/crypto/nacl/secretbox"'], 'var k [32]byte; var n [24]byte; _ = secretbox.Seal(nil, []byte("m"), &n, &k)', [("XSalsa20-Poly1305", {})], "secretbox.Seal(", 15, True)
add("x_blowfish", ['"golang.org/x/crypto/blowfish"'], 'c, _ := blowfish.NewCipher(make([]byte, 16)); c.Encrypt(make([]byte, 8), make([]byte, 8))', [("Blowfish", {})], "blowfish.NewCipher(", 15, True)
add("x_twofish", ['"golang.org/x/crypto/twofish"'], 'c, _ := twofish.NewCipher(make([]byte, 16)); c.Encrypt(make([]byte, 16), make([]byte, 16))', [("Twofish", {})], "twofish.NewCipher(", 15, True)
add("x_cast5", ['"golang.org/x/crypto/cast5"'], 'c, _ := cast5.NewCipher(make([]byte, 16)); c.Encrypt(make([]byte, 8), make([]byte, 8))', [("CAST5", {})], "cast5.NewCipher(", 15, True)
add("x_xts", ['"golang.org/x/crypto/xts"', '"crypto/aes"'], 'c, _ := xts.NewCipher(aes.NewCipher, make([]byte, 32)); c.Encrypt(make([]byte, 16), make([]byte, 16), 0)', [("AES", {"mode": "XTS"})], "xts.NewCipher(aes.NewCipher", 15, True)
add("x_blake2b", ['"golang.org/x/crypto/blake2b"'], '_ = blake2b.Sum512([]byte("m"))', [("BLAKE2b", {})], "blake2b.Sum512(", 15, True)
add("x_blake2s", ['"golang.org/x/crypto/blake2s"'], '_ = blake2s.Sum256([]byte("m"))', [("BLAKE2s", {})], "blake2s.Sum256(", 15, True)
add("x_ripemd160", ['"golang.org/x/crypto/ripemd160"'], 'h := ripemd160.New(); h.Write([]byte("m")); h.Sum(nil)', [("RIPEMD-160", {})], "ripemd160.New()", 15, True)
add("x_sha3_256", ['"golang.org/x/crypto/sha3"'], '_ = sha3.Sum256([]byte("m"))', [("SHA3-256", {})], "sha3.Sum256(", 15, True)
add("x_shake128", ['"golang.org/x/crypto/sha3"'], 'h := sha3.NewShake128(); h.Write([]byte("m")); h.Read(make([]byte, 32))', [("SHAKE128", {})], "sha3.NewShake128()", 15, True)
add("x_poly1305", ['"golang.org/x/crypto/poly1305"'], 'var k [32]byte; var o [16]byte; poly1305.Sum(&o, []byte("m"), &k)', [("Poly1305", {})], "poly1305.Sum(", 15, True)
add("x_pbkdf2", ['"golang.org/x/crypto/pbkdf2"', '"crypto/sha256"'], '_ = pbkdf2.Key([]byte("pw"), []byte("salt"), 10000, 32, sha256.New)', [("PBKDF2", {"hash": "SHA-256"}), ("SHA-256", {})], "pbkdf2.Key([]byte(\"pw\")", 15, True)
add("x_hkdf", ['"golang.org/x/crypto/hkdf"', '"crypto/sha256"'], 'r := hkdf.New(sha256.New, []byte("s"), nil, nil); r.Read(make([]byte, 32))', [("HKDF", {"hash": "SHA-256"}), ("SHA-256", {})], "hkdf.New(sha256.New", 15, True)
add("x_scrypt", ['"golang.org/x/crypto/scrypt"'], '_, _ = scrypt.Key([]byte("pw"), []byte("salt"), 1<<14, 8, 1, 32)', [("scrypt", {})], "scrypt.Key(", 15, True)
add("x_argon2id", ['"golang.org/x/crypto/argon2"'], '_ = argon2.IDKey([]byte("pw"), []byte("salt"), 1, 64*1024, 4, 32)', [("Argon2id", {})], "argon2.IDKey(", 15, True)
add("x_argon2i", ['"golang.org/x/crypto/argon2"'], '_ = argon2.Key([]byte("pw"), []byte("salt"), 1, 64*1024, 4, 32)', [("Argon2i", {})], "argon2.Key(", 15, True)
add("x_bcrypt", ['"golang.org/x/crypto/bcrypt"'], '_, _ = bcrypt.GenerateFromPassword([]byte("pw"), 10)', [("bcrypt", {})], "bcrypt.GenerateFromPassword(", 15, True)
add("x_curve25519", ['"golang.org/x/crypto/curve25519"'], 'var k [32]byte; _, _ = curve25519.X25519(k[:], curve25519.Basepoint)', [("X25519", {})], "curve25519.X25519(", 15, True)


def build_source(keys):
    imps = set()
    for k in keys:
        imps.update(SN[k]["imports"])
    body = "\n".join(f"\tfunc() {{ {SN[k]['body']} }}()" for k in keys)
    return "package main\n\nimport (\n\t" + "\n\t".join(sorted(imps)) + "\n)\n\nfunc main() {\n" + body + "\n}\n"


def line_of(src, needle):
    for i, l in enumerate(src.splitlines(), 1):
        if needle in l:
            return i
    return 1


def go_env(ver, goos, goarch, cgo):
    root = f"/root/gos/{GOS[ver]}/go"
    return {"PATH": f"{root}/bin:" + os.environ["PATH"], "GOROOT": root, "GOPATH": "/root/gopath_bench", "GOFLAGS": "-mod=mod", "GOSUMDB": "off", "GOTOOLCHAIN": "local",
            "GOOS": goos, "GOARCH": goarch, "CGO_ENABLED": "1" if cgo else "0", "GOCACHE": f"/root/gocache/{ver}", "GO111MODULE": "on", "SOURCE_DATE_EPOCH": "1700000000", "GOPROXY": "https://proxy.golang.org,direct"}


def build(keys, ver, goos, goarch, cgo, stripped, trimpath, outdir):
    d = outdir
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True)
    src = build_source(keys)
    (d / "main.go").write_text(src)
    needs_x = any(SN[k]["x"] for k in keys)
    gomod = f"module benchapp\n\ngo {ver if ver != '1.15' else '1.15'}\n" + (f"\nrequire golang.org/x/crypto {XC[ver]}\n" if needs_x else "")
    (d / "go.mod").write_text(gomod)
    env = {**os.environ, **go_env(ver, goos, goarch, cgo)}
    if needs_x:
        r = subprocess.run("go mod tidy 2>&1 | tail -2", shell=True, cwd=d, env=env, capture_output=True, text=True)
    flags = ("-trimpath " if trimpath else "") + ('-ldflags="-s -w" ' if stripped else "")
    out = d / ("app.exe" if goos == "windows" else "app")
    r = subprocess.run(f"go build {flags}-buildvcs=false -o {out} . 2>&1 || go build {flags}-o {out} .", shell=True, cwd=d, env=env, capture_output=True, text=True)
    if not out.exists():
        print("go build failed", keys, ver, goos, (r.stdout + r.stderr)[-300:])
        return None, src
    return out, src


keys_all = sorted(SN)
sizes = [1, 2, 1, 2, 3, 1]
progs, i = [], 0
while i < len(keys_all):
    n = sizes[len(progs) % len(sizes)]
    progs.append(keys_all[i:i + n])
    i += n
count = 0
ONLY_HELLO = os.environ.get("BGO_ONLY") == "hello"
for pi, keys in enumerate([] if ONLY_HELLO else progs):
    name = f"g{pi:02d}_" + "+".join(keys)[:50]
    minv = max(SN[k]["minv"] for k in keys)
    needs_x = any(SN[k]["x"] for k in keys)
    for ver in GOS:
        if MIN[ver] < minv:
            continue
        cells = [("linux", "amd64", False, False, False), ("linux", "amd64", False, True, True)]
        if pi % 3 == 0:
            cells += [("windows", "amd64", False, True, True), ("darwin", "amd64", False, True, True), ("linux", "arm64", False, True, True), ("linux", "amd64", True, False, False), ("windows", "amd64", False, False, False)]
        if ver not in ("1.15", "1.23", "1.26") and pi % 3:
            cells = cells[:2] if pi % 2 else cells[:1]
        for goos, goarch, cgo, stripped, trimpath in cells:
            tag = f"{goos}-{goarch}{'-cgo' if cgo else ''}{'-stripped' if stripped else ''}{'-trimpath' if trimpath else ''}"
            d = W / name / f"go{ver}" / tag
            out, src = build(keys, ver, goos, goarch, cgo, stripped, trimpath, d)
            if not out:
                continue
            findings, seen = [], set()
            for k in keys:
                for alg, params in SN[k]["gt"]:
                    key = (alg, json.dumps(params, sort_keys=True))
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(F(alg, "called", f"main.go:{line_of(src, SN[k]['call'])}: {SN[k]['call']}", "native-symbols" if not stripped else "native-constants", **params))
            typ = "go"
            arch = {"amd64": "x86_64", "arm64": "aarch64"}[goarch]
            cats = ["native-constants", "native-api"] + ([] if stripped else ["native-symbols"])
            tags = [f"go{ver}", goos, goarch, "stripped" if stripped else "unstripped", "static-link"] + (["trimpath"] if trimpath else []) + (["cgo"] if cgo else []) + (["go-fips140-module"] if MIN[ver] >= 24 else [])
            em.emit(f"go/{name}/go{ver}/{tag}", out, type=typ, group=f"go/{name}", categories=cats, findings=findings,
                    derivation=f"main.go generated by generators/go/gen_go.py from snippet templates; each finding is the package call named at the evidence line. Built with {GOS[ver]} GOOS={goos} GOARCH={goarch} CGO_ENABLED={int(cgo)}{' -ldflags=-s -w' if stripped else ''}{' -trimpath' if trimpath else ''}.",
                    recipe="generators/go/gen_go.py", arch=arch, stripped=stripped, tags=tags, build={"go": GOS[ver], "goos": goos, "goarch": goarch, "cgo": cgo, "stripped": stripped, "trimpath": trimpath},
                    libraries=[{"name": "Go standard library", "version": GOS[ver].replace("go", "")}] + ([{"name": "golang.org/x/crypto", "version": XC[ver]}] if needs_x else []),
                    licences=["BSD-3-Clause (Go toolchain and x/crypto)"], reproducible=True)
            count += 1
# negatives: hello world in every toolchain / flag combination
hem = Emitter("go_hello")
add("_hello", ['"fmt"'], 'fmt.Println("hello, world")', [], "fmt.Println(")
for ver in GOS:
    for goos, goarch, stripped, trimpath in (("linux", "amd64", False, False), ("linux", "amd64", True, True), ("windows", "amd64", True, True), ("darwin", "amd64", True, True)):
        tag = f"{goos}-{goarch}{'-stripped' if stripped else ''}{'-trimpath' if trimpath else ''}"
        d = W / "hello" / f"go{ver}" / tag
        out, src = build(["_hello"], ver, goos, goarch, False, stripped, trimpath, d)
        if out:
            hem.emit(f"negatives/go/hello_go{ver}_{tag}", out, type="negative", group="neg/go_hello", categories=["native-constants", "native-api"] + ([] if stripped else ["native-symbols"]), findings=[], negative=True,
                    derivation="Go hello world: the runtime and fmt only, no crypto/* package.", recipe="generators/go/gen_go.py", must_not_report=["AES", "SHA-256", "RSA", "MD5"], arch="x86_64", stripped=stripped,
                    tags=["decoy", "no-crypto", f"go{ver}", goos, "stripped" if stripped else "unstripped", "static-link"], licences=["BSD-3-Clause (Go toolchain)"], reproducible=True)
hem.flush()
if not ONLY_HELLO:
    em.flush()
print("emitted", len(em.ids), "go inputs;", len(hem.ids), "hello")
