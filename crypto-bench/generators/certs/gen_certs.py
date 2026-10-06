#!/usr/bin/env python3
"""X.509 certificates, private keys, SSH/PuTTY/GPG keys and keystores (spec 5.11).  Runs in WSL Ubuntu.

Ground truth is derived from the generating command only: the key type/size/curve and signature hash are chosen
on the command line, so the expectation is written before the artefact exists.  Key material is random, so the
bytes differ between rebuilds; the ground truth does not (declared reproducible=False, see DECISIONS.md).
"""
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
import yaml  # noqa: E402

WEAK = {w["id"]: w["source"] for w in yaml.safe_load((HERE.parent.parent / "vocabulary" / "weaknesses.yaml").read_text())["weaknesses"]}
W_ = Path(os.environ.get("BCERTS", "/root/bcerts"))
shutil.rmtree(W_, ignore_errors=True)
W_.mkdir(parents=True)

OSSL35 = next(iter(sorted(Path("/root/blibs/openssl-3.5.0").glob("x86_64-gcc-O2/bin/openssl"))), None)
OSSL = str(OSSL35) if OSSL35 else "openssl"
ENV = {"LD_LIBRARY_PATH": str(OSSL35.parent.parent / "lib") if OSSL35 else "", "OPENSSL_CONF": "/dev/null"}
OVER = subprocess.run([OSSL, "version"], capture_output=True, text=True, env={**os.environ, **ENV}).stdout.strip()
HAS35 = bool(OSSL35)
em = Emitter("certs_keys")


def sh(cmd, cwd=W_, check=True):
    return run(["bash", "-c", cmd], cwd=cwd, env=ENV, check=check)


def weak(*ids):
    return [{"id": i, "source": WEAK[i]} for i in ids]


def emit(iid, path, typ, group, cats, findings, cmdline, weaknesses=(), tags=(), libs=(), **kw):
    lic = kw.pop("licences", ["generated artefact (no third-party content)"])
    em.emit(iid, Path(path), type=typ, group=group, categories=cats, findings=findings,
            derivation=f"Artefact created by `{cmdline}` ({OVER}); expected findings are the key type/size/curve, signature hash and protection algorithms named on that command line.",
            recipe=f"generators/certs/gen_certs.py: {cmdline}", weaknesses=list(weaknesses), tags=list(tags), libraries=list(libs),
            reproducible=False, repro_note="random key material; ground truth is invariant under regeneration", licences=lic, **kw)


HASH = {"md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}

# ---------------------------------------------------------------------------------------------- certificates
CERTS = []   # (name, newkey args, md option, key finding(s), hash, extra weaknesses, usable)
for bits in (1024, 2048, 3072, 4096):
    for md in (("md5", "sha1", "sha256") if bits in (1024, 2048) else ("sha256", "sha512")):
        CERTS.append((f"rsa{bits}_{md}", f"-newkey rsa:{bits}", f"-{md}", [("RSA", {"key_bits": bits})], md, "rsa"))
CERTS += [("rsa2048_sha384", "-newkey rsa:2048", "-sha384", [("RSA", {"key_bits": 2048})], "sha384", "rsa"),
          ("rsa2048_pss_sha256", "-newkey rsa-pss -pkeyopt rsa_keygen_bits:2048 -sigopt rsa_padding_mode:pss", "-sha256", [("RSA", {"key_bits": 2048, "padding": "PSS"})], "sha256", "rsapss")]
for curve, cname, md in [("prime256v1", "secp256r1", "sha256"), ("secp384r1", "secp384r1", "sha384"), ("secp521r1", "secp521r1", "sha512"), ("secp256k1", "secp256k1", "sha256"),
                         ("brainpoolP256r1", "brainpoolP256r1", "sha256"), ("brainpoolP384r1", "brainpoolP384r1", "sha384"), ("brainpoolP512r1", "brainpoolP512r1", "sha512"),
                         ("secp224r1", "secp224r1", "sha256"), ("prime256v1", "secp256r1", "sha1")]:
    CERTS.append((f"ec_{cname}_{md}", f"-newkey ec -pkeyopt ec_paramgen_curve:{curve}", f"-{md}", [("ECDSA", {"curve": cname}), (cname, {})], md, "ec"))
CERTS += [("ed25519", "-newkey ed25519", "", [("Ed25519", {})], None, "ed"), ("ed448", "-newkey ed448", "", [("Ed448", {})], None, "ed")]
if HAS35:
    for n in (44, 65, 87):
        CERTS.append((f"mldsa{n}", f"-newkey ML-DSA-{n}", "", [(f"ML-DSA-{n}", {})], None, "pq"))
    CERTS.append(("slhdsa_sha2_128s", "-newkey SLH-DSA-SHA2-128s", "", [("SLH-DSA-SHA2-128s", {})], None, "pq"))


def key_weaknesses(name, findings):
    w = []
    for alg, p in findings:
        if alg == "RSA" and p.get("key_bits", 9999) < 2048:
            w.append("rsa-key-lt-2048")
        if alg == "DSA" and p.get("key_bits", 9999) < 2048:
            w.append("dsa-key-lt-2048")
    return w


for name, newkey, mdopt, kfind, md, kind in CERTS:
    base = W_ / name
    ok = sh(f"{OSSL} req -x509 {newkey} -nodes -keyout {base}.key -out {base}.pem -subj '/CN={name}.bench.example/O=crypto-bench' -days 3650 {mdopt}", check=False)
    if ok.returncode:
        print("skip", name, ok.stderr[-200:])
        continue
    cmd = f"openssl req -x509 {newkey} -nodes -subj /CN={name}.bench.example -days 3650 {mdopt}".strip()
    findings = [F(a, "present", f"generating command: {cmd}", "certs", **p) for a, p in kfind]
    ws = key_weaknesses(name, kfind)
    if md:
        findings.append(F(HASH[md], "present", f"signature hash set by `{mdopt}` in: {cmd}", "certs"))
        if md == "md5":
            ws.append("md5-signature")
        if md == "sha1":
            ws.append("sha1-signature")
    if kind == "rsa":
        pass
    tags = ["weak"] if ws else ["strong"]
    emit(f"certs/x509/pem/{name}.crt", f"{base}.pem", "cert", f"cert/{name}", ["certs"], findings, cmd, weak(*ws), tags)
    # the same certificate re-encoded as DER and as a PKCS#7 bundle: same ground truth
    sh(f"{OSSL} x509 -in {base}.pem -outform DER -out {base}.der")
    emit(f"certs/x509/der/{name}.der", f"{base}.der", "cert", f"cert/{name}", ["certs"], findings, cmd + " ; openssl x509 -outform DER", weak(*ws), tags + ["der"])
    if kind in ("rsa", "ec") and md in ("sha256", "sha1", "md5"):
        sh(f"{OSSL} crl2pkcs7 -nocrl -certfile {base}.pem -out {base}.p7b")
        emit(f"certs/pkcs7/{name}.p7b", f"{base}.p7b", "cert", f"cert/{name}", ["certs"], findings, cmd + " ; openssl crl2pkcs7 -nocrl", weak(*ws), tags + ["pkcs7"])
    # private key in several encodings: unencrypted PKCS#8, encrypted PKCS#8 (v2 AES-256 + PBKDF2-SHA256; v1 3DES), traditional PEM
    kf = [F(a, "present", f"generating command: {cmd}", "certs", **p) for a, p in kfind if a not in ("secp256r1",) and a in ("RSA", "ECDSA", "Ed25519", "Ed448", "DSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s")]
    kf = [x for x in kf]
    kws = key_weaknesses(name, kfind)
    sh(f"{OSSL} pkcs8 -topk8 -nocrypt -in {base}.key -out {base}.p8.pem")
    emit(f"keys/pkcs8/{name}.unencrypted.pem", f"{base}.p8.pem", "key", f"key/{name}", ["certs"], kf, cmd + " ; openssl pkcs8 -topk8 -nocrypt", weak("private-key-unencrypted", *kws), ["unencrypted"])
    if kind in ("rsa", "ec"):
        sh(f"{OSSL} pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -passout pass:benchpass -in {base}.key -out {base}.p8enc.pem")
        emit(f"keys/pkcs8/{name}.enc_aes256_pbkdf2sha256.pem", f"{base}.p8enc.pem", "key", f"key/{name}",
             ["certs"], kf + [F("AES-256-CBC", "present", "-v2 aes-256-cbc", "certs"), F("PBKDF2", "present", "-v2prf hmacWithSHA256", "certs", hash="SHA-256")],
             cmd + " ; openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256", weak(*kws), ["encrypted"])
        sh(f"{OSSL} pkcs8 -topk8 -v1 PBE-SHA1-3DES -passout pass:benchpass -in {base}.key -out {base}.p8v1.pem -provider legacy -provider default", check=False)
        if (W_ / f"{name}.p8v1.pem").exists() and (W_ / f"{name}.p8v1.pem").stat().st_size:
            emit(f"keys/pkcs8/{name}.enc_pbe_sha1_3des.pem", f"{base}.p8v1.pem", "key", f"key/{name}", ["certs"],
                 kf + [F("3DES", "present", "-v1 PBE-SHA1-3DES", "certs"), F("SHA-1", "present", "-v1 PBE-SHA1-3DES (PKCS#12 KDF hash)", "certs")],
                 cmd + " ; openssl pkcs8 -topk8 -v1 PBE-SHA1-3DES", weak("pkcs12-weak-pbe", *kws), ["encrypted", "weak"])
    if kind == "rsa" and "sha256" in name and "2048" in name:
        sh(f"{OSSL} rsa -in {base}.key -traditional -out {base}.trad.pem")
        emit(f"keys/pem/{name}.rsa_traditional.pem", f"{base}.trad.pem", "key", f"key/{name}", ["certs"], kf, cmd + " ; openssl rsa -traditional", weak("private-key-unencrypted"), ["unencrypted", "traditional-pem"])
        sh(f"{OSSL} rsa -in {base}.key -traditional -aes128 -passout pass:benchpass -out {base}.trad_enc.pem")
        emit(f"keys/pem/{name}.rsa_traditional_aes128cbc.pem", f"{base}.trad_enc.pem", "key", f"key/{name}", ["certs"],
             kf + [F("AES-128-CBC", "present", "-aes128 traditional PEM (DEK-Info: AES-128-CBC)", "certs"), F("MD5", "present", "traditional PEM key derivation is EVP_BytesToKey with MD5 (OpenSSL docs: PEM_do_header)", "certs")],
             cmd + " ; openssl rsa -traditional -aes128", weak("key-encryption-weak-kdf"), ["encrypted", "traditional-pem"])

# DSA certificates (parameters first)
for bits, md in ((1024, "sha1"), (2048, "sha256")):
    name = f"dsa{bits}_{md}"
    r = sh(f"{OSSL} dsaparam -out {name}.param {bits} && {OSSL} req -x509 -newkey dsa:{name}.param -nodes -keyout {name}.key -out {name}.pem -subj /CN={name}.bench.example -days 3650 -{md}", check=False)
    if r.returncode:
        print("skip dsa", bits, r.stderr[-200:])
        continue
    cmd = f"openssl dsaparam {bits}; openssl req -x509 -newkey dsa:param -nodes -days 3650 -{md}"
    ws = key_weaknesses(name, [("DSA", {"key_bits": bits})]) + (["sha1-signature"] if md == "sha1" else [])
    emit(f"certs/x509/pem/{name}.crt", W_ / f"{name}.pem", "cert", f"cert/{name}", ["certs"],
         [F("DSA", "present", f"generating command: {cmd}", "certs", key_bits=bits), F(HASH[md], "present", f"-{md}", "certs")], cmd, weak(*ws), ["weak" if ws else "strong"])
    sh(f"{OSSL} pkcs8 -topk8 -nocrypt -in {name}.key -out {name}.p8.pem")
    emit(f"keys/pkcs8/{name}.unencrypted.pem", W_ / f"{name}.p8.pem", "key", f"key/{name}", ["certs"], [F("DSA", "present", cmd, "certs", key_bits=bits)], cmd,
         weak("private-key-unencrypted", *key_weaknesses(name, [("DSA", {"key_bits": bits})])), ["unencrypted"])

# expired and CA-signed chains (OpenSSL >= 3.4 for -not_before/-not_after)
if HAS35:
    n = "rsa2048_expired"
    sh(f"{OSSL} genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out {n}.key && {OSSL} x509 -new -key {n}.key -subj /CN=expired.bench.example -not_before 20200101000000Z -not_after 20200102000000Z -sha256 -out {n}.pem")
    cmd = "openssl genpkey RSA 2048; openssl x509 -new -not_before 20200101000000Z -not_after 20200102000000Z -sha256"
    emit(f"certs/x509/pem/{n}.crt", W_ / f"{n}.pem", "cert", f"cert/{n}", ["certs"], [F("RSA", "present", cmd, "certs", key_bits=2048), F("SHA-256", "present", "-sha256", "certs")], cmd,
         weak("expired-certificate"), ["weak", "expired"])
# chain: RSA-4096 root -> RSA-2048 intermediate -> ECDSA P-256 leaf
sh(f"{OSSL} req -x509 -newkey rsa:4096 -nodes -keyout root.key -out root.pem -subj /CN=bench-root -days 3650 -sha256 -addext basicConstraints=critical,CA:TRUE")
sh(f"{OSSL} req -newkey rsa:2048 -nodes -keyout int.key -out int.csr -subj /CN=bench-int && {OSSL} x509 -req -in int.csr -CA root.pem -CAkey root.key -CAcreateserial -out int.pem -days 3650 -sha256 -extfile <(printf 'basicConstraints=critical,CA:TRUE')")
sh(f"{OSSL} req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout leaf.key -out leaf.csr -subj /CN=leaf.bench.example && {OSSL} x509 -req -in leaf.csr -CA int.pem -CAkey int.key -CAcreateserial -out leaf.pem -days 365 -sha256")
sh("cat leaf.pem int.pem root.pem > chain.pem")
cmd = "openssl req -x509 rsa:4096 root; openssl x509 -req -CA root (rsa:2048 intermediate, sha256); openssl x509 -req -CA int (ec prime256v1 leaf, sha256)"
emit("certs/x509/chain/chain_rsa4096_rsa2048_ecp256.pem", W_ / "chain.pem", "cert", "cert/chain",
     ["certs"], [F("RSA", "present", cmd, "certs", key_bits=4096), F("RSA", "present", cmd, "certs", key_bits=2048), F("ECDSA", "present", cmd, "certs", curve="secp256r1"), F("secp256r1", "present", cmd, "certs"), F("SHA-256", "present", "-sha256 on every link", "certs")],
     cmd, [], ["chain"])

# ---------------------------------------------------------------------------------------------- PKCS#12
P12 = [  # name, export options, findings, weaknesses
    ("modern_aes256_sha256", "", [F("AES-256-CBC", "present", "OpenSSL 3 pkcs12 -export default PBES2/AES-256-CBC", "keystore"), F("PBKDF2", "present", "PBES2 default", "keystore", hash="SHA-256"), F("HMAC", "present", "MAC default HMAC-SHA-256 (OpenSSL 3)", "keystore", hash="SHA-256")], []),
    ("legacy_3des_rc2_sha1", "-legacy", [F("3DES", "present", "-legacy: key bag PBE-SHA1-3DES", "keystore"), F("RC2", "present", "-legacy: cert bag PBE-SHA1-RC2-40", "keystore"), F("SHA-1", "present", "-legacy: PKCS#12 KDF and MAC use SHA-1", "keystore"), F("HMAC", "present", "-legacy MAC", "keystore", hash="SHA-1")], ["pkcs12-weak-pbe"]),
    ("aes256_certpbe_keypbe", "-certpbe AES-256-CBC -keypbe AES-256-CBC -macalg sha256", [F("AES-256-CBC", "present", "-certpbe/-keypbe AES-256-CBC", "keystore"), F("HMAC", "present", "-macalg sha256", "keystore", hash="SHA-256")], []),
    ("3des_only_sha1mac", "-certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1", [F("3DES", "present", "-certpbe/-keypbe PBE-SHA1-3DES", "keystore"), F("SHA-1", "present", "PBE-SHA1 KDF and -macalg sha1", "keystore"), F("HMAC", "present", "-macalg sha1", "keystore", hash="SHA-1")], ["pkcs12-weak-pbe"]),
]
for kname, newkey, kfind in [("rsa2048", "rsa:2048", ("RSA", {"key_bits": 2048})), ("ec_p256", "ec -pkeyopt ec_paramgen_curve:prime256v1", ("ECDSA", {"curve": "secp256r1"}))]:
    sh(f"{OSSL} req -x509 -newkey {newkey} -nodes -keyout p12_{kname}.key -out p12_{kname}.pem -subj /CN=p12-{kname} -days 3650 -sha256")
    for pname, opts, pf, pw in P12:
        for passw in ("benchpass", ""):
            if passw == "" and pname not in ("modern_aes256_sha256", "legacy_3des_rc2_sha1"):
                continue
            out = W_ / f"{kname}_{pname}_{'emptypw' if not passw else 'pw'}.p12"
            r = sh(f"{OSSL} pkcs12 -export {opts} -in p12_{kname}.pem -inkey p12_{kname}.key -out {out} -passout pass:{passw} -provider default -provider legacy", check=False)
            if r.returncode or not out.exists():
                r = sh(f"{OSSL} pkcs12 -export {opts} -in p12_{kname}.pem -inkey p12_{kname}.key -out {out} -passout pass:{passw}", check=False)
            if r.returncode or not out.exists():
                print("skip p12", out.name, r.stderr[-150:])
                continue
            ws = [x for x in (P12 and [w for w in []])]
            wids = list(dict.fromkeys([i for i in (["pkcs12-weak-pbe"] if "legacy" in pname or "3des" in pname else [])] + (["pkcs12-empty-password"] if not passw else [])))
            cmd = f"openssl pkcs12 -export {opts} -passout pass:{'<empty>' if not passw else 'benchpass'}"
            emit(f"keystores/pkcs12/{out.name}", out, "keystore", f"p12/{kname}/{pname}", ["keystore"],
                 [F(kfind[0], "present", "key in bag: " + cmd, "keystore", **kfind[1])] + pf, cmd, weak(*wids), ["weak" if wids else "strong"])

# ---------------------------------------------------------------------------------------------- SSH keys (OpenSSH, PEM, PuTTY)
SSH = [("rsa", 1024, "-t rsa -b 1024", ("RSA", {"key_bits": 1024}), ["rsa-key-lt-2048"]), ("rsa", 2048, "-t rsa -b 2048", ("RSA", {"key_bits": 2048}), []),
       ("rsa", 3072, "-t rsa -b 3072", ("RSA", {"key_bits": 3072}), []), ("rsa", 4096, "-t rsa -b 4096", ("RSA", {"key_bits": 4096}), []),
       ("dsa", 1024, "-t dsa", ("DSA", {"key_bits": 1024}), ["dsa-key-lt-2048", "ssh-dsa-hostkey"]),
       ("ecdsa", 256, "-t ecdsa -b 256", ("ECDSA", {"curve": "secp256r1"}), []), ("ecdsa", 384, "-t ecdsa -b 384", ("ECDSA", {"curve": "secp384r1"}), []),
       ("ecdsa", 521, "-t ecdsa -b 521", ("ECDSA", {"curve": "secp521r1"}), []), ("ed25519", 255, "-t ed25519", ("Ed25519", {}), [])]
OPENSSH_CIPHERS = [("aes256-ctr", "AES-256-CTR"), ("aes128-ctr", "AES-128-CTR"), ("aes256-gcm@openssh.com", "AES-256-GCM"), ("aes128-gcm@openssh.com", "AES-128-GCM"),
                   ("chacha20-poly1305@openssh.com", "ChaCha20-Poly1305"), ("3des-cbc", "3DES-CBC"), ("aes256-cbc", "AES-256-CBC")]
pubkeys = []
for alg, bits, args, kfind, ws in SSH:
    n = f"ssh_{alg}{bits}"
    r = sh(f"ssh-keygen -q {args} -N '' -C bench@example -f {n}", check=False)
    if r.returncode:
        print("skip ssh", n, r.stderr[-150:])
        continue
    kf = [F(kfind[0], "present", f"ssh-keygen {args}", "ssh-keys", **kfind[1])] + ([F(kfind[1].get("curve"), "present", f"ssh-keygen {args}", "ssh-keys")] if "curve" in kfind[1] else [])
    emit(f"keys/ssh/{n}.openssh_unencrypted", W_ / n, "key", f"sshkey/{n}", ["ssh-keys"], kf, f"ssh-keygen {args} -N ''", weak("private-key-unencrypted", *[w for w in ws if w != "ssh-dsa-hostkey"]), ["unencrypted", "openssh-format"])
    emit(f"keys/ssh/{n}.pub", W_ / f"{n}.pub", "key", f"sshkey/{n}", ["ssh-keys"], kf, f"ssh-keygen {args}", weak(*ws), ["public", "openssh-format"])
    pubkeys.append(W_ / f"{n}.pub")
    if alg in ("rsa", "ed25519") and bits in (2048, 255):
        for cname, vocab in OPENSSH_CIPHERS:
            ne = f"{n}_{cname.split('@')[0].replace('-', '_')}"
            r = sh(f"ssh-keygen -q {args} -Z {cname} -a 16 -N benchpass -C bench@example -f {ne}", check=False)
            if r.returncode:
                print("skip ssh enc", ne, r.stderr[-120:])
                continue
            wid = ["rsa-key-lt-2048"] if False else (["ssh-cbc-cipher"] if cname.endswith("cbc") else [])
            emit(f"keys/ssh/{ne}.openssh_encrypted", W_ / ne, "key", f"sshkey/{ne}", ["ssh-keys"],
                 kf + [F(vocab, "present", f"ssh-keygen -Z {cname}", "ssh-keys"), F("bcrypt", "present", "ssh-keygen -a 16 (bcrypt_pbkdf, OpenSSH new key format)", "ssh-keys")],
                 f"ssh-keygen {args} -Z {cname} -a 16 -N <pw>", weak(*wid), ["encrypted", "openssh-format"])
    if alg in ("rsa", "ecdsa", "dsa") and bits in (2048, 256, 1024):
        ne = f"{n}_pem"
        r = sh(f"ssh-keygen -q {args} -m PEM -N benchpass -C bench@example -f {ne}", check=False)
        if not r.returncode:
            emit(f"keys/ssh/{ne}.pem_encrypted", W_ / ne, "key", f"sshkey/{ne}", ["ssh-keys"],
                 kf + [F("AES-128-CBC", "present", "ssh-keygen -m PEM encrypted private keys use DEK-Info AES-128-CBC (OpenSSH default)", "ssh-keys"), F("MD5", "present", "PEM EVP_BytesToKey KDF uses MD5", "ssh-keys")],
                 f"ssh-keygen {args} -m PEM -N <pw>", weak("key-encryption-weak-kdf", *[w for w in ws if w != "ssh-dsa-hostkey"]), ["encrypted", "pem"])
        ne2 = f"{n}_pkcs8"
        r = sh(f"ssh-keygen -q {args} -m PKCS8 -N '' -C bench@example -f {ne2}", check=False)
        if not r.returncode:
            emit(f"keys/ssh/{ne2}.pkcs8", W_ / ne2, "key", f"sshkey/{ne2}", ["ssh-keys"], kf, f"ssh-keygen {args} -m PKCS8 -N ''", weak("private-key-unencrypted", *[w for w in ws if w != "ssh-dsa-hostkey"]), ["unencrypted", "pkcs8"])
# PuTTY .ppk (v2 and v3), encrypted
for kt, bits, kf in [("rsa", 2048, ("RSA", {"key_bits": 2048})), ("ed25519", 255, ("Ed25519", {})), ("ecdsa", 256, ("ECDSA", {"curve": "secp256r1"}))]:
    for ver in (2, 3):
        n = f"putty_{kt}{bits}_v{ver}"
        r = sh(f"puttygen -t {kt} {'-b ' + str(bits) if kt != 'ed25519' else ''} -O private --ppk-param version={ver} -o {n}.ppk --new-passphrase <(echo -n benchpass) --old-passphrase /dev/null", check=False)
        if r.returncode or not (W_ / f"{n}.ppk").exists():
            r = sh(f"printf 'benchpass' > pw.txt; puttygen -t {kt} {'-b ' + str(bits) if kt != 'ed25519' else ''} -O private --ppk-param version={ver} -o {n}.ppk --new-passphrase pw.txt", check=False)
        if r.returncode or not (W_ / f"{n}.ppk").exists():
            print("skip ppk", n, r.stderr[-150:])
            continue
        enc = [F("AES-256-CBC", "present", "PuTTY PPK encryption is AES-256-CBC (PuTTY docs)", "ssh-keys")]
        enc += [F("HMAC", "present", "PPK v2 MAC HMAC-SHA-1", "ssh-keys", hash="SHA-1"), F("SHA-1", "present", "PPK v2 key derivation", "ssh-keys")] if ver == 2 else \
               [F("Argon2id", "present", "PPK v3 key derivation Argon2id (PuTTY docs)", "ssh-keys"), F("HMAC", "present", "PPK v3 MAC HMAC-SHA-256", "ssh-keys", hash="SHA-256")]
        emit(f"keys/putty/{n}.ppk", W_ / f"{n}.ppk", "key", f"ppk/{n}", ["ssh-keys"], [F(kf[0], "present", f"puttygen -t {kt}", "ssh-keys", **kf[1])] + enc, f"puttygen -t {kt} ppk v{ver}", [], ["encrypted", "putty"])
# authorized_keys / known_hosts built from the generated public keys
if pubkeys:
    (W_ / "authorized_keys").write_text("\n".join(p.read_text().strip() for p in pubkeys[:6]) + "\n")
    fl = []
    for p in pubkeys[:6]:
        t = p.read_text().split()[0]
        fl.append(t)
    names = {"ssh-rsa": ("RSA", {}), "ssh-dss": ("DSA", {"key_bits": 1024}), "ecdsa-sha2-nistp256": ("ECDSA", {"curve": "secp256r1"}), "ssh-ed25519": ("Ed25519", {})}
    gt = {}
    for p in pubkeys[:6]:
        stem = p.stem
        for a, b, args, kfind, ws in SSH:
            if f"ssh_{a}{b}" == stem:
                gt[(kfind[0], json.dumps(kfind[1], sort_keys=True))] = kfind
    emit("keys/ssh/authorized_keys", W_ / "authorized_keys", "key", "sshkey/authorized_keys", ["ssh-keys"],
         [F(k[0], "present", "authorized_keys concatenates the .pub files named in the generator", "ssh-keys", **k[1]) for k in gt.values()], "cat ssh_*.pub > authorized_keys", [], ["authorized_keys"])
    sh(f"for f in {' '.join(p.name for p in pubkeys[:3])}; do echo \"host$RANDOM.example $(cut -d' ' -f1-2 $f)\"; done > known_hosts_plain; ssh-keygen -H -f known_hosts_plain 2>/dev/null; rm -f known_hosts_plain.old")
    emit("keys/ssh/known_hosts_hashed", W_ / "known_hosts_plain", "key", "sshkey/known_hosts", ["ssh-keys"],
         [F(k[0], "present", "known_hosts built from the first three .pub files, hashed with ssh-keygen -H", "ssh-keys", **k[1]) for k in list(gt.values())[:3]] + [F("HMAC", "present", "ssh-keygen -H hashes host names with HMAC-SHA1 (OpenSSH manual)", "ssh-keys", hash="SHA-1")],
         "ssh-keygen -H -f known_hosts", [], ["known_hosts"])

# ---------------------------------------------------------------------------------------------- GPG keys
for spec, kfind, label in [("rsa2048", ("RSA", {"key_bits": 2048}), "rsa2048"), ("rsa4096", ("RSA", {"key_bits": 4096}), "rsa4096"), ("ed25519", ("Ed25519", {}), "ed25519"),
                           ("nistp256", ("ECDSA", {"curve": "secp256r1"}), "nistp256"), ("brainpoolP256r1", ("ECDSA", {"curve": "brainpoolP256r1"}), "brainpool256")]:
    home = W_ / f"gnupg_{label}"
    home.mkdir(mode=0o700)
    r = sh(f"GNUPGHOME={home} gpg --batch --pinentry-mode loopback --passphrase '' --quick-gen-key 'bench {label} <b@example.com>' {spec} default never", check=False)
    if r.returncode:
        print("skip gpg", label, r.stderr[-150:])
        continue
    sh(f"GNUPGHOME={home} gpg --armor --export b@example.com > {label}.pub.asc; GNUPGHOME={home} gpg --armor --export-secret-keys --pinentry-mode loopback --passphrase '' b@example.com > {label}.sec.asc")
    kf = [F(kfind[0], "present", f"gpg --quick-gen-key {spec}", "certs", **kfind[1])]
    emit(f"keys/gpg/{label}.public.asc", W_ / f"{label}.pub.asc", "key", f"gpg/{label}", ["certs"], kf, f"gpg --quick-gen-key {spec}; gpg --export", [], ["gpg", "public"])
    emit(f"keys/gpg/{label}.secret.asc", W_ / f"{label}.sec.asc", "key", f"gpg/{label}", ["certs"], kf, f"gpg --quick-gen-key {spec}; gpg --export-secret-keys", weak("private-key-unencrypted"), ["gpg", "secret"])

# ---------------------------------------------------------------------------------------------- JKS / JCEKS / PKCS12 (keytool) and BKS
for store, kalg, ksz, extra, ws, extra_f in [
    ("JKS", "RSA", 2048, "", ["keystore-jks-legacy"], []),
    ("JKS", "RSA", 1024, "", ["keystore-jks-legacy", "rsa-key-lt-2048"], []),
    ("JCEKS", "RSA", 2048, "", ["keystore-weak-pbe"], [F("3DES", "present", "JCEKS protects keys with PBEWithMD5AndTripleDES (JDK security guide)", "keystore"), F("MD5", "present", "PBEWithMD5AndTripleDES", "keystore")]),
    ("PKCS12", "RSA", 2048, "", [], []),
    ("PKCS12", "RSA", 4096, "", [], []),
    ("PKCS12", "EC", 256, "-groupname secp256r1", [], []),
    ("PKCS12", "EC", 384, "-groupname secp384r1", [], []),
    ("JKS", "EC", 256, "-groupname secp256r1", ["keystore-jks-legacy"], []),
]:
    n = f"keytool_{store.lower()}_{kalg.lower()}{ksz}"
    p = W_ / f"{n}.{ 'jks' if store == 'JKS' else ('jceks' if store == 'JCEKS' else 'p12')}"
    kt = f"keytool -genkeypair -alias bench -keyalg {kalg} {'-keysize ' + str(ksz) if kalg == 'RSA' else extra} -sigalg {'SHA256withRSA' if kalg == 'RSA' else 'SHA256withECDSA'} -dname CN=bench -validity 3650 -storetype {store} -keystore {p} -storepass benchpass -keypass benchpass"
    r = sh(kt, check=False)
    if r.returncode:
        print("skip keytool", n, r.stderr[-150:])
        continue
    kf = [F("RSA", "present", kt, "keystore", key_bits=ksz) if kalg == "RSA" else F("ECDSA", "present", kt, "keystore", curve=("secp256r1" if ksz == 256 else "secp384r1"))]
    if kalg == "EC":
        kf.append(F("secp256r1" if ksz == 256 else "secp384r1", "present", kt, "keystore"))
    kf.append(F("SHA-256", "present", "-sigalg SHA256with...", "keystore"))
    emit(f"keystores/{store.lower()}/{p.name}", p, "keystore", f"ks/{n}", ["keystore"], kf + extra_f, kt, weak(*ws), ["weak" if ws else "strong"])
BCPROV = W_ / "bcprov.jar"
r = run(["bash", "-c", f"curl -sfL -o {BCPROV} https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/1.78.1/bcprov-jdk18on-1.78.1.jar"], check=False)
if BCPROV.exists() and BCPROV.stat().st_size > 1000000:
    p = W_ / "keytool_bks_rsa2048.bks"
    kt = f"keytool -genkeypair -alias bench -keyalg RSA -keysize 2048 -sigalg SHA256withRSA -dname CN=bench -validity 3650 -storetype BKS -provider org.bouncycastle.jce.provider.BouncyCastleProvider -providerpath {BCPROV} -keystore {p} -storepass benchpass -keypass benchpass"
    r = sh(kt, check=False)
    if not r.returncode:
        emit("keystores/bks/keytool_bks_rsa2048.bks", p, "keystore", "ks/bks_rsa2048", ["keystore"],
             [F("RSA", "present", kt, "keystore", key_bits=2048), F("SHA-256", "present", "-sigalg SHA256withRSA", "keystore")], kt, [], ["bks", "bouncycastle-1.78.1"], licences=["MIT (Bouncy Castle) - used only to create the store, not redistributed"])
em.flush()
print("emitted", len(em.ids), "certificate/key/keystore inputs with", OVER)
