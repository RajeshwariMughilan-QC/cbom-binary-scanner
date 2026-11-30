#!/usr/bin/env python3
"""Python library inputs (GAPS.md step 7). Runs in WSL (venv /root/bpylibs).

Libraries (pinned): PyJWT 2.10.1, jwcrypto 1.5.6, passlib 1.7.4 (+ bcrypt 4.0.1, argon2-cffi 23.1.0), paramiko 3.5.0,
python-gnupg 0.5.3 (+ the system gpg), pycryptodomex 3.21.0, liboqs-python 0.16.0.2 (uses its own liboqs 0.16.0, reported by oqs.oqs_version()) (ML-KEM / ML-DSA),
cryptography 43.0.3.  Every script is RUN before emission.

Layer 2 (Python had only T8 PyInstaller/Nuitka and T9 .pyc): reference app (AES-256-GCM, RSA-2048 OAEP/SHA-256,
ECDSA P-256/SHA-256, SHA-256, MD5, ML-KEM-768) as T1, T2 wrappers, T3 names in config.json (zipapp), T4 importlib +
getattr with computed names, T5 base64 names, T6 AST obfuscation (renamed locals, hex-encoded strings; written here),
T8 zipapp, T10 C extension module calling OpenSSL (SHA-256, AES-256-GCM in C), T12 obfuscated + zipapp.
"""
import ast
import base64
import json
import os
import shutil
import subprocess
import sys
import zipapp
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter  # noqa: E402
from script_common import Snippets, findings_from  # noqa: E402

W = Path(os.environ.get("BPYLIBGEN", "/root/bpylibgen"))
VENV = Path("/root/bpylibs")
PY = str(VENV / "bin" / "python")
OQS = "/root/blibs/liboqs-0.11.0/x86_64-gcc-O2"
PKGS = {"PyJWT": "2.10.1", "jwcrypto": "1.5.6", "passlib": "1.7.4", "bcrypt": "4.0.1", "argon2-cffi": "23.1.0", "paramiko": "3.5.0",
        "python-gnupg": "0.5.3", "pycryptodomex": "3.21.0", "liboqs-python": "0.16.0.2", "cryptography": "43.0.3"}
LICENCE = {"PyJWT": "MIT", "jwcrypto": "LGPL-3.0-or-later", "passlib": "BSD-3-Clause", "paramiko": "LGPL-2.1-or-later", "python-gnupg": "BSD-3-Clause",
           "pycryptodomex": "BSD-2-Clause / Public Domain", "liboqs-python": "MIT", "cryptography": "Apache-2.0 OR BSD-3-Clause"}
LIBKEY = {"jwt": "PyJWT", "jwcrypto": "jwcrypto", "passlib": "passlib", "paramiko": "paramiko", "gnupg": "python-gnupg", "cryptodomex": "pycryptodomex",
          "oqs": "liboqs-python", "cryptography": "cryptography"}
IMPORT = {"jwt": "import jwt", "jwcrypto": "from jwcrypto import jwk, jws, jwe", "passlib": "from passlib import hash as phash", "paramiko": "import paramiko",
          "gnupg": "import gnupg, tempfile", "cryptodomex": "from Cryptodome.Cipher import AES as XAES\nfrom Cryptodome.Hash import SHA3_256 as XSHA3", "oqs": "import oqs",
          "cryptography": "from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, padding\nfrom cryptography.hazmat.primitives import hashes"}
CAT = ["python-api"]
ENV = {"LD_LIBRARY_PATH": f"{OQS}/lib", "OQS_INSTALL_PATH": OQS}
S = Snippets()
S256 = ("SHA-256", {})
S.add("jwt_hs256", ["jwt"], "jwt.encode({'a': 1}, 'k' * 32, algorithm='HS256')", [("HMAC", {"hash": "SHA-256"}), S256], "algorithm='HS256'")
S.add("jwt_rs256", ["jwt", "cryptography"], "jwt.encode({'a': 1}, rsa.generate_private_key(public_exponent=65537, key_size=2048), algorithm='RS256')",
      [("RSA", {"key_bits": 2048, "padding": "PKCS1"}), S256], "algorithm='RS256'")
S.add("jwt_es256", ["jwt", "cryptography"], "jwt.encode({'a': 1}, ec.generate_private_key(ec.SECP256R1()), algorithm='ES256')", [("ECDSA", {"curve": "secp256r1"}), S256], "algorithm='ES256'")
S.add("jwt_eddsa", ["jwt", "cryptography"], "jwt.encode({'a': 1}, ed25519.Ed25519PrivateKey.generate(), algorithm='EdDSA')", [("Ed25519", {})], "algorithm='EdDSA'")
S.add("jc_rsa", ["jwcrypto"], "jwk.JWK.generate(kty='RSA', size=2048)", [("RSA", {"key_bits": 2048})], "kty='RSA', size=2048")
S.add("jc_ec", ["jwcrypto"], "jwk.JWK.generate(kty='EC', crv='P-384')", [("secp384r1", {})], "kty='EC', crv='P-384'")
S.add("jc_jws", ["jwcrypto"], "s = jws.JWS(b'm'); s.add_signature(jwk.JWK.generate(kty='oct', size=256), alg='HS256'); s.serialize()", [("HMAC", {"hash": "SHA-256"}), S256], "alg='HS256'")
S.add("jc_jwe", ["jwcrypto"], "e = jwe.JWE(b'm', json.dumps({'alg': 'RSA-OAEP-256', 'enc': 'A256GCM'})); e.add_recipient(jwk.JWK.generate(kty='RSA', size=3072)); e.serialize()",
      [("RSA", {"key_bits": 3072, "padding": "OAEP", "hash": "SHA-256"}), ("AES-256-GCM", {})], "'alg': 'RSA-OAEP-256'")
S.add("pl_bcrypt", ["passlib"], "phash.bcrypt.hash('pw')", [("bcrypt", {})], "phash.bcrypt.hash(")
S.add("pl_pbkdf2", ["passlib"], "phash.pbkdf2_sha256.hash('pw')", [("PBKDF2", {"hash": "SHA-256"}), S256], "phash.pbkdf2_sha256.hash(")
S.add("pl_argon2", ["passlib"], "phash.argon2.hash('pw')", [("Argon2id", {})], "phash.argon2.hash(")
S.add("pl_sha512crypt", ["passlib"], "phash.sha512_crypt.hash('pw')", [("SHA-512", {})], "phash.sha512_crypt.hash(")
S.add("pl_md5crypt", ["passlib"], "phash.md5_crypt.hash('pw')", [("MD5", {})], "phash.md5_crypt.hash(")
S.add("pm_rsa", ["paramiko"], "paramiko.RSAKey.generate(2048)", [("RSA", {"key_bits": 2048})], "paramiko.RSAKey.generate(2048)")
S.add("pm_ecdsa", ["paramiko", "cryptography"], "paramiko.ECDSAKey.generate(curve=ec.SECP256R1())", [("ECDSA", {"curve": "secp256r1"})], "paramiko.ECDSAKey.generate(")
S.add("gpg_keyinput", ["gnupg"], "gnupg.GPG(gnupghome=tempfile.mkdtemp()).gen_key_input(key_type='RSA', key_length=3072, no_protection=True)", [("RSA", {"key_bits": 3072})],
      "key_type='RSA', key_length=3072")
S.add("gpg_symmetric", ["gnupg"], "gnupg.GPG(gnupghome=tempfile.mkdtemp()).encrypt('m', None, symmetric='AES256', passphrase='pw', armor=False)", [("AES-256", {})], "symmetric='AES256'")
S.add("cx_aesgcm", ["cryptodomex"], "XAES.new(bytes(32), XAES.MODE_GCM).encrypt_and_digest(b'm')", [("AES-256-GCM", {})], "XAES.new(bytes(32), XAES.MODE_GCM)")
S.add("cx_sha3", ["cryptodomex"], "XSHA3.new(b'm').digest()", [("SHA3-256", {})], "XSHA3.new(")
DH_CMD = "openssl genpkey -genparam -algorithm DH -pkeyopt group:modp_2048"
DH_PEM = subprocess.run(["bash", "-c", DH_CMD], capture_output=True, text=True, check=True).stdout
IMPORT["crypto-dh"] = "from cryptography.hazmat.primitives import serialization"
S.add("cr_dh_modp2048", ["crypto-dh"], f"serialization.load_pem_parameters({DH_PEM!r}.encode()).generate_private_key()  # params: {DH_CMD}",
      [("DH", {"group": "modp2048"})], "serialization.load_pem_parameters(")
LIBKEY["crypto-dh"] = "cryptography"
S.add("oqs_mlkem", ["oqs"], "k = oqs.KeyEncapsulation('ML-KEM-768'); k.encap_secret(k.generate_keypair())", [("ML-KEM-768", {})], "oqs.KeyEncapsulation('ML-KEM-768')")
S.add("oqs_mldsa", ["oqs"], "s = oqs.Signature('ML-DSA-65'); s.generate_keypair(); s.sign(b'm')", [("ML-DSA-65", {})], "oqs.Signature('ML-DSA-65')")


def script(keys=None, body=None, imports=()):
    imps = ["import json"]
    for lib in (S.libs_of(keys) if keys else []) + list(imports):
        for line in IMPORT.get(lib, lib).split("\n"):
            if line not in imps:
                imps.append(line)
    lines = ["# generated by generators/python/gen_python_libs.py (crypto-bench); every call below is expected in the answer key"] + imps + ["", "", "def main():"]
    lines += ["    " + S[k]["code"] for k in keys or []] + ["    " + b for b in body or []]
    lines += ["", "", "if __name__ == '__main__':", "    main()", "    print('ok')", ""]
    return "\n".join(lines)


def run(cmd, timeout=900, check=True):
    r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=timeout, env=dict(os.environ, **ENV))
    if check and r.returncode:
        raise RuntimeError(f"failed: {cmd}\n{r.stdout[-2000:]}\n{r.stderr[-3000:]}")
    return r


class Obfuscate(ast.NodeTransformer):
    """renames function-local variables and turns every string literal into bytes.fromhex(...).decode()"""
    def __init__(self):
        self.names = {}

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Store) or node.id in self.names:
            if node.id not in ("main", "print") and not node.id.startswith("__"):
                node.id = self.names.setdefault(node.id, f"_0x{0xa000 + len(self.names):x}")
        return node

    def visit_Constant(self, node):
        if isinstance(node.value, str) and node.value not in ("__main__",):
            return ast.parse(f"bytes.fromhex({node.value.encode().hex()!r}).decode()", mode="eval").body
        return node

    def visit_JoinedStr(self, node):
        return node


def obfuscate(src):
    tree = ast.parse(src)
    ob = Obfuscate()
    for node in ast.walk(tree):           # do not rename imported module aliases
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for a in node.names:
                ob.names.pop(a.asname or a.name.split(".")[0], None)
    new = ob.visit(tree)
    ast.fix_missing_locations(new)
    return ast.unparse(new) + "\n"


def b64(s):
    return base64.b64encode(s.encode()).decode()


def main():
    shutil.rmtree(W, ignore_errors=True)
    (W / "apps").mkdir(parents=True)
    if not (VENV / ".pins").exists() or (VENV / ".pins").read_text() != json.dumps(PKGS):
        shutil.rmtree(VENV, ignore_errors=True)
        run(f"python3 -m venv {VENV} && {VENV}/bin/pip install -q " + " ".join(f"{k}=={v}" for k, v in PKGS.items()), timeout=3600)
        (VENV / ".pins").write_text(json.dumps(PKGS))
    pyv = run(f"{PY} --version").stdout.strip()
    em = Emitter("python_libs")
    plan = []
    for pi, ks in enumerate(S.programs()):
        name = f"pl{pi:02d}_" + "+".join(ks)[:60]
        (W / "apps" / name).mkdir()
        (W / "apps" / name / "app.py").write_text(script(ks))
        plan.append((pi, name, ks))
    print(f"{len(plan)} scripts: running ...", flush=True)
    fails = []
    for pi, name, ks in plan:
        r = run(f"cd {W / 'apps' / name} && timeout 300 {PY} app.py", check=False)
        if r.returncode or "ok" not in r.stdout:
            fails.append(f"RUN {name}: {(r.stdout + r.stderr)[-700:]}")
    if fails:
        raise RuntimeError("\n".join(fails))
    for pi, name, ks in plan:
        src = (W / "apps" / name / "app.py").read_text()
        libs = sorted({LIBKEY[l] for l in S.libs_of(ks)})
        em.emit(f"python/libs/{name}.py", W / "apps" / name / "app.py", type="python", group=f"pylib/{name}", categories=CAT,
                findings=S.findings(ks, src, "app.py", "python-api"), libraries=[{"name": l, "version": PKGS[l]} for l in libs],
                licences=["generated"] + [f"{l} ({LICENCE[l]})" for l in libs], recipe=f"generators/python/gen_python_libs.py ({pyv}; run before emission)",
                derivation="Script generated from snippet templates and run against the pinned packages; each finding is the call at the evidence line.", tags=["source-script"])
    hiding(em, pyv)
    N = W / "neg"
    N.mkdir()
    for fname, src, decoys, tags in [
            ("strings_only.py", "# This tool does NOT use AES-256-GCM, RSA-2048, MD5 or SHA-256; the API server does.\n"
                                "HELP = 'usage: tool [--cipher aes-256-gcm] [--hash sha256] (ignored)'\nprint(len(HELP))\n", ["AES", "RSA", "MD5", "SHA-256"], ["documentation-strings", "decoy"]),
            ("lookalikes.py", "# non-cryptographic look-alikes: zlib.crc32, base64, XOR checksum, random\nimport base64, random, zlib\n"
                              "x = 0\nfor b in b'm':\n    x ^= b\nprint(zlib.crc32(b'm'), base64.b64encode(b'm'), x, random.Random(42).random())\n",
             ["CRC32", "AES", "RC4", "SHA-256"], ["crc-table", "decoy", "weak-prng"])]:
        (N / fname).write_text(src)
        run(f"cd {N} && {PY} {fname}")
        em.emit(f"negatives/python/{fname}", N / fname, type="negative", group=f"neg/pylib_{fname.split('.')[0]}", categories=CAT, findings=[], negative=True, must_not_report=decoys,
                derivation="Python script with no cryptography" + (" (algorithm names only in a comment and a string)" if "documentation-strings" in tags else " (CRC32, base64, XOR, random)") + ".",
                recipe="generators/python/gen_python_libs.py", tags=tags + ["source-script"], licences=["generated"])
    em.flush()
    print("emitted", len(em.ids), "python library inputs")


RSA_OAEP = {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"}
T1_BODY = ["from cryptography.hazmat.primitives.ciphers.aead import AESGCM",
           "AESGCM(bytes(32)).encrypt(bytes(12), b'm', None)",
           "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
           "k.public_key().encrypt(b'm', padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))",
           "ec.generate_private_key(ec.SECP256R1()).sign(b'm', ec.ECDSA(hashes.SHA256()))",
           "hashlib.sha256(b'm').digest()", "hashlib.md5(b'm').digest()",
           "kem = oqs.KeyEncapsulation('ML-KEM-768'); kem.encap_secret(kem.generate_keypair())"]
REF_TABLE = [("AES-256-GCM", {}, "AESGCM(bytes(32))"), ("RSA", RSA_OAEP, "key_size=2048"), ("ECDSA", {"curve": "secp256r1"}, "ec.SECP256R1()"),
             ("SHA-256", {}, "hashlib.sha256("), ("MD5", {}, "hashlib.md5("), ("ML-KEM-768", {}, "'ML-KEM-768'")]


def hiding(em, pyv):
    H = W / "hid"
    H.mkdir()
    imp = ["cryptography", "oqs", "import hashlib"]
    srcs = {"t1": script(body=T1_BODY, imports=imp)}
    srcs["t2"] = script(body=["gcm(32)", "oaep(make_rsa(2048))", "sign_ec(ec.SECP256R1())", "digest('sha256')", "digest('md5')", "kem('ML-KEM-768')"], imports=imp).replace(
        "\n\ndef main():", "\n\ndef gcm(n):\n    from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n    return AESGCM(bytes(n)).encrypt(bytes(12), b'm', None)\n\n\n"
        "def make_rsa(bits):\n    return rsa.generate_private_key(public_exponent=65537, key_size=bits)\n\n\n"
        "def oaep(k):\n    return k.public_key().encrypt(b'm', padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))\n\n\n"
        "def sign_ec(curve):\n    return ec.generate_private_key(curve).sign(b'm', ec.ECDSA(hashes.SHA256()))\n\n\n"
        "def digest(name):\n    return hashlib.new(name, b'm').digest()\n\n\n"
        "def kem(name):\n    k = oqs.KeyEncapsulation(name)\n    return k.encap_secret(k.generate_keypair())\n\n\ndef main():", 1)
    cfg = {"aes_key_bytes": 32, "rsa_bits": 2048, "oaep_hash": "SHA256", "curve": "SECP256R1", "sign_hash": "SHA256", "hashes": ["sha256", "md5"], "kem": "ML-KEM-768"}
    srcs["t3"] = script(body=["import os, pkgutil", "cfg = json.loads(pkgutil.get_data(__name__, 'config.json') if __spec__ else open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'config.json')).read())",
                              "from cryptography.hazmat.primitives.ciphers.aead import AESGCM", "AESGCM(bytes(cfg['aes_key_bytes'])).encrypt(bytes(12), b'm', None)",
                              "h = getattr(hashes, cfg['oaep_hash'])", "k = rsa.generate_private_key(public_exponent=65537, key_size=cfg['rsa_bits'])",
                              "k.public_key().encrypt(b'm', padding.OAEP(mgf=padding.MGF1(h()), algorithm=h(), label=None))",
                              "ec.generate_private_key(getattr(ec, cfg['curve'])()).sign(b'm', ec.ECDSA(getattr(hashes, cfg['sign_hash'])()))",
                              "[hashlib.new(n, b'm').digest() for n in cfg['hashes']]", "kem = oqs.KeyEncapsulation(cfg['kem']); kem.encap_secret(kem.generate_keypair())"], imports=imp)
    srcs["t4"] = script(body=["import importlib", "aead = importlib.import_module('cryptography.hazmat.primitives.ciphers.' + 'ae' + 'ad')",
                              "getattr(aead, 'AES' + 'GCM')(bytes(32)).encrypt(bytes(12), b'm', None)",
                              "asym = importlib.import_module('cryptography.hazmat.primitives.asymmetric.' + 'r' + 'sa')",
                              "k = getattr(asym, 'generate_' + 'private_key')(public_exponent=65537, key_size=2048)",
                              "k.public_key().encrypt(b'm', padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))",
                              "ec.generate_private_key(getattr(ec, 'SECP' + '256R1')()).sign(b'm', ec.ECDSA(hashes.SHA256()))",
                              "getattr(importlib.import_module('hash' + 'lib'), 'sha' + '256')(b'm').digest()", "getattr(importlib.import_module('hash' + 'lib'), 'md' + '5')(b'm').digest()",
                              "q = importlib.import_module('o' + 'qs')", "kem = q.KeyEncapsulation('ML-KEM-768'); kem.encap_secret(kem.generate_keypair())"], imports=["cryptography"])
    srcs["t5"] = script(body=["import base64", "d = lambda s: base64.b64decode(s).decode()", "from cryptography.hazmat.primitives.ciphers.aead import AESGCM",
                              "AESGCM(bytes(32)).encrypt(bytes(12), b'm', None)", "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
                              f"h = getattr(hashes, d('{b64('SHA256')}'))",
                              "k.public_key().encrypt(b'm', padding.OAEP(mgf=padding.MGF1(h()), algorithm=h(), label=None))",
                              f"ec.generate_private_key(getattr(ec, d('{b64('SECP256R1')}'))()).sign(b'm', ec.ECDSA(h()))",
                              f"hashlib.new(d('{b64('sha256')}'), b'm').digest()", f"hashlib.new(d('{b64('md5')}'), b'm').digest()",
                              f"kem = oqs.KeyEncapsulation(d('{b64('ML-KEM-768')}')); kem.encap_secret(kem.generate_keypair())"], imports=imp)
    srcs["t6"] = obfuscate(srcs["t1"])
    for t, s in srcs.items():
        (H / t).mkdir()
        (H / t / "app.py").write_text(s)
    (H / "t3" / "config.json").write_text(json.dumps(cfg, indent=1) + "\n")
    for t in srcs:
        r = run(f"cd {H / t} && {PY} app.py", check=False)
        if r.returncode or "ok" not in r.stdout:
            raise RuntimeError(f"hiding {t} failed: {(r.stdout + r.stderr)[-1500:]}")
    # zipapps: T3 (script + config.json), T8 (plain), T12 (obfuscated)
    for t, src_dir, out in (("t3", H / "t3", H / "t3_config.pyz"), ("t8", H / "t1", H / "t8_app.pyz"), ("t12", H / "t6", H / "t12_obfuscated.pyz")):
        stage = H / f"{t}_zip"
        shutil.copytree(src_dir, stage)
        (stage / "__main__.py").write_text("import app\napp.main()\nprint('ok')\n")
        zipapp.create_archive(stage, out, interpreter="/usr/bin/env python3")
        r = run(f"cd /tmp && {PY} {out}", check=False)
        if "ok" not in r.stdout:
            raise RuntimeError(f"zipapp {t} failed: {(r.stdout + r.stderr)[-1500:]}")
    # T10: a C extension module that does the crypto in OpenSSL
    (H / "t10").mkdir()
    (H / "t10" / "nativecrypto.c").write_text(
        "#define PY_SSIZE_T_CLEAN\n#include <Python.h>\n#include <openssl/evp.h>\n\n"
        "static PyObject *run(PyObject *self, PyObject *args) {\n"
        "    unsigned char md[32], key[32] = {0}, iv[12] = {0}; unsigned int n = 0;\n"
        "    EVP_Digest(\"m\", 1, md, &n, EVP_sha256(), NULL);\n"
        "    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, iv); EVP_CIPHER_CTX_free(c);\n"
        "    Py_RETURN_NONE;\n}\n\nstatic PyMethodDef M[] = {{\"run\", run, METH_NOARGS, NULL}, {NULL, NULL, 0, NULL}};\n"
        "static struct PyModuleDef D = {PyModuleDef_HEAD_INIT, \"nativecrypto\", NULL, -1, M};\nPyMODINIT_FUNC PyInit_nativecrypto(void) { return PyModule_Create(&D); }\n")
    run(f"cd {H / 't10'} && gcc -O2 -shared -fPIC $({PY}-config --includes 2>/dev/null || python3-config --includes) nativecrypto.c -lcrypto "
        f"-o nativecrypto$({PY} -c 'import sysconfig; print(sysconfig.get_config_var(\"EXT_SUFFIX\"))') && {PY} -c 'import nativecrypto; nativecrypto.run(); print(\"ok\")'")
    ext = next((H / "t10").glob("nativecrypto*.so"))

    def emit(rel, path, table, src, fname, tags, how, typ="python", cats=CAT, derivation=None):
        em.emit(f"python/hiding/{rel}", path, type=typ, group="pylib/hiding_ref", categories=cats, findings=findings_from(table, src, fname, "python-api"), libraries=[],
                licences=["generated"], recipe=f"generators/python/gen_python_libs.py (hiding reference app; {pyv})", tags=tags,
                derivation=derivation or f"Reference app (AES-256-GCM, RSA-2048 OAEP/SHA-256, ECDSA P-256/SHA-256, SHA-256, MD5, ML-KEM-768) {how}; the same calls are expected.")

    same = [(a, p, "same calls as python/hiding/t1_plain.py (transformed)") for a, p, _ in REF_TABLE]
    emit("t1_plain.py", H / "t1" / "app.py", REF_TABLE, srcs["t1"], "app.py", ["source-script"], "in plain view")
    emit("t2_wrappers.py", H / "t2" / "app.py", [("AES-256-GCM", {}, "gcm(32)"), ("RSA", RSA_OAEP, "make_rsa(2048)"), ("ECDSA", {"curve": "secp256r1"}, "sign_ec(ec.SECP256R1())"),
                                                 ("SHA-256", {}, "digest('sha256')"), ("MD5", {}, "digest('md5')"), ("ML-KEM-768", {}, "kem('ML-KEM-768')")],
         srcs["t2"], "app.py", ["wrapper"], "with every call going through the program's own wrapper functions")
    emit("t3_config.pyz", H / "t3_config.pyz", [("AES-256-GCM", {}, "config.json: aes_key_bytes=32"), ("RSA", RSA_OAEP, "config.json: rsa_bits=2048, oaep_hash=SHA256"),
                                                ("ECDSA", {"curve": "secp256r1"}, "config.json: curve=SECP256R1, sign_hash=SHA256"), ("SHA-256", {}, "config.json: hashes=[sha256]"),
                                                ("MD5", {}, "config.json: hashes=[md5]"), ("ML-KEM-768", {}, "config.json: kem=ML-KEM-768")],
         "", "app.py", ["runtime-config", "packed-bundle"], "taking names and sizes from config.json at run time (script and config in one zipapp)")
    emit("t4_importlib.py", H / "t4" / "app.py", [("AES-256-GCM", {}, "'AES' + 'GCM'"), ("RSA", RSA_OAEP, "key_size=2048"), ("ECDSA", {"curve": "secp256r1"}, "'SECP' + '256R1'"),
                                                  ("SHA-256", {}, "'sha' + '256'"), ("MD5", {}, "'md' + '5'"), ("ML-KEM-768", {}, "'ML-KEM-768'")],
         srcs["t4"], "app.py", ["dynamic-load"], "importing modules with importlib by computed names and reaching functions with getattr")
    emit("t5_base64_names.py", H / "t5" / "app.py", [("AES-256-GCM", {}, "AESGCM(bytes(32))"), ("RSA", RSA_OAEP, "key_size=2048"), ("ECDSA", {"curve": "secp256r1"}, b64("SECP256R1")),
                                                     ("SHA-256", {}, b64("sha256")), ("MD5", {}, b64("md5")), ("ML-KEM-768", {}, b64("ML-KEM-768"))],
         srcs["t5"], "app.py", ["encoded-strings"], "with algorithm names base64-encoded")
    emit("t6_obfuscated.py", H / "t6" / "app.py", same, "", "app.py", ["obfuscated"], "after AST obfuscation (locals renamed, every string literal hex-encoded)")
    emit("t8_app.pyz", H / "t8_app.pyz", same, "", "app.py", ["packed-bundle"], "packed as a zipapp")
    emit("t10_c_extension.so", ext, [("SHA-256", {}, "nativecrypto.c: EVP_Digest(..., EVP_sha256())"), ("AES-256-GCM", {}, "nativecrypto.c: EVP_EncryptInit_ex(..., EVP_aes_256_gcm(), ...)")],
         "", "nativecrypto.c", ["cross-language", "jni-native-lib"], "-- only SHA-256 and AES-256-GCM, done in a C extension module through OpenSSL's EVP API",
         typ="small-app", cats=["native-api", "native-symbols"],
         derivation="CPython extension module (C, built with gcc -O2 against the system OpenSSL) that the Python side imports: it computes a SHA-256 digest "
                    "and initialises an AES-256-GCM encryption context through OpenSSL's EVP API; only those two are expected.")
    emit("t12_obfuscated.pyz", H / "t12_obfuscated.pyz", same, "", "app.py", ["obfuscated", "packed-bundle"], "obfuscated and packed as a zipapp")


if __name__ == "__main__":
    main()
