#!/usr/bin/env python3
"""Python inputs (spec 5.9): scripts, .pyc, PyInstaller and Nuitka executables using hashlib, hmac, ssl, cryptography, pycryptodome.
Runs in WSL with a venv at /root/bpy (pip: cryptography, pycryptodome, pyinstaller, nuitka)."""
import json
import os
import py_compile
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter, F, run  # noqa: E402

W = Path(os.environ.get("BPYGEN", "/root/bpygen"))
shutil.rmtree(W, ignore_errors=True)
W.mkdir(parents=True)
VENV = Path("/root/bpy")
if not (VENV / "bin" / "python").exists():
    run(["python3", "-m", "venv", str(VENV)])
    run([str(VENV / "bin" / "pip"), "install", "-q", "cryptography==43.0.3", "pycryptodome==3.21.0", "pyinstaller==6.11.1", "nuitka==2.5.1", "ordered-set", "zstandard"], check=False)
PY = str(VENV / "bin" / "python")
PYV = run([PY, "--version"]).stdout.strip()
em = Emitter("python")
SN = {}


def add(key, imports, code, gt, call, libs=()):
    SN[key] = dict(imports=imports, code=code, gt=gt, call=call, libs=list(libs))


for alg, call, g in [("md5", 'hashlib.md5(b"x")', "MD5"), ("sha1", 'hashlib.sha1(b"x")', "SHA-1"), ("sha256", 'hashlib.sha256(b"x")', "SHA-256"), ("sha512", 'hashlib.sha512(b"x")', "SHA-512"), ("sha384", 'hashlib.sha384(b"x")', "SHA-384"),
                     ("sha3_256", 'hashlib.sha3_256(b"x")', "SHA3-256"), ("blake2b", 'hashlib.blake2b(b"x")', "BLAKE2b"), ("blake2s", 'hashlib.blake2s(b"x")', "BLAKE2s"), ("shake128", 'hashlib.shake_128(b"x")', "SHAKE128"),
                     ("sha224", 'hashlib.sha224(b"x")', "SHA-224"), ("sha3_512", 'hashlib.sha3_512(b"x")', "SHA3-512")]:
    add("hashlib_" + alg, ["hashlib"], f"_ = {call}.digest(" + (")" if alg != "shake128" else "16)"), [(g, {})], call)
add("hmac_sha256", ["hmac", "hashlib"], 'hmac.new(b"k", b"m", hashlib.sha256).digest()', [("HMAC", {"hash": "SHA-256"}), ("SHA-256", {})], "hmac.new(b\"k\", b\"m\", hashlib.sha256)")
add("pbkdf2", ["hashlib"], 'hashlib.pbkdf2_hmac("sha256", b"pw", b"salt", 100000)', [("PBKDF2", {"hash": "SHA-256"}), ("SHA-256", {})], "hashlib.pbkdf2_hmac(\"sha256\"")
add("scrypt", ["hashlib"], 'hashlib.scrypt(b"pw", salt=b"salt", n=16384, r=8, p=1)', [("scrypt", {})], "hashlib.scrypt(")
add("ssl_default", ["ssl"], "ssl.create_default_context()", [("TLS", {})], "ssl.create_default_context()")
add("ssl_tls12_min", ["ssl"], "c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.minimum_version = ssl.TLSVersion.TLSv1_2", [("TLS-1.2", {})], "ssl.TLSVersion.TLSv1_2")
add("ssl_tls10", ["ssl"], "c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.minimum_version = ssl.TLSVersion.TLSv1", [("TLS-1.0", {})], "ssl.TLSVersion.TLSv1")
add("os_urandom", ["os"], "os.urandom(32)", [("OS-RNG", {})], "os.urandom(32)")
add("secrets", ["secrets"], "secrets.token_bytes(32)", [("OS-RNG", {})], "secrets.token_bytes(32)")
CR = ["cryptography"]
add("crypto_aesgcm", ["os"], "from cryptography.hazmat.primitives.ciphers.aead import AESGCM; AESGCM(AESGCM.generate_key(bit_length=256)).encrypt(os.urandom(12), b'm', None)", [("AES-256-GCM", {})], "AESGCM.generate_key(bit_length=256)", CR)
add("crypto_chacha", ["os"], "from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305; ChaCha20Poly1305(ChaCha20Poly1305.generate_key()).encrypt(os.urandom(12), b'm', None)", [("ChaCha20-Poly1305", {})], "ChaCha20Poly1305(", CR)
add("crypto_fernet", [], "from cryptography.fernet import Fernet; Fernet(Fernet.generate_key()).encrypt(b'm')", [("AES-128-CBC", {}), ("HMAC", {"hash": "SHA-256"}), ("SHA-256", {})], "Fernet(Fernet.generate_key())", CR)
add("crypto_rsa2048", [], "from cryptography.hazmat.primitives.asymmetric import rsa; rsa.generate_private_key(public_exponent=65537, key_size=2048)", [("RSA", {"key_bits": 2048})], "key_size=2048", CR)
add("crypto_rsa4096", [], "from cryptography.hazmat.primitives.asymmetric import rsa; rsa.generate_private_key(public_exponent=65537, key_size=4096)", [("RSA", {"key_bits": 4096})], "key_size=4096", CR)
add("crypto_rsa1024", [], "from cryptography.hazmat.primitives.asymmetric import rsa; rsa.generate_private_key(public_exponent=65537, key_size=1024)", [("RSA", {"key_bits": 1024})], "key_size=1024", CR)
add("crypto_ec_p256", [], "from cryptography.hazmat.primitives.asymmetric import ec; ec.generate_private_key(ec.SECP256R1())", [("ECDSA", {"curve": "secp256r1"}), ("secp256r1", {})], "ec.SECP256R1()", CR)
add("crypto_ec_p384", [], "from cryptography.hazmat.primitives.asymmetric import ec; ec.generate_private_key(ec.SECP384R1())", [("ECDSA", {"curve": "secp384r1"}), ("secp384r1", {})], "ec.SECP384R1()", CR)
add("crypto_ed25519", [], "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey; Ed25519PrivateKey.generate()", [("Ed25519", {})], "Ed25519PrivateKey.generate()", CR)
add("crypto_x25519", [], "from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey; X25519PrivateKey.generate()", [("X25519", {})], "X25519PrivateKey.generate()", CR)
add("crypto_pbkdf2", [], "from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC; from cryptography.hazmat.primitives import hashes; PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b'salt', iterations=100000).derive(b'pw')", [("PBKDF2", {"hash": "SHA-256"}), ("SHA-256", {})], "PBKDF2HMAC(algorithm=hashes.SHA256()", CR)
add("crypto_hkdf", [], "from cryptography.hazmat.primitives.kdf.hkdf import HKDF; from cryptography.hazmat.primitives import hashes; HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b'i').derive(b'k')", [("HKDF", {"hash": "SHA-256"}), ("SHA-256", {})], "HKDF(algorithm=hashes.SHA256()", CR)
add("crypto_scrypt", [], "from cryptography.hazmat.primitives.kdf.scrypt import Scrypt; Scrypt(salt=b'salt', length=32, n=2**14, r=8, p=1).derive(b'pw')", [("scrypt", {})], "Scrypt(salt=", CR)
add("crypto_3des_cbc", [], "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes; Cipher(algorithms.TripleDES(bytes(24)), modes.CBC(bytes(8)))", [("3DES", {"mode": "CBC"})], "algorithms.TripleDES(", CR)
add("crypto_aes_ecb", [], "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes; Cipher(algorithms.AES(bytes(16)), modes.ECB())", [("AES", {"mode": "ECB"})], "modes.ECB()", CR)
add("crypto_blowfish", [], "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes; Cipher(algorithms.Blowfish(bytes(16)), modes.CBC(bytes(8)))", [("Blowfish", {"mode": "CBC"})], "algorithms.Blowfish(", CR)
add("crypto_camellia", [], "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes; Cipher(algorithms.Camellia(bytes(32)), modes.CBC(bytes(16)))", [("Camellia-256", {"mode": "CBC"})], "algorithms.Camellia(", CR)
add("crypto_sm4", [], "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes; Cipher(algorithms.SM4(bytes(16)), modes.CBC(bytes(16)))", [("SM4", {"mode": "CBC"})], "algorithms.SM4(", CR)
add("pycrypto_aes_cbc", [], "from Crypto.Cipher import AES; AES.new(bytes(16), AES.MODE_CBC, bytes(16))", [("AES", {"mode": "CBC"})], "AES.new(bytes(16), AES.MODE_CBC", ["pycryptodome"])
add("pycrypto_aes_gcm", [], "from Crypto.Cipher import AES; AES.new(bytes(32), AES.MODE_GCM)", [("AES", {"mode": "GCM"})], "AES.new(bytes(32), AES.MODE_GCM", ["pycryptodome"])
add("pycrypto_des3", [], "from Crypto.Cipher import DES3; DES3.new(bytes(24), DES3.MODE_ECB)", [("3DES", {"mode": "ECB"})], "DES3.new(", ["pycryptodome"])
add("pycrypto_chacha20", [], "from Crypto.Cipher import ChaCha20; ChaCha20.new(key=bytes(32))", [("ChaCha20", {})], "ChaCha20.new(", ["pycryptodome"])
add("pycrypto_salsa20", [], "from Crypto.Cipher import Salsa20; Salsa20.new(key=bytes(32))", [("Salsa20", {})], "Salsa20.new(", ["pycryptodome"])
add("pycrypto_blowfish", [], "from Crypto.Cipher import Blowfish; Blowfish.new(bytes(16), Blowfish.MODE_ECB)", [("Blowfish", {"mode": "ECB"})], "Blowfish.new(", ["pycryptodome"])
add("pycrypto_cast", [], "from Crypto.Cipher import CAST; CAST.new(bytes(16), CAST.MODE_ECB)", [("CAST5", {"mode": "ECB"})], "CAST.new(", ["pycryptodome"])
add("pycrypto_arc4", [], "from Crypto.Cipher import ARC4; ARC4.new(bytes(16))", [("RC4", {})], "ARC4.new(", ["pycryptodome"])
add("pycrypto_arc2", [], "from Crypto.Cipher import ARC2; ARC2.new(bytes(16), ARC2.MODE_ECB)", [("RC2", {"mode": "ECB"})], "ARC2.new(", ["pycryptodome"])
add("pycrypto_sha256", [], "from Crypto.Hash import SHA256; SHA256.new(b'x').digest()", [("SHA-256", {})], "SHA256.new(", ["pycryptodome"])
add("pycrypto_ripemd", [], "from Crypto.Hash import RIPEMD160; RIPEMD160.new(b'x').digest()", [("RIPEMD-160", {})], "RIPEMD160.new(", ["pycryptodome"])
add("pycrypto_md4", [], "from Crypto.Hash import MD4; MD4.new(b'x').digest()", [("MD4", {})], "MD4.new(", ["pycryptodome"])
add("pycrypto_keccak", [], "from Crypto.Hash import keccak; keccak.new(digest_bits=256, data=b'x').digest()", [("Keccak-256", {})], "keccak.new(digest_bits=256", ["pycryptodome"])
add("pycrypto_rsa2048", [], "from Crypto.PublicKey import RSA; RSA.generate(2048)", [("RSA", {"key_bits": 2048})], "RSA.generate(2048)", ["pycryptodome"])
add("pycrypto_ecc_p256", [], "from Crypto.PublicKey import ECC; ECC.generate(curve='P-256')", [("ECDSA", {"curve": "secp256r1"}), ("secp256r1", {})], "ECC.generate(curve='P-256')", ["pycryptodome"])
add("pycrypto_ed25519", [], "from Crypto.PublicKey import ECC; ECC.generate(curve='Ed25519')", [("Ed25519", {})], "curve='Ed25519'", ["pycryptodome"])
add("pycrypto_scrypt", [], "from Crypto.Protocol.KDF import scrypt; scrypt('pw', 'salt', 32, N=2**14, r=8, p=1)", [("scrypt", {})], "scrypt('pw'", ["pycryptodome"])
add("pycrypto_bcrypt", [], "from Crypto.Protocol.KDF import bcrypt; bcrypt(b'pw', 10)", [("bcrypt", {})], "bcrypt(b'pw', 10)", ["pycryptodome"])
add("pycrypto_hkdf", [], "from Crypto.Protocol.KDF import HKDF; from Crypto.Hash import SHA256; HKDF(b'k', 32, b'salt', SHA256)", [("HKDF", {"hash": "SHA-256"}), ("SHA-256", {})], "HKDF(b'k', 32, b'salt', SHA256)", ["pycryptodome"])


def mksource(keys):
    imps = sorted({i for k in keys for i in SN[k]["imports"]})
    lines = ["# generated by generators/python/gen_python.py"] + [f"import {i}" for i in imps] + ["", "def main():"]
    for k in keys:
        lines.append(f"    {SN[k]['code']}")
    lines += ["", 'if __name__ == "__main__":', "    main()", ""]
    return "\n".join(lines)


def line_of(src, needle):
    for i, l in enumerate(src.splitlines(), 1):
        if needle in l:
            return i
    return 1


keys = sorted(SN)
sizes = [1, 2, 1, 3]
progs, i = [], 0
while i < len(keys):
    n = sizes[len(progs) % 4]
    progs.append(keys[i:i + n])
    i += n
cnt = 0
for pi, ks in enumerate(progs):
    name = f"y{pi:02d}_" + "+".join(ks)[:50]
    src = mksource(ks)
    d = W / name
    d.mkdir()
    (d / "app.py").write_text(src)
    findings, seen = [], set()
    for k in ks:
        for alg, params in SN[k]["gt"]:
            key = (alg, json.dumps(params, sort_keys=True))
            if key not in seen:
                seen.add(key)
                findings.append(F(alg, "called", f"app.py:{line_of(src, SN[k]['call'])}: {SN[k]['call']}", "python-api", **params))
    libs = sorted({l for k in ks for l in SN[k]["libs"]})
    libd = [{"name": l, "version": {"cryptography": "43.0.3", "pycryptodome": "3.21.0"}[l]} for l in libs]
    common = dict(group=f"py/{name}", findings=findings, libraries=libd, licences=["generated"] + [f"{l} (Apache-2.0/BSD)" for l in libs])
    em.emit(f"python/script/{name}.py", d / "app.py", type="python", categories=["python-api"], recipe="generators/python/gen_python.py", derivation="Script generated from snippet templates; each finding is the call at the evidence line.",
            tags=["source-script"], reproducible=True, **common)
    pyc = d / "app.cpython.pyc"
    py_compile.compile(str(d / "app.py"), cfile=str(pyc), doraise=True)   # host python (3.12 in WSL)
    run([PY, "-c", f"import py_compile; py_compile.compile('{d}/app.py', cfile='{pyc}', doraise=True, invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)"])
    em.emit(f"python/pyc/{name}.pyc", pyc, type="python", categories=["python-api"], recipe=f"generators/python/gen_python.py (py_compile, {PYV}, unchecked-hash pyc)", derivation=f"Bytecode compiled from the script ({PYV}); same expectations.",
            tags=["pyc"], reproducible=True, **common)
    if pi % 4 == 0:
        env = {**os.environ, "SOURCE_DATE_EPOCH": "1700000000"}
        r = subprocess.run(f"{VENV}/bin/pyinstaller --onefile --distpath {d}/dist --workpath {d}/work --specpath {d} --name app_pyi --log-level ERROR {d}/app.py", shell=True, cwd=d, capture_output=True, text=True, env=env)
        exe = d / "dist" / "app_pyi"
        if exe.exists():
            em.emit(f"python/pyinstaller/{name}", exe, type="python", categories=["python-api", "native-constants"], recipe="generators/python/gen_python.py (pyinstaller --onefile 6.11.1)",
                    derivation="PyInstaller one-file executable (CPython + bundled libcrypto of the build host python/venv) around the same script; expectations are the script's calls. The bundled interpreter and OpenSSL make extra algorithms present (not scored).",
                    tags=["pyinstaller", "packed-bundle", "static-link"], also_present=["AES", "SHA-2", "SHA-1", "MD5", "SHA-3", "BLAKE2", "RSA", "ECDSA", "HMAC", "TLS"], reproducible=False, repro_note="PyInstaller embeds build-host files", **common)
            cnt += 1
        else:
            print("pyinstaller failed", name, (r.stdout + r.stderr)[-300:])
    if pi % 4 == 2 and not libs:
        r = subprocess.run(f"{VENV}/bin/python -m nuitka --onefile --assume-yes-for-downloads --quiet --output-dir={d}/nuitka --output-filename=app_nuitka {d}/app.py", shell=True, cwd=d, capture_output=True, text=True, timeout=900)
        exe = d / "nuitka" / "app_nuitka"
        if exe.exists():
            em.emit(f"python/nuitka/{name}", exe, type="python", categories=["python-api", "native-constants"], recipe="generators/python/gen_python.py (nuitka --onefile 2.5.1)",
                    derivation="Nuitka-compiled executable of the same script (hard case: Python compiled to C).", tags=["nuitka", "compiled-python"], also_present=["AES", "SHA-2", "SHA-1", "MD5", "RSA", "TLS", "HMAC"], reproducible=False, **common)
            cnt += 1
        else:
            print("nuitka failed", name, (r.stdout + r.stderr)[-300:])
# negative: hello world script and pyc
d = W / "hello"
d.mkdir()
(d / "hello.py").write_text('print("hello, world")\n')
em.emit("negatives/python/hello_world.py", d / "hello.py", type="negative", group="neg/py_hello", categories=["python-api"], findings=[], negative=True, derivation="Python hello world.", recipe="generators/python/gen_python.py", must_not_report=["AES", "SHA-256"], tags=["decoy", "no-crypto"], licences=["generated"])
py_compile.compile(str(d / "hello.py"), cfile=str(d / "hello.pyc"), doraise=True)
em.emit("negatives/python/hello_world.pyc", d / "hello.pyc", type="negative", group="neg/py_hello", categories=["python-api"], findings=[], negative=True, derivation="Python hello world bytecode.", recipe="generators/python/gen_python.py", must_not_report=["AES", "SHA-256"], tags=["decoy", "no-crypto", "pyc"], licences=["generated"])
em.flush()
print("emitted", len(em.ids), "python inputs")
