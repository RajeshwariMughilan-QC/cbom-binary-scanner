#!/usr/bin/env python3
"""JavaScript / TypeScript inputs (GAPS.md step 1).

Libraries (pinned): Node `node:crypto` + `node:tls` and WebCrypto (Node 24.11.1, OpenSSL 3.5: ML-KEM / ML-DSA),
crypto-js, node-forge, jose, jsonwebtoken, bcryptjs, bcrypt, argon2, @noble/post-quantum.

Layer 1: apps composed from snippet tables (each snippet = the code that really calls the primitive + the findings
that call implies); every app is emitted as CommonJS `.js`; every 3rd also as TypeScript `.ts` and its `tsc` output;
every 4th also as ES-module `.mjs`.  Every generated program is RUN in the Node container before it is emitted, so
an answer key never describes code that does not work.
Layer 2: one reference app (AES-256-GCM, RSA-2048 OAEP, ECDSA P-256, SHA-256, MD5, ML-KEM-768) rebuilt once per
hiding technique: T1 plain, T2 wrappers, T3 names in config.json (asar), T4 computed module/method names, T5 base64
names, T6 javascript-obfuscator, T8 esbuild bundle / asar / Node SEA / bun --compile / deno compile, T9 tsc output,
T12 obfuscated + bundled + SEA.  Library bundles (crypto-js, node-forge) carry the library's code: its other
algorithms are `also_present` (documented contents, not scored).
Layer 6: hello world (.js, .ts), algorithm names only in comments/strings, non-crypto look-alikes (CRC32, base64,
XOR, Math.random).

Runs on Windows with Docker Desktop (images: node:24.11.1-bookworm, oven/bun, denoland/deno).
"""
import base64
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter, F  # noqa: E402
from script_common import present  # noqa: E402

ROOT = HERE.parent.parent
W = Path(os.environ.get("BJSGEN", ROOT / "build" / "js_work"))
NODE_IMG = "node:24.11.1-bookworm"
BUN_IMG = "oven/bun:latest"
DENO_IMG = "denoland/deno:latest"
PKG = {"crypto-js": "4.2.0", "node-forge": "1.3.1", "jose": "5.9.6", "jsonwebtoken": "9.0.2", "bcryptjs": "2.4.3",
       "bcrypt": "5.1.1", "argon2": "0.41.1", "@noble/post-quantum": "0.2.1"}
TOOLS = {"typescript": "5.6.3", "javascript-obfuscator": "4.1.1", "esbuild": "0.24.0", "@electron/asar": "3.2.17", "postject": "1.0.0-alpha.6", "@types/node": "22.9.0"}
LICENCE = {"crypto-js": "MIT", "node-forge": "BSD-3-Clause OR GPL-2.0", "jose": "MIT", "jsonwebtoken": "MIT", "bcryptjs": "MIT",
           "bcrypt": "MIT", "argon2": "MIT", "@noble/post-quantum": "MIT"}
CAT = ["javascript-api"]
# everything a bundled runtime (node / bun / deno: OpenSSL or BoringSSL inside) makes present; not scored
RUNTIME_PRESENT = ["AES", "SHA-2", "SHA-1", "MD5", "MD4", "SHA-3", "BLAKE2", "RSA", "DSA", "DH", "ECDSA", "ECDH", "EdDSA", "XDH", "HMAC", "CMAC",
                   "GMAC", "KMAC", "HKDF", "PBKDF2", "KBKDF", "scrypt", "Argon2", "ChaCha", "Poly1305", "DES", "3DES", "RC4", "RC2", "Camellia",
                   "ARIA", "SM3", "SM4", "SEED", "IDEA", "Blowfish", "CAST5", "RIPEMD", "Whirlpool", "SipHash", "ML-KEM", "ML-DSA", "SLH-DSA",
                   "EC-curve", "RNG", "DRBG", "TLS", "Protocol"]
LIB_PRESENT = {"crypto-js": ["AES", "DES", "3DES", "RC4", "Rabbit", "MD5", "SHA-1", "SHA-2", "SHA-3", "RIPEMD", "HMAC", "PBKDF2"],
               "node-forge": ["AES", "DES", "3DES", "RC2", "RSA", "EdDSA", "MD5", "SHA-1", "SHA-2", "HMAC", "PBKDF2", "TLS", "Protocol", "RNG"]}

REQ = {"node": "const crypto = require('node:crypto');", "tls": "const tls = require('node:tls');",
       "web": "const { subtle } = globalThis.crypto;", "crypto-js": "const CryptoJS = require('crypto-js');",
       "node-forge": "const forge = require('node-forge');", "jose": "const jose = require('jose');",
       "jsonwebtoken": "const jwt = require('jsonwebtoken');", "bcryptjs": "const bcryptjs = require('bcryptjs');",
       "bcrypt": "const bcrypt = require('bcrypt');", "argon2": "const argon2 = require('argon2');",
       "@noble/post-quantum": "const { ml_kem768 } = require('@noble/post-quantum/ml-kem'); const { ml_dsa65 } = require('@noble/post-quantum/ml-dsa');"}
ESM = {"node": "import crypto from 'node:crypto';", "tls": "import tls from 'node:tls';", "web": REQ["web"],
       "crypto-js": "import CryptoJS from 'crypto-js';", "node-forge": "import forge from 'node-forge';", "jose": "import * as jose from 'jose';",
       "jsonwebtoken": "import jwt from 'jsonwebtoken';", "bcryptjs": "import bcryptjs from 'bcryptjs';", "bcrypt": "import bcrypt from 'bcrypt';",
       "argon2": "import argon2 from 'argon2';",
       "@noble/post-quantum": "import { ml_kem768 } from '@noble/post-quantum/ml-kem'; import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';"}

SN = {}


def add(key, libs, code, gt, needle):
    """libs: import keys used by `code`; gt: [(algorithm, params)]; needle: text on the line that is the evidence"""
    SN[key] = dict(libs=libs, code=code, gt=gt, needle=needle)


Z16, Z24, Z32, Z12, Z8 = "Buffer.alloc(16)", "Buffer.alloc(24)", "Buffer.alloc(32)", "Buffer.alloc(12)", "Buffer.alloc(8)"
S256 = ("SHA-256", {})
# ---- node:crypto
add("n_aes128cbc", ["node"], f"crypto.createCipheriv('aes-128-cbc', {Z16}, {Z16}).update('m');", [("AES-128-CBC", {})], "'aes-128-cbc'")
add("n_aes256gcm", ["node"], f"crypto.createCipheriv('aes-256-gcm', {Z32}, {Z12}).update('m');", [("AES-256-GCM", {})], "'aes-256-gcm'")
add("n_chacha", ["node"], f"crypto.createCipheriv('chacha20-poly1305', {Z32}, {Z12}, {{ authTagLength: 16 }}).update('m');", [("ChaCha20-Poly1305", {})], "'chacha20-poly1305'")
add("n_3des", ["node"], f"crypto.createCipheriv('des-ede3-cbc', {Z24}, {Z8}).update('m');", [("3DES", {"mode": "CBC"})], "'des-ede3-cbc'")
add("n_rc4", ["node"], f"crypto.createCipheriv('rc4', {Z16}, null).update('m');", [("RC4", {})], "'rc4'")
add("n_rsa_oaep", ["node"], "const { publicKey: oaepPub } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }); "
    "crypto.publicEncrypt({ key: oaepPub, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from('m'));",
    [("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"})], "modulusLength: 2048")
add("n_rsa1024_sign", ["node"], "const { privateKey: rsa1024 } = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }); crypto.sign('sha256', Buffer.from('m'), rsa1024);",
    [("RSA", {"key_bits": 1024, "padding": "PKCS1"}), S256], "modulusLength: 1024")
add("n_ecdsa_p256", ["node"], "const { privateKey: ecKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }); crypto.sign('sha256', Buffer.from('m'), ecKey);",
    [("ECDSA", {"curve": "secp256r1"}), S256], "namedCurve: 'P-256'")
add("n_ed25519", ["node"], "const { privateKey: edKey } = crypto.generateKeyPairSync('ed25519'); crypto.sign(null, Buffer.from('m'), edKey);", [("Ed25519", {})], "'ed25519'")
add("n_x25519", ["node"], "const xa = crypto.generateKeyPairSync('x25519'); const xb = crypto.generateKeyPairSync('x25519'); "
    "crypto.diffieHellman({ privateKey: xa.privateKey, publicKey: xb.publicKey });", [("X25519", {})], "'x25519'")
add("n_dh", ["node"], "const dh = crypto.getDiffieHellman('modp14'); dh.generateKeys();", [("DH", {"group": "modp2048"})], "'modp14'")
add("n_ecdh", ["node"], "crypto.createECDH('secp384r1').generateKeys();", [("ECDH", {"curve": "secp384r1"})], "'secp384r1'")
for h, g in [("md5", "MD5"), ("sha1", "SHA-1"), ("sha256", "SHA-256"), ("sha512", "SHA-512"), ("sha3-256", "SHA3-256"), ("ripemd160", "RIPEMD-160")]:
    add("n_hash_" + h.replace("-", ""), ["node"], f"crypto.createHash('{h}').update('m').digest();", [(g, {})], f"createHash('{h}')")
add("n_hmac", ["node"], "crypto.createHmac('sha256', 'key').update('m').digest();", [("HMAC", {"hash": "SHA-256"}), S256], "createHmac('sha256'")
add("n_pbkdf2", ["node"], "crypto.pbkdf2Sync('pw', 'salt', 100000, 32, 'sha256');", [("PBKDF2", {"hash": "SHA-256"}), S256], "pbkdf2Sync(")
add("n_scrypt", ["node"], "crypto.scryptSync('pw', 'salt', 32, { N: 16384 });", [("scrypt", {})], "scryptSync(")
add("n_hkdf", ["node"], "crypto.hkdfSync('sha256', 'key', 'salt', 'info', 32);", [("HKDF", {"hash": "SHA-256"}), S256], "hkdfSync('sha256'")
add("n_mlkem", ["node"], "const { publicKey: kemPub } = crypto.generateKeyPairSync('ml-kem-768'); crypto.encapsulate(kemPub);", [("ML-KEM-768", {})], "'ml-kem-768'")
add("n_mldsa", ["node"], "const { privateKey: dsaKey } = crypto.generateKeyPairSync('ml-dsa-65'); crypto.sign(null, Buffer.from('m'), dsaKey);", [("ML-DSA-65", {})], "'ml-dsa-65'")
add("n_random", ["node"], "crypto.randomBytes(32);", [("OS-RNG", {})], "randomBytes(32)")
add("n_tls12", ["tls"], "tls.createSecureContext({ minVersion: 'TLSv1.2' });", [("TLS-1.2", {})], "minVersion: 'TLSv1.2'")
add("n_tls13", ["tls"], "tls.createSecureContext({ minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' });", [("TLS-1.3", {})], "minVersion: 'TLSv1.3'")
# ---- WebCrypto
add("w_aesgcm", ["web"], "await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);", [("AES-256-GCM", {})], "name: 'AES-GCM', length: 256")
add("w_aescbc", ["web"], "await subtle.generateKey({ name: 'AES-CBC', length: 128 }, true, ['encrypt']);", [("AES-128-CBC", {})], "name: 'AES-CBC', length: 128")
add("w_rsaoaep", ["web"], "await subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt', 'decrypt']);",
    [("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"})], "name: 'RSA-OAEP'")
add("w_ecdsa", ["web"], "await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);", [("ECDSA", {"curve": "secp256r1"})], "name: 'ECDSA', namedCurve: 'P-256'")
add("w_ecdh", ["web"], "await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);", [("ECDH", {"curve": "secp384r1"})], "name: 'ECDH', namedCurve: 'P-384'")
add("w_ed25519", ["web"], "await subtle.generateKey({ name: 'Ed25519' }, true, ['sign']);", [("Ed25519", {})], "name: 'Ed25519'")
add("w_x25519", ["web"], "await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);", [("X25519", {})], "name: 'X25519'")
add("w_hmac", ["web"], "await subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, true, ['sign']);", [("HMAC", {"hash": "SHA-256"}), S256], "name: 'HMAC', hash: 'SHA-256'")
add("w_pbkdf2", ["web"], "const pbk = await subtle.importKey('raw', new Uint8Array(8), 'PBKDF2', false, ['deriveBits']); "
    "await subtle.deriveBits({ name: 'PBKDF2', salt: new Uint8Array(16), iterations: 100000, hash: 'SHA-256' }, pbk, 256);",
    [("PBKDF2", {"hash": "SHA-256"}), S256], "name: 'PBKDF2', salt")
add("w_sha1", ["web"], "await subtle.digest('SHA-1', new Uint8Array(4));", [("SHA-1", {})], "digest('SHA-1'")
add("w_sha256", ["web"], "await subtle.digest('SHA-256', new Uint8Array(4));", [("SHA-256", {})], "digest('SHA-256'")
# ---- crypto-js
K16, K24, K32 = "CryptoJS.enc.Hex.parse('00'.repeat(16))", "CryptoJS.enc.Hex.parse('00'.repeat(24))", "CryptoJS.enc.Hex.parse('00'.repeat(32))"
add("cj_aes128cbc", ["crypto-js"], f"CryptoJS.AES.encrypt('m', {K16}, {{ iv: {K16}, mode: CryptoJS.mode.CBC }});", [("AES-128-CBC", {})], "CryptoJS.AES.encrypt('m', CryptoJS.enc.Hex.parse('00'.repeat(16))")
add("cj_aes256ecb", ["crypto-js"], f"CryptoJS.AES.encrypt('m', {K32}, {{ mode: CryptoJS.mode.ECB }});", [("AES-256-ECB", {})], "mode: CryptoJS.mode.ECB")
add("cj_3des", ["crypto-js"], f"CryptoJS.TripleDES.encrypt('m', {K24}, {{ iv: CryptoJS.enc.Hex.parse('00'.repeat(8)), mode: CryptoJS.mode.CBC }});", [("3DES", {"mode": "CBC"})], "CryptoJS.TripleDES.encrypt(")
add("cj_rc4", ["crypto-js"], f"CryptoJS.RC4.encrypt('m', {K16});", [("RC4", {})], "CryptoJS.RC4.encrypt(")
add("cj_rabbit", ["crypto-js"], f"CryptoJS.Rabbit.encrypt('m', {K16}, {{ iv: CryptoJS.enc.Hex.parse('00'.repeat(8)) }});", [("Rabbit", {})], "CryptoJS.Rabbit.encrypt(")
for fn, g in [("MD5", "MD5"), ("SHA1", "SHA-1"), ("SHA256", "SHA-256"), ("SHA512", "SHA-512"), ("RIPEMD160", "RIPEMD-160")]:
    add("cj_" + fn.lower(), ["crypto-js"], f"CryptoJS.{fn}('m').toString();", [(g, {})], f"CryptoJS.{fn}(")
add("cj_sha3", ["crypto-js"], "CryptoJS.SHA3('m').toString();", [("Keccak-512", {})], "CryptoJS.SHA3(")   # crypto-js SHA3 = original Keccak, 512-bit default
add("cj_hmac", ["crypto-js"], "CryptoJS.HmacSHA256('m', 'key').toString();", [("HMAC", {"hash": "SHA-256"}), S256], "CryptoJS.HmacSHA256(")
add("cj_pbkdf2", ["crypto-js"], "CryptoJS.PBKDF2('pw', 'salt', { keySize: 8, iterations: 1000, hasher: CryptoJS.algo.SHA256 }).toString();",
    [("PBKDF2", {"hash": "SHA-256"}), S256], "CryptoJS.PBKDF2(")
# ---- node-forge
FK16, FK24, FK32 = "'0123456789abcdef'", "'0123456789abcdef01234567'", "'0123456789abcdef0123456789abcdef'"
add("f_aescbc", ["node-forge"], f"const fc = forge.cipher.createCipher('AES-CBC', {FK16}); fc.start({{ iv: {FK16} }}); fc.update(forge.util.createBuffer('m')); fc.finish();",
    [("AES-128-CBC", {})], "createCipher('AES-CBC'")
add("f_aesgcm", ["node-forge"], f"const fg = forge.cipher.createCipher('AES-GCM', {FK32}); fg.start({{ iv: '0123456789ab' }}); fg.update(forge.util.createBuffer('m')); fg.finish();",
    [("AES-256-GCM", {})], "createCipher('AES-GCM'")
add("f_3des", ["node-forge"], f"const f3 = forge.cipher.createCipher('3DES-CBC', {FK24}); f3.start({{ iv: '01234567' }}); f3.update(forge.util.createBuffer('m')); f3.finish();",
    [("3DES", {"mode": "CBC"})], "createCipher('3DES-CBC'")
add("f_rsa_oaep", ["node-forge"], "const fk = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 }); fk.publicKey.encrypt('m', 'RSA-OAEP', { md: forge.md.sha256.create() });",
    [("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"})], "generateKeyPair({ bits: 2048")
add("f_rsa_sign", ["node-forge"], "const fs1 = forge.pki.rsa.generateKeyPair({ bits: 1024, e: 0x10001 }); const fmd = forge.md.sha256.create(); fmd.update('m'); fs1.privateKey.sign(fmd);",
    [("RSA", {"key_bits": 1024, "padding": "PKCS1"}), S256], "generateKeyPair({ bits: 1024")
add("f_ed25519", ["node-forge"], "forge.pki.ed25519.generateKeyPair();", [("Ed25519", {})], "ed25519.generateKeyPair()")
for fn, g in [("md5", "MD5"), ("sha1", "SHA-1"), ("sha256", "SHA-256"), ("sha512", "SHA-512")]:
    add("f_" + fn, ["node-forge"], f"forge.md.{fn}.create().update('m').digest().toHex();", [(g, {})], f"forge.md.{fn}.create()")
add("f_hmac", ["node-forge"], "const fh = forge.hmac.create(); fh.start('sha256', 'key'); fh.update('m'); fh.digest();", [("HMAC", {"hash": "SHA-256"}), S256], "fh.start('sha256'")
add("f_pbkdf2", ["node-forge"], "forge.pkcs5.pbkdf2('pw', 'salt', 1000, 32, 'sha256');", [("PBKDF2", {"hash": "SHA-256"}), S256], "forge.pkcs5.pbkdf2(")
add("f_rc2", ["node-forge"], f"const fr = forge.rc2.createEncryptionCipher({FK16}); fr.start('01234567'); fr.update(forge.util.createBuffer('m')); fr.finish();",
    [("RC2", {})], "rc2.createEncryptionCipher(")
# ---- jose
add("j_es256", ["jose"], "await jose.generateKeyPair('ES256');", [("ECDSA", {"curve": "secp256r1"}), S256], "generateKeyPair('ES256')")
add("j_eddsa", ["jose"], "await jose.generateKeyPair('EdDSA');", [("Ed25519", {})], "generateKeyPair('EdDSA')")
add("j_rs256", ["jose"], "await jose.generateKeyPair('RS256');", [("RSA", {"key_bits": 2048, "padding": "PKCS1"}), S256], "generateKeyPair('RS256')")
add("j_rsaoaep", ["jose"], "await jose.generateKeyPair('RSA-OAEP-256');", [("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"})], "generateKeyPair('RSA-OAEP-256')")
add("j_hs256", ["jose"], "await new jose.SignJWT({ a: 1 }).setProtectedHeader({ alg: 'HS256' }).sign(new Uint8Array(32));", [("HMAC", {"hash": "SHA-256"}), S256], "alg: 'HS256'")
add("j_a256gcm", ["jose"], "await new jose.CompactEncrypt(new Uint8Array(4)).setProtectedHeader({ alg: 'dir', enc: 'A256GCM' }).encrypt(new Uint8Array(32));",
    [("AES-256-GCM", {})], "enc: 'A256GCM'")
# ---- jsonwebtoken
add("jw_hs256", ["jsonwebtoken"], "jwt.sign({ a: 1 }, 'secret', { algorithm: 'HS256' });", [("HMAC", {"hash": "SHA-256"}), S256], "algorithm: 'HS256'")
add("jw_hs512", ["jsonwebtoken"], "jwt.sign({ a: 1 }, 'secret', { algorithm: 'HS512' });", [("HMAC", {"hash": "SHA-512"}), ("SHA-512", {})], "algorithm: 'HS512'")
add("jw_rs256", ["jsonwebtoken", "node"], "const jwk = crypto.generateKeyPairSync('rsa', { modulusLength: 2048, privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } }); "
    "jwt.sign({ a: 1 }, jwk.privateKey, { algorithm: 'RS256' });", [("RSA", {"key_bits": 2048, "padding": "PKCS1"}), S256], "algorithm: 'RS256'")
# ---- password hashing
add("bj_hash", ["bcryptjs"], "bcryptjs.hashSync('pw', 10);", [("bcrypt", {})], "bcryptjs.hashSync(")
add("b_hash", ["bcrypt"], "await bcrypt.hash('pw', 10);", [("bcrypt", {})], "bcrypt.hash(")
add("a_argon2id", ["argon2"], "await argon2.hash('pw', { type: argon2.argon2id });", [("Argon2id", {})], "type: argon2.argon2id")
add("a_argon2i", ["argon2"], "await argon2.hash('pw', { type: argon2.argon2i });", [("Argon2i", {})], "type: argon2.argon2i")
# ---- @noble/post-quantum
add("np_mlkem", ["@noble/post-quantum"], "const nk = ml_kem768.keygen(); ml_kem768.encapsulate(nk.publicKey);", [("ML-KEM-768", {})], "ml_kem768.keygen()")
add("np_mldsa", ["@noble/post-quantum"], "const nd = ml_dsa65.keygen(); ml_dsa65.sign(nd.secretKey, new Uint8Array(4));", [("ML-DSA-65", {})], "ml_dsa65.keygen()")

NPM_OF = {"crypto-js": "crypto-js", "node-forge": "node-forge", "jose": "jose", "jsonwebtoken": "jsonwebtoken", "bcryptjs": "bcryptjs",
          "bcrypt": "bcrypt", "argon2": "argon2", "@noble/post-quantum": "@noble/post-quantum"}


def imports(keys, style):
    table = {"cjs": REQ, "esm": ESM}.get(style, REQ)
    libs = []
    for k in keys:
        for lib in SN[k]["libs"]:
            if lib not in libs:
                libs.append(lib)
    out = []
    for lib in sorted(libs):
        line = table[lib]
        if style == "ts" and line.startswith("const ") and "{" not in line.split("=")[0]:
            line = "import " + line[len("const "):].replace("= require(", "= require(")   # `import X = require('m');`
        out.append(line)
    return out


def mksource(keys, style="cjs", body=None):
    """style: cjs | esm | ts.  body: explicit lines instead of the snippets of `keys`."""
    lines = ["// generated by generators/js/gen_js.py (crypto-bench); every call below is expected in the answer key"]
    lines += imports(keys, style)
    lines += ["", "async function main()" + (": Promise<void>" if style == "ts" else "") + " {"]
    if style == "ts":
        lines.append("  const label: string = 'crypto-bench';")
    for k in keys if body is None else []:
        lines.append("  " + SN[k]["code"])
    for b in body or []:
        lines.append("  " + b)
    lines += ["}", "", "main().then(() => console.log('ok')).catch((e) => { console.error(e); process.exit(1); });", ""]
    return "\n".join(lines)


def line_of(src, needle):
    """line of the evidence text; esbuild / tsc may turn ' into "."""
    for cand in (needle, needle.replace("'", '"')):
        for i, l in enumerate(src.splitlines(), 1):
            if cand in l:
                return i
    raise ValueError(f"evidence {needle!r} not in source")


def findings_for(keys, src, fname):
    out, seen = [], set()
    for k in keys:
        for alg, params in SN[k]["gt"]:
            key = (alg, json.dumps(params, sort_keys=True))
            if key not in seen:
                seen.add(key)
                out.append(F(alg, "called", f"{fname}:{line_of(src, SN[k]['needle'])}: {SN[k]['needle']}", "javascript-api", **params))
    return out


def docker(cmd, img=NODE_IMG, timeout=1800, check=True):
    """run `cmd` (sh) in a container with W mounted at /w"""
    argv = ["docker", "run", "--rm", "-v", f"{W}:/w", "-w", "/w", "-e", "NODE_OPTIONS=--openssl-legacy-provider", img, "sh", "-c", cmd]
    r = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"docker {img} failed ({r.returncode}): {cmd}\n{r.stdout[-2000:]}\n{r.stderr[-3000:]}")
    return r


def main():
    shutil.rmtree(W, ignore_errors=True)
    (W / "apps").mkdir(parents=True)
    (W / "package.json").write_text(json.dumps({"name": "crypto-bench-js", "private": True, "version": "1.0.0",
                                                "dependencies": PKG, "devDependencies": TOOLS}, indent=1))
    print("npm install ...", flush=True)
    docker("npm install --no-audit --no-fund --loglevel=error && node --version > node_version.txt && npm ls --depth=0 > npm_ls.txt", timeout=3600)
    node_v = (W / "node_version.txt").read_text().strip()
    em = Emitter("javascript")

    # ---------------------------------------------------------------- layer 1: apps
    keys = sorted(SN)
    sizes = [1, 2, 1, 3]
    progs, i = [], 0
    while i < len(keys):
        n = sizes[len(progs) % 4]
        progs.append(keys[i:i + n])
        i += n
    plan = []
    for pi, ks in enumerate(progs):
        name = f"js{pi:02d}_" + "+".join(ks)[:60]
        d = W / "apps" / name
        d.mkdir()
        variants = [("cjs", "app.js")]
        if pi % 3 == 0:
            variants.append(("ts", "app.ts"))
        if pi % 4 == 1:
            variants.append(("esm", "app.mjs"))
        for style, fname in variants:
            (d / fname).write_text(mksource(ks, style), encoding="utf-8", newline="\n")
        plan.append((pi, name, ks, variants))
    print(f"{len(plan)} apps; compiling TypeScript and running every program ...", flush=True)
    docker("npx tsc --outDir tsc_out --module commonjs --target es2022 --skipLibCheck --types node apps/*/app.ts > tsc.log 2>&1; true")
    run_all = "fail=0; for f in apps/*/app.js apps/*/app.mjs tsc_out/*/app.js; do [ -f \"$f\" ] || continue; " \
              "out=$(timeout 300 node \"$f\" 2>&1) || { echo \"FAIL $f: $out\" | tail -c 600; fail=1; }; done; exit $fail"
    r = docker(run_all, check=False, timeout=7200)
    if r.returncode:
        raise RuntimeError("generated programs failed to run:\n" + r.stdout[-6000:] + r.stderr[-2000:])

    for pi, name, ks, variants in plan:
        d = W / "apps" / name
        libs = sorted({NPM_OF[l] for k in ks for l in SN[k]["libs"] if l in NPM_OF})
        libd = [{"name": l, "version": PKG[l]} for l in libs]
        lic = ["generated"] + [f"{l} ({LICENCE[l]})" for l in libs]
        common = dict(group=f"js/{name}", categories=CAT, libraries=libd, licences=lic)
        for style, fname in variants:
            src = (d / fname).read_text(encoding="utf-8")
            ext = fname.split(".")[-1]
            em.emit(f"javascript/{ {'cjs': 'src', 'esm': 'esm', 'ts': 'ts'}[style]}/{name}.{ext}", d / fname, type="javascript",
                    findings=findings_for(ks, src, fname), recipe=f"generators/js/gen_js.py ({style}, run with {node_v})",
                    derivation="Program generated from snippet templates and executed in Node before emission; each finding is the call at the evidence line.",
                    tags=["source-script", {"cjs": "commonjs", "esm": "es-module", "ts": "typescript"}[style]], **common)
            if style == "ts":
                out = W / "tsc_out" / name / "app.js"
                csrc = out.read_text(encoding="utf-8")
                em.emit(f"javascript/tsc/{name}.js", out, type="javascript", findings=findings_for(ks, csrc, "app.js"),
                        recipe=f"generators/js/gen_js.py (tsc {TOOLS['typescript']} --module commonjs)",
                        derivation="JavaScript compiled by tsc from the TypeScript source; same calls, evidence lines of the compiled file.",
                        tags=["compiled-from-typescript"], **common)

    # library bundles: the library's code is inside (its documented algorithms are present, not scored)
    for lib in ("crypto-js", "node-forge"):
        pi, name, ks, _ = next(p for p in plan if any(lib in SN[k]["libs"] for k in p[2]))
        docker(f"npx esbuild apps/{name}/app.js --bundle --platform=node --outfile=bundles/{name}.bundle.js --log-level=error")
        out = W / "bundles" / f"{name}.bundle.js"
        em.emit(f"javascript/bundle/{name}.bundle.js", out, type="javascript", group=f"js/{name}", categories=CAT,
                findings=findings_for(ks, out.read_text(encoding="utf-8"), f"{name}.bundle.js"),
                libraries=[{"name": lib, "version": PKG[lib]}], licences=["generated", f"{lib} ({LICENCE[lib]})"],
                recipe=f"generators/js/gen_js.py (esbuild {TOOLS['esbuild']} --bundle --platform=node)",
                derivation=f"esbuild bundle of the app with {lib} {PKG[lib]} inlined; the app's calls are expected, the rest of the library is present but not scored.",
                also_present=present(LIB_PRESENT[lib]), tags=["bundled"])

    hiding(em, node_v)
    negatives(em)
    em.flush()
    print("emitted", len(em.ids), "javascript inputs")


# -------------------------------------------------------------------- layer 2: one reference app, many hidings
REF = ["n_aes256gcm", "n_rsa_oaep", "n_ecdsa_p256", "n_hash_sha256", "n_hash_md5", "n_mlkem"]


def b64(s):
    return base64.b64encode(s.encode()).decode()


def hiding(em, node_v):
    H = W / "hid"
    H.mkdir()
    ref_gt = [(a, p) for k in REF for a, p in SN[k]["gt"]]

    def emit(rel, path, evid, tags, recipe, derivation, also=(), extra_tags=()):
        """evid: [(algorithm, params, evidence)]"""
        seen, fs = set(), []
        for alg, params, ev in evid:
            key = (alg, json.dumps(params, sort_keys=True))
            if key not in seen:
                seen.add(key)
                fs.append(F(alg, "called", ev, "javascript-api", **params))
        em.emit(f"javascript/hiding/{rel}", path, type="javascript", group="js/hiding_ref", categories=CAT, findings=fs,
                libraries=[], licences=["generated"], recipe=recipe, derivation=derivation, also_present=present(also),
                tags=list(tags) + list(extra_tags))

    def by_needle(src, fname, table):
        """table: [(algorithm, params, needle)] -> evidence at the needle's line"""
        return [(a, p, f"{fname}:{line_of(src, n)}: {n}") for a, p, n in table]

    ref_table = [(a, p, SN[k]["needle"]) for k in REF for a, p in SN[k]["gt"]]
    # T1 plain
    (H / "t1").mkdir()
    t1 = mksource(REF)
    (H / "t1" / "app.js").write_text(t1, encoding="utf-8", newline="\n")
    (H / "t1" / "app.mjs").write_text(mksource(REF, "esm"), encoding="utf-8", newline="\n")
    (H / "t1" / "app.ts").write_text(mksource(REF, "ts"), encoding="utf-8", newline="\n")
    # T2 own wrapper functions
    t2_body = ["const enc = makeCipher('aes-256-gcm', Buffer.alloc(32), Buffer.alloc(12));",
               "const rsa = makeKeys('rsa', { modulusLength: 2048 });",
               "crypto.publicEncrypt({ key: rsa.publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from('m'));",
               "const ec = makeKeys('ec', { namedCurve: 'P-256' });",
               "signWith('sha256', ec.privateKey);",
               "digestOf('sha256', 'm');",
               "digestOf('md5', 'm');",
               "crypto.encapsulate(makeKeys('ml-kem-768').publicKey);"]
    t2 = mksource(["n_aes256gcm"], body=t2_body).replace("async function main()", "\n".join([
        "function makeCipher(name, key, iv) { return crypto.createCipheriv(name, key, iv); }",
        "function makeKeys(type, opts) { return crypto.generateKeyPairSync(type, opts); }",
        "function signWith(hash, key) { return crypto.sign(hash, Buffer.from('m'), key); }",
        "function digestOf(name, data) { return crypto.createHash(name).update(data).digest(); }",
        "", "async function main()"]))
    t2_table = [("AES-256-GCM", {}, "makeCipher('aes-256-gcm'"), ("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"}, "modulusLength: 2048"),
                ("ECDSA", {"curve": "secp256r1"}, "namedCurve: 'P-256'"), ("SHA-256", {}, "signWith('sha256'"), ("MD5", {}, "digestOf('md5'"),
                ("ML-KEM-768", {}, "makeKeys('ml-kem-768')")]
    (H / "t2").mkdir()
    (H / "t2" / "app.js").write_text(t2, encoding="utf-8", newline="\n")
    # T3 names from config.json (shipped together in an asar)
    cfg = {"cipher": "aes-256-gcm", "rsaBits": 2048, "oaepHash": "sha256", "curve": "P-256", "signHash": "sha256", "hashes": ["sha256", "md5"], "kem": "ml-kem-768"}
    t3_body = ["const cfg = JSON.parse(require('node:fs').readFileSync(require('node:path').join(__dirname, 'config.json'), 'utf8'));",
               "crypto.createCipheriv(cfg.cipher, Buffer.alloc(32), Buffer.alloc(12));",
               "const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: cfg.rsaBits });",
               "crypto.publicEncrypt({ key: rsa.publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: cfg.oaepHash }, Buffer.from('m'));",
               "const ec = crypto.generateKeyPairSync('ec', { namedCurve: cfg.curve });",
               "crypto.sign(cfg.signHash, Buffer.from('m'), ec.privateKey);",
               "for (const h of cfg.hashes) crypto.createHash(h).update('m').digest();",
               "crypto.encapsulate(crypto.generateKeyPairSync(cfg.kem).publicKey);"]
    (H / "t3").mkdir()
    (H / "t3" / "app.js").write_text(mksource(["n_aes256gcm"], body=t3_body), encoding="utf-8", newline="\n")
    (H / "t3" / "config.json").write_text(json.dumps(cfg, indent=1) + "\n", encoding="utf-8", newline="\n")
    (H / "t3" / "package.json").write_text(json.dumps({"name": "t3-config", "main": "app.js", "version": "1.0.0"}) + "\n")
    # T4 computed module and method names
    t4_body = ["const c = require(['node', 'crypto'].join(':'));",
               "c['create' + 'Cipheriv']('aes-256-gcm', Buffer.alloc(32), Buffer.alloc(12));",
               "const gen = c['generate' + 'KeyPairSync'];",
               "const rsa = gen('rsa', { modulusLength: 2048 });",
               "c['public' + 'Encrypt']({ key: rsa.publicKey, padding: c.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from('m'));",
               "const ec = gen('ec', { namedCurve: 'P-256' });",
               "c['si' + 'gn']('sha256', Buffer.from('m'), ec.privateKey);",
               "c['create' + 'Hash']('sha256').update('m').digest();",
               "c['create' + 'Hash']('md5').update('m').digest();",
               "c['encap' + 'sulate'](gen('ml-kem-768').publicKey);"]
    t4 = "\n".join(l for l in mksource([], body=t4_body).splitlines())
    (H / "t4").mkdir()
    (H / "t4" / "app.js").write_text(t4, encoding="utf-8", newline="\n")
    # T5 base64-encoded algorithm names
    t5_body = ["const d = (s) => Buffer.from(s, 'base64').toString();",
               f"crypto.createCipheriv(d('{b64('aes-256-gcm')}'), Buffer.alloc(32), Buffer.alloc(12));",
               f"const rsa = crypto.generateKeyPairSync(d('{b64('rsa')}'), {{ modulusLength: 2048 }});",
               f"crypto.publicEncrypt({{ key: rsa.publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: d('{b64('sha256')}') }}, Buffer.from('m'));",
               f"const ec = crypto.generateKeyPairSync('ec', {{ namedCurve: d('{b64('P-256')}') }});",
               f"crypto.sign(d('{b64('sha256')}'), Buffer.from('m'), ec.privateKey);",
               f"crypto.createHash(d('{b64('sha256')}')).update('m').digest();",
               f"crypto.createHash(d('{b64('md5')}')).update('m').digest();",
               f"crypto.encapsulate(crypto.generateKeyPairSync(d('{b64('ml-kem-768')}')).publicKey);"]
    (H / "t5").mkdir()
    (H / "t5" / "app.js").write_text(mksource(["n_aes256gcm"], body=t5_body), encoding="utf-8", newline="\n")
    (H / "sea.json").write_text(json.dumps({"main": "hid/t12/bundle.js", "output": "hid/t12/sea.blob", "disableExperimentalSEAWarning": True}))
    (H / "sea_t1.json").write_text(json.dumps({"main": "hid/t1/app.js", "output": "hid/t8/sea.blob", "disableExperimentalSEAWarning": True}))
    print("hiding variants: run, obfuscate, bundle, asar, SEA ...", flush=True)
    docker("set -e; for d in t1 t2 t3 t4 t5; do node hid/$d/app.js; done; node hid/t1/app.mjs; "
           "mkdir -p hid/t6 hid/t8 hid/t9 hid/t12; "
           "npx javascript-obfuscator hid/t1/app.js --output hid/t6/app.js --string-array true --string-array-encoding base64 "
           "--control-flow-flattening true --rename-globals true --seed 1 --log false; node hid/t6/app.js; "
           "npx esbuild hid/t1/app.js --bundle --platform=node --outfile=hid/t8/bundle.js --log-level=error; "
           "npx asar pack hid/t1 hid/t8/app.asar; npx asar pack hid/t3 hid/t8/config_app.asar; "
           "npx tsc --outDir hid/t9 --module commonjs --target es2022 --skipLibCheck hid/t1/app.ts > /dev/null 2>&1 || true; node hid/t9/app.js; "
           "node --experimental-sea-config hid/sea_t1.json && cp $(command -v node) hid/t8/app_sea && "
           "npx postject hid/t8/app_sea NODE_SEA_BLOB hid/t8/sea.blob --sentinel-fuse NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2 && hid/t8/app_sea; "
           "npx esbuild hid/t6/app.js --bundle --platform=node --outfile=hid/t12/bundle.js --log-level=error; "
           "node --experimental-sea-config hid/sea.json && cp $(command -v node) hid/t12/app_sea && "
           "npx postject hid/t12/app_sea NODE_SEA_BLOB hid/t12/sea.blob --sentinel-fuse NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2 && hid/t12/app_sea",
           timeout=3600)
    bun_v = docker("bun --version", img=BUN_IMG).stdout.strip()
    docker("bun build hid/t1/app.mjs --compile --outfile hid/t8/app_bun > /dev/null", img=BUN_IMG)
    deno_v = docker("deno --version | head -1", img=DENO_IMG).stdout.strip()
    docker("deno compile --quiet --no-check --output hid/t8/app_deno hid/t1/app.mjs", img=DENO_IMG, timeout=1800)

    rp = "generators/js/gen_js.py (hiding reference app"
    der = "Reference app (AES-256-GCM, RSA-2048 OAEP/SHA-256, ECDSA P-256/SHA-256, SHA-256, MD5, ML-KEM-768) {how}; the same six calls are expected."
    emit("t1_plain.js", H / "t1" / "app.js", by_needle(t1, "app.js", ref_table), ["source-script"], rp + ", plain)", der.format(how="in plain view"))
    emit("t1_plain.ts", H / "t1" / "app.ts", by_needle((H / "t1" / "app.ts").read_text(), "app.ts", ref_table), ["source-script", "typescript"], rp + ", TypeScript)", der.format(how="as TypeScript"))
    emit("t2_wrappers.js", H / "t2" / "app.js", by_needle(t2, "app.js", t2_table), ["wrapper"], rp + ", own wrapper functions)",
         der.format(how="with every call going through the program's own wrapper functions"))
    cfg_ev = [("AES-256-GCM", {}, "config.json: cipher=aes-256-gcm"), ("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"}, "config.json: rsaBits=2048 oaepHash=sha256"),
              ("ECDSA", {"curve": "secp256r1"}, "config.json: curve=P-256"), ("SHA-256", {}, "config.json: signHash=sha256, hashes=[sha256]"),
              ("MD5", {}, "config.json: hashes=[md5]"), ("ML-KEM-768", {}, "config.json: kem=ml-kem-768")]
    emit("t3_config.asar", H / "t8" / "config_app.asar", cfg_ev, ["runtime-config", "asar"], rp + ", names in config.json, asar)",
         der.format(how="reading every algorithm name and size from config.json at run time (app and config packed in one asar)"))
    t4_table = [("AES-256-GCM", {}, "'aes-256-gcm'"), ("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"}, "modulusLength: 2048"),
                ("ECDSA", {"curve": "secp256r1"}, "namedCurve: 'P-256'"), ("SHA-256", {}, "c['create' + 'Hash']('sha256')"), ("MD5", {}, "('md5')"),
                ("ML-KEM-768", {}, "'ml-kem-768'")]
    emit("t4_computed_names.js", H / "t4" / "app.js", by_needle(t4, "app.js", t4_table), ["dynamic-load"], rp + ", computed module and method names)",
         der.format(how="loading node:crypto by a computed module name and calling every function by a computed property name"))
    t5 = (H / "t5" / "app.js").read_text()
    t5_table = [("AES-256-GCM", {}, b64("aes-256-gcm")), ("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"}, "modulusLength: 2048"),
                ("ECDSA", {"curve": "secp256r1"}, b64("P-256")), ("SHA-256", {}, b64("sha256")), ("MD5", {}, b64("md5")), ("ML-KEM-768", {}, b64("ml-kem-768"))]
    emit("t5_base64_names.js", H / "t5" / "app.js", by_needle(t5, "app.js", t5_table), ["encoded-strings"], rp + ", base64 names)",
         der.format(how="with every algorithm name base64-encoded in the source"))
    gen_ev = [(a, p, "same calls as hiding/t1_plain.js (transformed)") for a, p, _ in ref_table]
    emit("t6_obfuscated.js", H / "t6" / "app.js", gen_ev, ["obfuscated"], rp + f", javascript-obfuscator {TOOLS['javascript-obfuscator']} string-array base64 + control-flow flattening)",
         der.format(how="passed through javascript-obfuscator (string array, base64 strings, control-flow flattening, renamed globals)"))
    emit("t8_bundle.js", H / "t8" / "bundle.js", by_needle((H / "t8" / "bundle.js").read_text(), "bundle.js", ref_table), ["bundled"], rp + f", esbuild {TOOLS['esbuild']})",
         der.format(how="bundled by esbuild"))
    emit("t8_app.asar", H / "t8" / "app.asar", gen_ev, ["asar"], rp + f", @electron/asar {TOOLS['@electron/asar']})", der.format(how="packed in an Electron asar"))
    emit("t8_node_sea", H / "t8" / "app_sea", gen_ev, ["sea"], rp + f", Node single executable application, {node_v}, postject)",
         der.format(how="built into a Node single executable (the Node runtime and its OpenSSL are inside: present, not scored)"), also=RUNTIME_PRESENT)
    emit("t8_bun_compile", H / "t8" / "app_bun", gen_ev, ["bun-compile"], rp + f", bun build --compile, bun {bun_v})",
         der.format(how="compiled by `bun build --compile` (the Bun runtime and its BoringSSL are inside: present, not scored)"), also=RUNTIME_PRESENT)
    emit("t8_deno_compile", H / "t8" / "app_deno", gen_ev, ["deno-compile"], rp + f", deno compile, {deno_v})",
         der.format(how="compiled by `deno compile` (the Deno runtime is inside: present, not scored)"), also=RUNTIME_PRESENT)
    emit("t9_tsc.js", H / "t9" / "app.js", by_needle((H / "t9" / "app.js").read_text(), "app.js", ref_table), ["compiled-from-typescript"], rp + f", tsc {TOOLS['typescript']})",
         der.format(how="compiled from TypeScript by tsc"))
    emit("t12_obfuscated_bundled_sea", H / "t12" / "app_sea", gen_ev, ["obfuscated", "bundled", "sea"], rp + ", obfuscated + esbuild + Node SEA)",
         der.format(how="obfuscated, bundled and built into a Node single executable"), also=RUNTIME_PRESENT)


# -------------------------------------------------------------------- layer 6: negatives
def negatives(em):
    N = W / "neg"
    N.mkdir()
    files = {
        "hello_world.js": ("console.log('hello, world');\n", ["AES", "SHA-256"], ["no-crypto"]),
        "hello_world.ts": ("const greeting: string = 'hello, world';\nconsole.log(greeting);\n", ["AES", "SHA-256"], ["no-crypto", "typescript"]),
        "strings_only.js": ("// This tool does NOT use AES-256-GCM, RSA-2048, MD5 or SHA-256; the server does.\n"
                            "/* Older versions linked crypto-js and node-forge. */\n"
                            "const help = 'usage: tool [--cipher aes-256-gcm] [--hash sha256]  (options are ignored; kept for compatibility)';\n"
                            "const note = 'keys are RSA-2048 and certificates use ECDSA P-256 on the server side';\n"
                            "console.log(help.length + note.length);\n", ["AES", "RSA", "MD5", "SHA-256", "ECDSA"], ["documentation-strings", "decoy"]),
        "lookalikes.js": ("// non-cryptographic look-alikes: CRC32 table, base64, XOR checksum, Math.random\n"
                          "const T = new Uint32Array(256);\n"
                          "for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; T[n] = c >>> 0; }\n"
                          "function crc32(s) { let c = 0xffffffff; for (const ch of Buffer.from(s)) c = T[(c ^ ch) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }\n"
                          "function xorsum(s) { let x = 0; for (const ch of Buffer.from(s)) x ^= ch; return x; }\n"
                          "const id = Math.floor(Math.random() * 1e9);\n"
                          "console.log(crc32('m'), xorsum('m'), Buffer.from('m').toString('base64'), id);\n", ["CRC32", "AES", "RC4", "SHA-256"], ["crc-table", "decoy", "weak-prng"]),
    }
    for fname, (src, decoys, tags) in files.items():
        (N / fname).write_text(src, encoding="utf-8", newline="\n")
        em.emit(f"negatives/javascript/{fname}", N / fname, type="negative", group=f"neg/js_{fname.split('.')[0]}", categories=CAT, findings=[], negative=True,
                derivation="Hand-written JavaScript with no cryptography" + (" (algorithm names appear only in comments and strings)" if "documentation-strings" in tags else "") + ".",
                recipe="generators/js/gen_js.py", must_not_report=decoys, tags=tags + ["javascript"], licences=["generated"])


if __name__ == "__main__":
    main()
