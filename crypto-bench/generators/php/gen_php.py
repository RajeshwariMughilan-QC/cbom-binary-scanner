#!/usr/bin/env python3
"""PHP inputs (GAPS.md step 2).

Libraries: ext/openssl (openssl_*), ext/hash (hash, hash_hmac, hash_pbkdf2, hash_hkdf, md5, sha1), password_hash,
random_bytes, stream TLS contexts, ext/sodium, phpseclib 3.0.58, firebase/php-jwt 7.2.1 (pinned, installed by Composer).
PHP 8.3 has no ML-KEM / ML-DSA API, so PHP inputs carry none (stated, not hidden).

Layer 1: apps from snippet tables, run in php:8.3-cli before emission; library apps also packed as phar (vendor
inside: the rest of the library is `also_present`).
Layer 2: reference app (AES-256-GCM, RSA-2048 OAEP, ECDSA P-256/SHA-256, SHA-256, MD5) per hiding technique:
T1 plain, T2 wrappers, T3 names in config.json (phar), T4 variable function names / call_user_func, T5 base64 names,
T6 token-level obfuscation (hex-escaped strings, renamed variables, no comments; tools/ written here, no download),
T8 phar, T12 obfuscated + gzip-compressed phar.
Layer 6: hello world, names only in comments/strings, look-alikes (crc32, base64, XOR, mt_rand).

Runs on Windows with Docker Desktop (php:8.3-cli, composer:2).
"""
import base64
import json
import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter, F  # noqa: E402
from script_common import Snippets, docker, findings_from, present  # noqa: E402

ROOT = HERE.parent.parent
W = Path(os.environ.get("BPHPGEN", ROOT / "build" / "php_work"))
PHP_IMG, COMPOSER_IMG = "php:8.3-cli", "composer:2"
PKG = {"phpseclib/phpseclib": "3.0.58", "firebase/php-jwt": "7.2.1"}   # newest without security advisories (Composer blocks older)
LICENCE = {"phpseclib/phpseclib": "MIT", "firebase/php-jwt": "BSD-3-Clause"}
CAT = ["php-api"]
LIB_PRESENT = {"phpseclib/phpseclib": ["AES", "DES", "3DES", "RC2", "RC4", "Blowfish", "Twofish", "ChaCha", "Salsa", "RSA", "DSA", "DH", "ECDSA",
                                       "ECDH", "EdDSA", "XDH", "EC-curve", "MD5", "SHA-1", "SHA-2", "SHA-3", "HMAC", "PBKDF2", "Poly1305", "UMAC", "RNG", "bcrypt"],
               "firebase/php-jwt": ["HMAC", "RSA", "ECDSA", "EdDSA", "SHA-2"]}
USE = {"phpseclib": "", "php-jwt": "use Firebase\\JWT\\JWT;"}
PS_CLASSES = ["AES", "TripleDES", "RC4", "Blowfish", "ChaCha20", "RSA", "EC", "Hash", "DH"]

S = Snippets()
S256 = ("SHA-256", {})
K16, K24, K32, N12, N8, N24 = ('str_repeat("\\0", 16)', 'str_repeat("\\0", 24)', 'str_repeat("\\0", 32)', 'str_repeat("\\0", 12)',
                               'str_repeat("\\0", 8)', 'str_repeat("\\0", 24)')
# ---- ext/openssl
S.add("o_aes128cbc", [], f"openssl_encrypt('m', 'aes-128-cbc', {K16}, OPENSSL_RAW_DATA, {K16});", [("AES-128-CBC", {})], "'aes-128-cbc'")
S.add("o_aes256gcm", [], f"$tag = ''; openssl_encrypt('m', 'aes-256-gcm', {K32}, OPENSSL_RAW_DATA, {N12}, $tag);", [("AES-256-GCM", {})], "'aes-256-gcm'")
S.add("o_chacha", [], f"$tag2 = ''; openssl_encrypt('m', 'chacha20-poly1305', {K32}, OPENSSL_RAW_DATA, {N12}, $tag2);", [("ChaCha20-Poly1305", {})], "'chacha20-poly1305'")
S.add("o_3des", [], f"openssl_encrypt('m', 'des-ede3-cbc', {K24}, OPENSSL_RAW_DATA, {N8});", [("3DES", {"mode": "CBC"})], "'des-ede3-cbc'")
S.add("o_rc4", [], f"@openssl_encrypt('m', 'rc4', {K16}, OPENSSL_RAW_DATA);", [("RC4", {})], "'rc4'")
S.add("o_rsa_oaep", [], "$rk = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]); "
      "openssl_public_encrypt('m', $out, openssl_pkey_get_details($rk)['key'], OPENSSL_PKCS1_OAEP_PADDING);",
      [("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-1"})], "'private_key_bits' => 2048")   # PHP's OAEP is SHA-1 / MGF1-SHA-1
S.add("o_rsa1024_sign", [], "$rk1 = openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]); openssl_sign('m', $sig, $rk1, OPENSSL_ALGO_SHA256);",
      [("RSA", {"key_bits": 1024, "padding": "PKCS1"}), S256], "'private_key_bits' => 1024")
S.add("o_ecdsa", [], "$ek = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']); openssl_sign('m', $esig, $ek, OPENSSL_ALGO_SHA256);",
      [("ECDSA", {"curve": "secp256r1"}), S256], "'curve_name' => 'prime256v1'")
S.add("o_pbkdf2", [], "openssl_pbkdf2('pw', 'salt', 32, 100000, 'sha256');", [("PBKDF2", {"hash": "SHA-256"}), S256], "openssl_pbkdf2(")
S.add("o_digest", [], "openssl_digest('m', 'sha512');", [("SHA-512", {})], "openssl_digest('m', 'sha512')")
S.add("o_tls12", [], "stream_context_create(['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT]]);", [("TLS-1.2", {})], "STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT")
# ---- ext/hash, password, random
S.add("h_md5", [], "md5('m');", [("MD5", {})], "md5('m')")
S.add("h_sha1", [], "sha1('m');", [("SHA-1", {})], "sha1('m')")
for algo, g in [("sha256", "SHA-256"), ("sha3-256", "SHA3-256"), ("ripemd160", "RIPEMD-160"), ("whirlpool", "Whirlpool"), ("sha384", "SHA-384")]:
    S.add("h_" + algo.replace("-", ""), [], f"hash('{algo}', 'm');", [(g, {})], f"hash('{algo}'")
S.add("h_hmac", [], "hash_hmac('sha256', 'm', 'key');", [("HMAC", {"hash": "SHA-256"}), S256], "hash_hmac('sha256'")
S.add("h_pbkdf2", [], "hash_pbkdf2('sha256', 'pw', 'salt', 100000, 32);", [("PBKDF2", {"hash": "SHA-256"}), S256], "hash_pbkdf2('sha256'")
S.add("h_hkdf", [], "hash_hkdf('sha256', 'key', 32);", [("HKDF", {"hash": "SHA-256"}), S256], "hash_hkdf('sha256'")
S.add("p_bcrypt", [], "password_hash('pw', PASSWORD_BCRYPT);", [("bcrypt", {})], "PASSWORD_BCRYPT")
S.add("p_argon2id", [], "password_hash('pw', PASSWORD_ARGON2ID);", [("Argon2id", {})], "PASSWORD_ARGON2ID")
S.add("r_random", [], "random_bytes(32);", [("OS-RNG", {})], "random_bytes(32)")
# ---- ext/sodium
S.add("s_secretbox", [], f"sodium_crypto_secretbox('m', {N24}, sodium_crypto_secretbox_keygen());", [("XSalsa20-Poly1305", {})], "sodium_crypto_secretbox(")
S.add("s_chacha", [], f"sodium_crypto_aead_chacha20poly1305_ietf_encrypt('m', '', {N12}, {K32});", [("ChaCha20-Poly1305", {})], "sodium_crypto_aead_chacha20poly1305_ietf_encrypt(")
S.add("s_xchacha", [], f"sodium_crypto_aead_xchacha20poly1305_ietf_encrypt('m', '', {N24}, {K32});", [("XChaCha20-Poly1305", {})], "sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(")
S.add("s_aesgcm", [], f"sodium_crypto_aead_aes256gcm_encrypt('m', '', {N12}, {K32});", [("AES-256-GCM", {})], "sodium_crypto_aead_aes256gcm_encrypt(")
S.add("s_sign", [], "$skp = sodium_crypto_sign_keypair(); sodium_crypto_sign_detached('m', sodium_crypto_sign_secretkey($skp));", [("Ed25519", {})], "sodium_crypto_sign_keypair()")
S.add("s_kx", [], "sodium_crypto_kx_keypair();", [("X25519", {})], "sodium_crypto_kx_keypair()")
S.add("s_generichash", [], "sodium_crypto_generichash('m');", [("BLAKE2b", {})], "sodium_crypto_generichash(")
S.add("s_pwhash", [], "sodium_crypto_pwhash(32, 'pw', str_repeat(\"\\0\", SODIUM_CRYPTO_PWHASH_SALTBYTES), SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE, "
      "SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE, SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13);", [("Argon2id", {})], "SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13")
S.add("s_shorthash", [], f"sodium_crypto_shorthash('m', {K16});", [("SipHash", {})], "sodium_crypto_shorthash(")
# ---- phpseclib 3
S.add("ps_aes_cbc", ["phpseclib"], f"$pa = new AES('cbc'); $pa->setKey({K16}); $pa->setIV({K16}); $pa->encrypt('m');", [("AES-128-CBC", {})], "new AES('cbc')")
S.add("ps_aes_gcm", ["phpseclib"], f"$pg = new AES('gcm'); $pg->setKey({K32}); $pg->setNonce({N12}); $pg->encrypt('m');", [("AES-256-GCM", {})], "new AES('gcm')")
S.add("ps_3des", ["phpseclib"], f"$pt = new TripleDES('cbc'); $pt->setKey({K24}); $pt->setIV({N8}); $pt->encrypt('m');", [("3DES", {"mode": "CBC"})], "new TripleDES('cbc')")
S.add("ps_rc4", ["phpseclib"], f"$pr = new RC4(); $pr->setKey({K16}); $pr->encrypt('m');", [("RC4", {})], "new RC4()")
S.add("ps_blowfish", ["phpseclib"], f"$pb = new Blowfish('cbc'); $pb->setKey({K16}); $pb->setIV({N8}); $pb->encrypt('m');", [("Blowfish", {"mode": "CBC"})], "new Blowfish('cbc')")
S.add("ps_chacha", ["phpseclib"], f"$pc = new ChaCha20(); $pc->setKey({K32}); $pc->setNonce({N12}); $pc->encrypt('m');", [("ChaCha20", {})], "new ChaCha20()")
S.add("ps_rsa_oaep", ["phpseclib"], "RSA::createKey(2048)->getPublicKey()->withPadding(RSA::ENCRYPTION_OAEP)->withHash('sha256')->withMGFHash('sha256')->encrypt('m');",
      [("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-256"})], "RSA::createKey(2048)")
S.add("ps_rsa_sign", ["phpseclib"], "RSA::createKey(1024)->withPadding(RSA::SIGNATURE_PKCS1)->withHash('sha256')->sign('m');",
      [("RSA", {"key_bits": 1024, "padding": "PKCS1"}), S256], "RSA::createKey(1024)")
S.add("ps_ecdsa", ["phpseclib"], "EC::createKey('secp256r1')->withHash('sha256')->sign('m');", [("ECDSA", {"curve": "secp256r1"}), S256], "EC::createKey('secp256r1')")
S.add("ps_ed25519", ["phpseclib"], "EC::createKey('Ed25519')->sign('m');", [("Ed25519", {})], "EC::createKey('Ed25519')")
S.add("ps_hash", ["phpseclib"], "(new Hash('sha512'))->hash('m');", [("SHA-512", {})], "new Hash('sha512')")
S.add("ps_hmac", ["phpseclib"], "$ph = new Hash('sha256'); $ph->setKey('key'); $ph->hash('m');", [("HMAC", {"hash": "SHA-256"}), S256], "$ph->setKey('key')")
S.add("ps_dh", ["phpseclib"], "DH::createParameters('diffie-hellman-group14-sha1');", [("DH", {"group": "modp2048"})], "'diffie-hellman-group14-sha1'")
# ---- firebase/php-jwt
S.add("jwt_hs256", ["php-jwt"], "JWT::encode(['a' => 1], str_repeat('k', 32), 'HS256');", [("HMAC", {"hash": "SHA-256"}), S256], "'HS256'")
S.add("jwt_rs256", ["php-jwt"], "$jk = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]); openssl_pkey_export($jk, $jpem); "
      "JWT::encode(['a' => 1], $jpem, 'RS256');", [("RSA", {"key_bits": 2048, "padding": "PKCS1"}), S256], "'RS256'")
S.add("jwt_es256", ["php-jwt"], "$jek = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']); openssl_pkey_export($jek, $jepem); "
      "JWT::encode(['a' => 1], $jepem, 'ES256');", [("ECDSA", {"curve": "secp256r1"}), S256], "'ES256'")
S.add("jwt_eddsa", ["php-jwt"], "$jkp = sodium_crypto_sign_keypair(); JWT::encode(['a' => 1], base64_encode(sodium_crypto_sign_secretkey($jkp)), 'EdDSA');",
      [("Ed25519", {})], "'EdDSA'")

COMPOSER_OF = {"phpseclib": "phpseclib/phpseclib", "php-jwt": "firebase/php-jwt"}


def mksource(keys, body=None, depth=2):
    libs = S.libs_of(keys) if body is None or keys else []
    lines = ["<?php", "// generated by generators/php/gen_php.py (crypto-bench); every call below is expected in the answer key"]
    if libs:
        lines.append(f"require __DIR__ . '{'/..' * depth}/vendor/autoload.php';")
    if "phpseclib" in libs:
        used = sorted({c for k in keys for c in PS_CLASSES if f"new {c}(" in S[k]["code"] or f"{c}::" in S[k]["code"]})
        lines += [f"use phpseclib3\\Crypt\\{c};" for c in used]
    if "php-jwt" in libs:
        lines.append(USE["php-jwt"])
    lines += ["", "function main(): void", "{"]
    for k in keys if body is None else []:
        lines.append("    " + S[k]["code"])
    for b in body or []:
        lines.append("    " + b)
    lines += ["}", "", "main();", "echo \"ok\\n\";", ""]
    return "\n".join(lines)


OBFUSCATOR = r'''<?php
// Token-level PHP obfuscator written for crypto-bench: strips comments and whitespace, renames variables,
// hex-escapes every single-quoted string literal. Usage: php obf.php in.php out.php
$src = file_get_contents($argv[1]); $out = ''; $names = []; $keep = ['$this', '$GLOBALS', '$_SERVER', '$argv', '$argc'];
foreach (token_get_all($src) as $t) {
    if (!is_array($t)) { $out .= $t; continue; }
    [$id, $text] = $t;
    if ($id === T_COMMENT || $id === T_DOC_COMMENT) continue;
    if ($id === T_WHITESPACE) { $out .= ' '; continue; }
    if ($id === T_VARIABLE && !in_array($text, $keep, true)) { $names[$text] ??= '$_0x' . dechex(0xa000 + count($names)); $out .= $names[$text]; continue; }
    if ($id === T_CONSTANT_ENCAPSED_STRING && $text[0] === "'") {
        $raw = stripcslashes(substr($text, 1, -1)); $hex = '';
        foreach (str_split($raw) as $ch) $hex .= '\\x' . bin2hex($ch);
        $out .= '"' . $hex . '"'; continue;
    }
    $out .= $text;
}
file_put_contents($argv[2], $out);
'''

PHAR_BUILD = r'''<?php
// php -d phar.readonly=0 phar.php <dir> <main.php> <out.phar> [gz]
$p = new Phar($argv[3]); $p->startBuffering(); $p->buildFromDirectory($argv[1]);
$p->setStub($p->createDefaultStub($argv[2]));
if (($argv[4] ?? '') === 'gz') $p->compressFiles(Phar::GZ);
$p->stopBuffering();
'''


def b64(s):
    return base64.b64encode(s.encode()).decode()


def main():
    shutil.rmtree(W, ignore_errors=True)
    (W / "apps").mkdir(parents=True)
    (W / "composer.json").write_text(json.dumps({"require": PKG, "config": {"platform": {"php": "8.3.0"}}}, indent=1))
    (W / "obf.php").write_text(OBFUSCATOR, encoding="utf-8", newline="\n")
    (W / "phar.php").write_text(PHAR_BUILD, encoding="utf-8", newline="\n")
    print("composer install ...", flush=True)
    docker(W, COMPOSER_IMG, "composer install --no-interaction --no-progress --quiet && composer show > composer_show.txt", timeout=1800)
    php_v = docker(W, PHP_IMG, "php -r 'echo PHP_VERSION, \" \", OPENSSL_VERSION_TEXT;'").stdout.strip()
    em = Emitter("php")

    plan = []
    for pi, ks in enumerate(S.programs()):
        name = f"php{pi:02d}_" + "+".join(ks)[:60]
        d = W / "apps" / name
        d.mkdir()
        (d / "app.php").write_text(mksource(ks), encoding="utf-8", newline="\n")
        plan.append((pi, name, ks))
    print(f"{len(plan)} apps; running every program ...", flush=True)
    r = docker(W, PHP_IMG, "fail=0; for f in apps/*/app.php; do out=$(timeout 300 php \"$f\" 2>&1) || { echo \"FAIL $f: $out\" | tail -c 800; fail=1; }; "
                           "echo \"$out\" | grep -q '^ok' || { echo \"NO-OK $f: $out\" | tail -c 800; fail=1; }; done; exit $fail", check=False, timeout=7200)
    if r.returncode:
        raise RuntimeError("generated PHP programs failed:\n" + r.stdout[-6000:] + r.stderr[-2000:])

    phar_done = set()
    for pi, name, ks in plan:
        d = W / "apps" / name
        src = (d / "app.php").read_text(encoding="utf-8")
        libs = sorted({COMPOSER_OF[l] for l in S.libs_of(ks) if l in COMPOSER_OF})
        common = dict(group=f"php/{name}", categories=CAT, libraries=[{"name": l, "version": PKG[l]} for l in libs],
                      licences=["generated"] + [f"{l} ({LICENCE[l]})" for l in libs])
        em.emit(f"php/src/{name}.php", d / "app.php", type="php", findings=S.findings(ks, src, "app.php", "php-api"),
                recipe=f"generators/php/gen_php.py (run with PHP {php_v})",
                derivation="Program generated from snippet templates and executed in PHP before emission; each finding is the call at the evidence line.",
                tags=["source-script"], **common)
        new_libs = [l for l in libs if l not in phar_done]
        if new_libs or pi % 6 == 0:
            # phar: the app (and, for library apps, vendor/) in one archive
            pd = W / "phar_src" / name
            pd.mkdir(parents=True)
            shutil.copy(d / "app.php", pd / "app.php")
            (pd / "app.php").write_text(src.replace("__DIR__ . '/../../vendor/autoload.php'", "__DIR__ . '/vendor/autoload.php'"), encoding="utf-8", newline="\n")
            if libs:
                docker(W, PHP_IMG, f"cp -r vendor phar_src/{name}/vendor")
            (W / "phar").mkdir(exist_ok=True)
            docker(W, PHP_IMG, f"php -d phar.readonly=0 phar.php phar_src/{name} app.php phar/{name}.phar && php phar/{name}.phar | grep -q ok", timeout=900)
            # vendor/ holds EVERY Composer package of the project, not only the one this app uses
            bundled = sorted(PKG) if libs else []
            also = sorted({f for l in bundled for f in LIB_PRESENT[l]})
            pcommon = dict(common, libraries=[{"name": l, "version": PKG[l]} for l in bundled],
                           licences=["generated"] + [f"{l} ({LICENCE[l]})" for l in bundled])
            em.emit(f"php/phar/{name}.phar", W / "phar" / f"{name}.phar", type="php", findings=S.findings(ks, src, "app.php", "php-api"),
                    recipe="generators/php/gen_php.py (Phar::buildFromDirectory, default stub)",
                    derivation="phar archive of the program" + (" with the project's Composer vendor/ (phpseclib and php-jwt: present, not scored)" if libs else "") + "; the program's calls are expected.",
                    also_present=present(also), tags=["phar"], **pcommon)
            phar_done.update(libs)

    hiding(em, php_v)
    negatives(em)
    em.flush()
    print("emitted", len(em.ids), "php inputs")


REF = ["o_aes256gcm", "o_rsa_oaep", "o_ecdsa", "h_sha256", "h_md5"]
REF_TABLE = [(a, p, S[k]["needle"]) for k in REF for a, p in S[k]["gt"]]


def hiding(em, php_v):
    H = W / "hid"
    for t in ("t1", "t2", "t3", "t4", "t5", "t6", "t8", "t12"):
        (H / t).mkdir(parents=True)
    t1 = mksource(REF, depth=2)
    (H / "t1" / "app.php").write_text(t1, encoding="utf-8", newline="\n")
    t2 = mksource([], body=[
        "$enc = make_cipher('aes-256-gcm', str_repeat(\"\\0\", 32), str_repeat(\"\\0\", 12));",
        "$rk = make_key(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);",
        "openssl_public_encrypt('m', $out, openssl_pkey_get_details($rk)['key'], OPENSSL_PKCS1_OAEP_PADDING);",
        "$ek = make_key(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);",
        "sign_with($ek, OPENSSL_ALGO_SHA256);",
        "digest_of('sha256');", "digest_of('md5');"]).replace("function main(): void", "\n".join([
            "function make_cipher(string $name, string $key, string $iv): string { $tag = ''; return openssl_encrypt('m', $name, $key, OPENSSL_RAW_DATA, $iv, $tag); }",
            "function make_key(array $opts) { return openssl_pkey_new($opts); }",
            "function sign_with($key, int $algo): string { openssl_sign('m', $sig, $key, $algo); return $sig; }",
            "function digest_of(string $algo): string { return hash($algo, 'm'); }", "", "function main(): void"]))
    (H / "t2" / "app.php").write_text(t2, encoding="utf-8", newline="\n")
    cfg = {"cipher": "aes-256-gcm", "rsa_bits": 2048, "curve": "prime256v1", "sign": "sha256", "hashes": ["sha256", "md5"]}
    t3 = mksource([], body=[
        "$cfg = json_decode(file_get_contents(__DIR__ . '/config.json'), true);",
        "$tag = ''; openssl_encrypt('m', $cfg['cipher'], str_repeat(\"\\0\", 32), OPENSSL_RAW_DATA, str_repeat(\"\\0\", 12), $tag);",
        "$rk = openssl_pkey_new(['private_key_bits' => $cfg['rsa_bits'], 'private_key_type' => OPENSSL_KEYTYPE_RSA]);",
        "openssl_public_encrypt('m', $out, openssl_pkey_get_details($rk)['key'], OPENSSL_PKCS1_OAEP_PADDING);",
        "$ek = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $cfg['curve']]);",
        "openssl_sign('m', $sig, $ek, $cfg['sign']);",
        "foreach ($cfg['hashes'] as $h) { hash($h, 'm'); }"])
    (H / "t3" / "app.php").write_text(t3, encoding="utf-8", newline="\n")
    (H / "t3" / "config.json").write_text(json.dumps(cfg, indent=1) + "\n", encoding="utf-8", newline="\n")
    t4 = mksource([], body=[
        "$f = 'openssl_' . 'encrypt'; $tag = ''; $f('m', 'aes-256-gcm', str_repeat(\"\\0\", 32), OPENSSL_RAW_DATA, str_repeat(\"\\0\", 12), $tag);",
        "$rk = call_user_func('openssl_' . 'pkey_new', ['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);",
        "$pe = 'openssl_public_' . 'encrypt'; $pe('m', $out, openssl_pkey_get_details($rk)['key'], OPENSSL_PKCS1_OAEP_PADDING);",
        "$ek = call_user_func('openssl_' . 'pkey_new', ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);",
        "$s = 'openssl_' . 'sign'; $s('m', $sig, $ek, OPENSSL_ALGO_SHA256);",
        "$h = 'ha' . 'sh'; $h('sha256', 'm'); $h('md5', 'm');"])
    (H / "t4" / "app.php").write_text(t4, encoding="utf-8", newline="\n")
    t5 = mksource([], body=[
        "$d = fn(string $s): string => base64_decode($s);",
        f"$tag = ''; openssl_encrypt('m', $d('{b64('aes-256-gcm')}'), str_repeat(\"\\0\", 32), OPENSSL_RAW_DATA, str_repeat(\"\\0\", 12), $tag);",
        "$rk = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);",
        "openssl_public_encrypt('m', $out, openssl_pkey_get_details($rk)['key'], OPENSSL_PKCS1_OAEP_PADDING);",
        f"$ek = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $d('{b64('prime256v1')}')]);",
        f"openssl_sign('m', $sig, $ek, $d('{b64('sha256')}'));",
        f"hash($d('{b64('sha256')}'), 'm'); hash($d('{b64('md5')}'), 'm');"])
    (H / "t5" / "app.php").write_text(t5, encoding="utf-8", newline="\n")
    print("PHP hiding variants: run, obfuscate, phar ...", flush=True)
    docker(W, PHP_IMG, "set -e; for t in t1 t2 t3 t4 t5; do php hid/$t/app.php | grep -q ok; done; "
                       "php obf.php hid/t1/app.php hid/t6/app.php && php hid/t6/app.php | grep -q ok; "
                       "php -d phar.readonly=0 phar.php hid/t1 app.php hid/t8/app.phar && php hid/t8/app.phar | grep -q ok; "
                       "php -d phar.readonly=0 phar.php hid/t3 app.php hid/t8/config_app.phar && php hid/t8/config_app.phar | grep -q ok; "
                       "cp hid/t6/app.php hid/t12/app.php && php -d phar.readonly=0 phar.php hid/t12 app.php hid/t12/app.phar gz && php hid/t12/app.phar | grep -q ok", timeout=1800)

    def emit(rel, path, table, src, fname, tags, how, rec):
        em.emit(f"php/hiding/{rel}", path, type="php", group="php/hiding_ref", categories=CAT, findings=findings_from(table, src, fname, "php-api"),
                libraries=[], licences=["generated"], recipe=f"generators/php/gen_php.py (hiding reference app, {rec}; PHP {php_v})",
                derivation=f"Reference app (AES-256-GCM, RSA-2048 OAEP, ECDSA P-256/SHA-256, SHA-256, MD5) {how}; the same calls are expected.", tags=tags)

    same = [(a, p, "same calls as php/hiding/t1_plain.php (transformed)") for a, p, _ in REF_TABLE]
    emit("t1_plain.php", H / "t1" / "app.php", REF_TABLE, t1, "app.php", ["source-script"], "in plain view", "plain")
    emit("t2_wrappers.php", H / "t2" / "app.php", [("AES-256-GCM", {}, "make_cipher('aes-256-gcm'"), ("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-1"}, "'private_key_bits' => 2048"),
                                                   ("ECDSA", {"curve": "secp256r1"}, "'curve_name' => 'prime256v1'"), ("SHA-256", {}, "digest_of('sha256')"), ("MD5", {}, "digest_of('md5')")],
         t2, "app.php", ["wrapper"], "with every call going through the program's own wrapper functions", "wrappers")
    emit("t3_config.phar", H / "t8" / "config_app.phar", [("AES-256-GCM", {}, "config.json: cipher=aes-256-gcm"), ("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-1"}, "config.json: rsa_bits=2048"),
                                                          ("ECDSA", {"curve": "secp256r1"}, "config.json: curve=prime256v1, sign=sha256"), ("SHA-256", {}, "config.json: hashes=[sha256]"), ("MD5", {}, "config.json: hashes=[md5]")],
         "", "app.php", ["runtime-config", "phar"], "reading algorithm names and sizes from config.json at run time (app and config in one phar)", "config.json in phar")
    emit("t4_variable_functions.php", H / "t4" / "app.php", [("AES-256-GCM", {}, "'aes-256-gcm'"), ("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-1"}, "'private_key_bits' => 2048"),
                                                            ("ECDSA", {"curve": "secp256r1"}, "'curve_name' => 'prime256v1'"), ("SHA-256", {}, "$h('sha256'"), ("MD5", {}, "$h('md5'")],
         t4, "app.php", ["dynamic-load"], "calling every function through a variable function name or call_user_func", "variable function names")
    emit("t5_base64_names.php", H / "t5" / "app.php", [("AES-256-GCM", {}, b64("aes-256-gcm")), ("RSA", {"key_bits": 2048, "padding": "OAEP", "hash": "SHA-1"}, "'private_key_bits' => 2048"),
                                                      ("ECDSA", {"curve": "secp256r1"}, b64("prime256v1")), ("SHA-256", {}, f"hash($d('{b64('sha256')}')"), ("MD5", {}, b64("md5"))],
         t5, "app.php", ["encoded-strings"], "with every algorithm name base64-encoded", "base64 names")
    emit("t6_obfuscated.php", H / "t6" / "app.php", same, "", "app.php", ["obfuscated"], "after token-level obfuscation (hex-escaped strings, renamed variables, comments removed)", "obfuscated")
    emit("t8_app.phar", H / "t8" / "app.phar", same, "", "app.php", ["phar"], "packed in a phar", "phar")
    emit("t12_obfuscated_gz.phar", H / "t12" / "app.phar", same, "", "app.php", ["obfuscated", "phar"], "obfuscated and packed in a gzip-compressed phar", "obfuscated + gz phar")


def negatives(em):
    N = W / "neg"
    N.mkdir()
    files = {
        "hello_world.php": ("<?php\necho \"hello, world\\n\";\n", ["AES", "SHA-256"], ["no-crypto"]),
        "strings_only.php": ("<?php\n// This script does NOT use AES-256-GCM, RSA-2048, MD5 or SHA-256; the API server does.\n"
                             "/* Older releases required phpseclib/phpseclib. */\n"
                             "$help = 'usage: tool [--cipher aes-256-gcm] [--hash sha256] (ignored)';\n"
                             "$note = 'server keys are RSA-2048, certificates are ECDSA P-256';\n"
                             "echo strlen($help) + strlen($note), \"\\n\";\n", ["AES", "RSA", "MD5", "SHA-256", "ECDSA"], ["documentation-strings", "decoy"]),
        "lookalikes.php": ("<?php\n// non-cryptographic look-alikes: crc32, base64, XOR checksum, mt_rand\n"
                           "function xorsum(string $s): int { $x = 0; foreach (str_split($s) as $c) { $x ^= ord($c); } return $x; }\n"
                           "echo crc32('m'), ' ', base64_encode('m'), ' ', xorsum('m'), ' ', mt_rand(), \"\\n\";\n", ["CRC32", "AES", "RC4", "SHA-256"], ["crc-table", "decoy", "weak-prng"]),
    }
    for fname, (src, decoys, tags) in files.items():
        (N / fname).write_text(src, encoding="utf-8", newline="\n")
        em.emit(f"negatives/php/{fname}", N / fname, type="negative", group=f"neg/php_{fname.split('.')[0]}", categories=CAT, findings=[], negative=True,
                derivation="Hand-written PHP with no cryptography" + (" (algorithm names only in comments and strings)" if "documentation-strings" in tags else "") + ".",
                recipe="generators/php/gen_php.py", must_not_report=decoys, tags=tags + ["php"], licences=["generated"])


if __name__ == "__main__":
    main()
